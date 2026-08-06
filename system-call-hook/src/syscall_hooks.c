/*
 * syscall_hooks.c — 基于 kprobe 的系统调用安全监控
 *
 * 使用 kprobe 机制 hook __arm64_sys_xxx 函数入口，
 * 无需修改 syscall table / rodata 权限。
 *
 * 安全卸载机制:
 *   1. atomic hooks_enabled 开关 — 卸载时先置 0
 *   2. kprobe_hooks_uninstall() — 内核原生 unregister_kprobe
 *
 * 高频 syscall 过滤:
 *   read/write/ioctl/sendto/recvfrom/close/faccessat 默认不打印日志。
 *   通过 /proc/labin_filter 配置 pid/comm 可对特定进程开启日志。
 */

#include "../include/pch.h"
#include "../include/syscall_hooks.h"
#include "../include/kprobe_hook.h"
#include "../include/log_filter.h"
#include "../include/kr_init.h"
#include "../include/analysis_proc.h"

#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/fs.h>
#include <linux/net.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/un.h>
#include <linux/ptrace.h>
#include <linux/signal.h>
#include <linux/mman.h>
#include <linux/atomic.h>
#include <linux/rtc.h>
#include <linux/ioctl.h>
#include <linux/prctl.h>
#include <linux/fdtable.h>
#include <linux/vmalloc.h>
#include <linux/workqueue.h>
#include <linux/timekeeping.h>
#include <linux/cred.h>
#include <linux/android/binder.h>
#include <linux/seccomp.h>
#include <linux/capability.h>

/* ============================================================
 *  安全开关 — 卸载时先关闭
 * ============================================================ */

static atomic_t hooks_enabled = ATOMIC_INIT(0);

/*
 * 获取当前进程的 real UID（映射到 init_user_ns）
 * 用于日志中显示进程权限级别
 */
#define CURRENT_UID() from_kuid(&init_user_ns, current_uid())

/*
 * 获取当前进程的父进程 PID
 * 用于日志中追踪进程父子关系
 */
#define CURRENT_PPID() task_ppid_nr(current)

/* ============================================================
 *  公共进程信息日志宏
 *
 *  将 pid/ppid/uid/comm 等进程信息统一管理，避免在每个
 *  handler 中重复书写相同的格式字符串和参数列表。
 *  修改日志格式时只需改这一处。
 *
 *  用法 (current 上下文):
 *    LOGI("[openat] " LOG_PROC_FMT "path=%s\n",
 *         LOG_PROC_ARGS, path);
 *
 *  用法 (已保存的进程信息):
 *    LOGI("[mmap-ret] " LOG_SAVED_PROC_FMT "addr=0x%lx\n",
 *         LOG_SAVED_PROC_ARGS(data), addr);
 * ============================================================ */

/* — 基于 current 的版本（适用于绝大多数 kprobe handler） — */
#define LOG_PROC_FMT \
	"pid=%d ppid=%d uid=%u comm=%s "

#define LOG_PROC_ARGS \
	current->pid, CURRENT_PPID(), CURRENT_UID(), current->comm

/* — 基于已保存字段的版本（适用于 kretprobe entry→ret 传递场景） — */
#define LOG_SAVED_PROC_FMT \
	"pid=%d ppid=%d uid=%u comm=%s "

#define LOG_SAVED_PROC_ARGS(d) \
	(d)->pid, (d)->ppid, (d)->uid, (d)->comm

/* ============================================================
 *  进程自动追踪辅助
 *
 *  在 clone/execve/prctl(PR_SET_NAME) 等 handler 中调用，
 *  实现被监控进程逃逸时的自动跟随。
 *
 *  追踪逻辑:
 *    1. 当前进程的 comm 匹配 builtin_filter_comms → 自动追踪 pid
 *    2. 当前进程的 pid 已在 tracked_pids 中 → 子进程也追踪
 *    3. 当前进程的 ppid 在 tracked_pids 中 → 追踪 (fork 后的子进程)
 *    4. 当前进程的 pid/comm 匹配运行时配置 → 自动追踪 pid
 * ============================================================ */

/*
 * 检查当前进程是否应被追踪，如果是则将其 pid 加入 tracked_pids。
 * 同时检查 ppid 以捕获 fork 出的子进程。
 * 返回 true 表示当前进程在监控范围内。
 */
static bool auto_track_current(void)
{
	pid_t pid  = current->pid;
	pid_t ppid = CURRENT_PPID();

	/* 如果当前 pid 已在监控范围内 (comm 匹配或已被 tracked) */
	if (log_filter_is_tracked(pid, current->comm))
		return true;

	/* 如果父进程在监控范围内 → fork 出的子进程，自动追踪 */
	if (log_filter_is_tracked(ppid, NULL)) {
		log_filter_track_pid(pid, "fork-child");
		return true;
	}

	return false;
}

/* ============================================================
 *  工具函数
 * ============================================================ */

char *copy_user_string(const char __user *ustr, size_t max_len)
{
	char *kbuf;

	if (!ustr || max_len == 0)
		return NULL;

	kbuf = kmalloc(max_len, GFP_ATOMIC);
	if (!kbuf)
		return NULL;

	if (strncpy_from_user(kbuf, ustr, max_len) < 0) {
		kfree(kbuf);
		return NULL;
	}
	kbuf[max_len - 1] = '\0';
	return kbuf;
}

/*
 * 通过 fd 反查文件路径
 *
 * 调用者需要提供一个 PATH_MAX 大小的缓冲区 (buf)，
 * 返回值指向 buf 中的某个位置（d_path 从末尾向前填充）。
 * 如果失败返回 NULL。
 *
 * 注意: 返回的指针指向 buf 内部，不需要单独 kfree。
 *       调用者只需 kfree(buf)。
 */
static char *get_fd_path(unsigned int fd, char *buf, int buflen)
{
	struct fd f;
	char *path = NULL;

	f = fdget(fd);
	if (f.file) {
		path = d_path(&f.file->f_path, buf, buflen);
		if (IS_ERR(path))
			path = NULL;
		fdput(f);
	}
	return path;
}

/* ============================================================
 *  init_module umod dump — 异步写文件
 * ============================================================
 *
 * kprobe handler 运行在原子上下文，不能直接调用 filp_open/kernel_write。
 * 因此先在 handler 中用 vmalloc + copy_from_user 把 umod 拷贝到内核，
 * 然后通过 schedule_work 推迟到 workqueue 中完成文件写入。
 */

#define UMOD_DUMP_DIR "/dev"
/* 限制最大 dump 大小为 64MB，防止恶意超大缓冲区导致 OOM */
#define UMOD_DUMP_MAX_SIZE (64UL * 1024 * 1024)

struct umod_dump_work {
	struct work_struct work;
	void *buf;           /* vmalloc 分配的 umod 副本 */
	unsigned long len;   /* 缓冲区大小 */
	pid_t pid;
	char comm[TASK_COMM_LEN];
	u64 timestamp_ns;    /* 捕获时的单调时钟（用于文件名去重） */
};

static void umod_dump_work_fn(struct work_struct *w)
{
	struct umod_dump_work *dw = container_of(w, struct umod_dump_work, work);
	struct file *fp;
	char filepath[128];
	loff_t pos = 0;
	ssize_t written;

	/* 使用动态查找的函数指针（GKI 内核不导出这些符号） */
	if (!g_km_init_sym_ext.filp_open || !g_km_init_sym_ext.kernel_write) {
		LOGE("[umod_dump] filp_open/kernel_write not available\n");
		goto out;
	}

	snprintf(filepath, sizeof(filepath),
		 UMOD_DUMP_DIR "/umod_%d_%s_%llu.ko",
		 dw->pid, dw->comm, dw->timestamp_ns);

	fp = g_km_init_sym_ext.filp_open(filepath,
					  O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (IS_ERR(fp)) {
		LOGE("[umod_dump] failed to create %s (err=%ld)\n",
		     filepath, PTR_ERR(fp));
		goto out;
	}

	written = g_km_init_sym_ext.kernel_write(fp, dw->buf, dw->len, &pos);
	filp_close(fp, NULL);

	if (written < 0) {
		LOGE("[umod_dump] write failed for %s (err=%zd)\n",
		     filepath, written);
	} else {
		LOGW("[umod_dump] saved %zd/%lu bytes -> %s\n",
		     written, dw->len, filepath);
	}

out:
	vfree(dw->buf);
	kfree(dw);
}

/*
 * dump_umod_async — 在 kprobe 原子上下文中调用
 *
 * 将用户态 umod 缓冲区拷贝到内核，然后调度 workqueue 写文件。
 * 返回 0 成功调度，负值失败。
 */
static int dump_umod_async(const void __user *umod, unsigned long len)
{
	struct umod_dump_work *dw;
	unsigned long copy_len;

	if (!umod || len == 0)
		return -EINVAL;

	copy_len = min(len, UMOD_DUMP_MAX_SIZE);

	dw = kmalloc(sizeof(*dw), GFP_ATOMIC);
	if (!dw)
		return -ENOMEM;

	dw->buf = vmalloc(copy_len);
	if (!dw->buf) {
		kfree(dw);
		return -ENOMEM;
	}

	if (copy_from_user(dw->buf, umod, copy_len)) {
		vfree(dw->buf);
		kfree(dw);
		return -EFAULT;
	}

	dw->len = copy_len;
	dw->pid = current->pid;
	get_task_comm(dw->comm, current);
	dw->timestamp_ns = ktime_get_ns();

	INIT_WORK(&dw->work, umod_dump_work_fn);
	schedule_work(&dw->work);
	return 0;
}

static const char *mmap_prot_str(unsigned long prot, char *buf, size_t len)
{
	buf[0] = '\0';
	if (prot == 0) {
		snprintf(buf, len, "PROT_NONE");
		return buf;
	}
	if (prot & PROT_READ)   strlcat(buf, "PROT_READ|", len);
	if (prot & PROT_WRITE)  strlcat(buf, "PROT_WRITE|", len);
	if (prot & PROT_EXEC)   strlcat(buf, "PROT_EXEC|", len);
	if (strlen(buf) > 0)
		buf[strlen(buf) - 1] = '\0';
	return buf;
}

static const char *ptrace_req_name(long request)
{
	switch (request) {
	case PTRACE_TRACEME:       return "TRACEME";
	case PTRACE_PEEKTEXT:      return "PEEKTEXT";
	case PTRACE_PEEKDATA:      return "PEEKDATA";
	case PTRACE_POKETEXT:      return "POKETEXT";
	case PTRACE_POKEDATA:      return "POKEDATA";
	case PTRACE_CONT:          return "CONT";
	case PTRACE_KILL:          return "KILL";
	case PTRACE_ATTACH:        return "ATTACH";
	case PTRACE_DETACH:        return "DETACH";
	case PTRACE_SEIZE:         return "SEIZE";
	case PTRACE_INTERRUPT:     return "INTERRUPT";
	default:                   return "UNKNOWN";
	}
}

/* ============================================================
 *  Kprobe pre_handler 回调
 *
 *  ARM64 syscall 入口: __arm64_sys_xxx(struct pt_regs *regs)
 *  在 kprobe pre_handler 中:
 *    - kp_regs 是 kprobe 触发时的 CPU 寄存器
 *    - kp_regs->regs[0] 指向 syscall 传入的 pt_regs 结构体
 *    - 对于 ARM64 syscall: regs->regs[0~5] 是用户态参数
 * ============================================================ */

/*
 * 从 kprobe 的 pt_regs 中提取 syscall 的用户态 pt_regs
 * ARM64: __arm64_sys_xxx 的第一个参数 (x0) 就是 syscall pt_regs
 */
static inline struct pt_regs *get_syscall_regs(struct pt_regs *kp_regs)
{
	return (struct pt_regs *)kp_regs->regs[0];
}

/* ─── 文件操作 ─────────────────────────────────────────────── */

static int kp_pre_openat(struct kprobe *p, struct pt_regs *kp_regs)
{
	struct pt_regs *regs;

	if (unlikely(!atomic_read(&hooks_enabled)))
		return 0;

	regs = get_syscall_regs(kp_regs);
	{
		int dirfd          = (int)regs->regs[0];
		const char __user *upath = (const char __user *)regs->regs[1];
		int flags          = (int)regs->regs[2];
		mode_t mode        = (mode_t)regs->regs[3];
		char *path = copy_user_string(upath, PATH_MAX);

		LOGI("[openat] " LOG_PROC_FMT "dirfd=%d path=%s flags=0x%x mode=0%o\n",
		     LOG_PROC_ARGS, dirfd, path ? path : "<err>", flags, mode);

		/* analysis_proc: comm 包含 "libx.so" 时触发 dump (one-shot) */
		// analysis_check_openat_trigger(current->pid, CURRENT_UID(),
		// 			      current->comm);

		kfree(path);
	}
	return 0;
}

static int kp_pre_close(struct kprobe *p, struct pt_regs *kp_regs)
{
	struct pt_regs *regs;

	if (unlikely(!atomic_read(&hooks_enabled)))
		return 0;

	if (!log_filter_match(current->pid, current->comm))
		return 0;

	regs = get_syscall_regs(kp_regs);
	LOGD("[close] " LOG_PROC_FMT "fd=%u\n",
	     LOG_PROC_ARGS, (unsigned int)regs->regs[0]);
	return 0;
}

static int kp_pre_read(struct kprobe *p, struct pt_regs *kp_regs)
{
	struct pt_regs *regs;
	unsigned int fd;
	char *pathbuf, *filepath;

	if (unlikely(!atomic_read(&hooks_enabled)))
		return 0;

	if (!log_filter_match(current->pid, current->comm))
		return 0;

	regs = get_syscall_regs(kp_regs);
	fd = (unsigned int)regs->regs[0];

	pathbuf = kmalloc(PATH_MAX, GFP_ATOMIC);
	filepath = pathbuf ? get_fd_path(fd, pathbuf, PATH_MAX) : NULL;

	LOGD("[read] " LOG_PROC_FMT "fd=%u path=%s count=%zu\n",
	     LOG_PROC_ARGS, fd, filepath ? filepath : "<??>",
	     (size_t)regs->regs[2]);

	kfree(pathbuf);
	return 0;
}

static int kp_pre_write(struct kprobe *p, struct pt_regs *kp_regs)
{
	struct pt_regs *regs;
	unsigned int fd;
	char *pathbuf, *filepath;

	if (unlikely(!atomic_read(&hooks_enabled)))
		return 0;

	if (!log_filter_match(current->pid, current->comm))
		return 0;

	regs = get_syscall_regs(kp_regs);
	fd = (unsigned int)regs->regs[0];

	pathbuf = kmalloc(PATH_MAX, GFP_ATOMIC);
	filepath = pathbuf ? get_fd_path(fd, pathbuf, PATH_MAX) : NULL;

	LOGD("[write] " LOG_PROC_FMT "fd=%u path=%s count=%zu\n",
	     LOG_PROC_ARGS, fd, filepath ? filepath : "<??>",
	     (size_t)regs->regs[2]);

	kfree(pathbuf);
	return 0;
}

static int kp_pre_unlinkat(struct kprobe *p, struct pt_regs *kp_regs)
{
	struct pt_regs *regs;

	if (unlikely(!atomic_read(&hooks_enabled)))
		return 0;

	regs = get_syscall_regs(kp_regs);
	{
		int dirfd = (int)regs->regs[0];
		const char __user *upath = (const char __user *)regs->regs[1];
		int flags = (int)regs->regs[2];
		char *path = copy_user_string(upath, PATH_MAX);

		LOGI("[unlinkat] " LOG_PROC_FMT "dirfd=%d path=%s flags=0x%x\n",
		     LOG_PROC_ARGS, dirfd, path ? path : "<err>", flags);
		kfree(path);
	}
	return 0;
}

static int kp_pre_mkdirat(struct kprobe *p, struct pt_regs *kp_regs)
{
	struct pt_regs *regs;

	if (unlikely(!atomic_read(&hooks_enabled)))
		return 0;

	regs = get_syscall_regs(kp_regs);
	{
		int dirfd = (int)regs->regs[0];
		const char __user *upath = (const char __user *)regs->regs[1];
		mode_t mode = (mode_t)regs->regs[2];
		char *path = copy_user_string(upath, PATH_MAX);

		LOGI("[mkdirat] " LOG_PROC_FMT "dirfd=%d path=%s mode=0%o\n",
		     LOG_PROC_ARGS, dirfd, path ? path : "<err>", mode);
		kfree(path);
	}
	return 0;
}

static int kp_pre_fchmodat(struct kprobe *p, struct pt_regs *kp_regs)
{
	struct pt_regs *regs;

	if (unlikely(!atomic_read(&hooks_enabled)))
		return 0;

	regs = get_syscall_regs(kp_regs);
	{
		int dirfd = (int)regs->regs[0];
		const char __user *upath = (const char __user *)regs->regs[1];
		mode_t mode = (mode_t)regs->regs[2];
		char *path = copy_user_string(upath, PATH_MAX);

		LOGI("[fchmodat] " LOG_PROC_FMT "dirfd=%d path=%s mode=0%o\n",
		     LOG_PROC_ARGS, dirfd, path ? path : "<err>", mode);
		kfree(path);
	}
	return 0;
}

static int kp_pre_faccessat(struct kprobe *p, struct pt_regs *kp_regs)
{
	struct pt_regs *regs;

	if (unlikely(!atomic_read(&hooks_enabled)))
		return 0;

	if (!log_filter_match(current->pid, current->comm))
		return 0;

	regs = get_syscall_regs(kp_regs);
	{
		int dirfd = (int)regs->regs[0];
		const char __user *upath = (const char __user *)regs->regs[1];
		int mode = (int)regs->regs[2];
		char *path = copy_user_string(upath, PATH_MAX);

		LOGD("[faccessat] " LOG_PROC_FMT "dirfd=%d path=%s mode=0x%x\n",
		     LOG_PROC_ARGS, dirfd, path ? path : "<err>", mode);
		kfree(path);
	}
	return 0;
}

/* ─── 进程控制 ─────────────────────────────────────────────── */

static int kp_pre_execve(struct kprobe *p, struct pt_regs *kp_regs)
{
	struct pt_regs *regs;

	if (unlikely(!atomic_read(&hooks_enabled)))
		return 0;

	regs = get_syscall_regs(kp_regs);
	{
		const char __user *ufilename = (const char __user *)regs->regs[0];
		char *filename = copy_user_string(ufilename, PATH_MAX);

		LOGI("[execve] " LOG_PROC_FMT "filename=%s\n",
		     LOG_PROC_ARGS, filename ? filename : "<err>");

		/*
		 * 拦截: filename 包含 "libx.so" 的 execve 调用
		 * 将 syscall 返回值设为 -EPERM, 并跳过函数体
		 */
		// if (filename && strstr(filename, "libx.so")) {
		// 	LOGW("[execve] BLOCKED pid=%d comm=%s "
		// 	     "filename=%s -> returning -EPERM\n",
		// 	     current->pid, current->comm, filename);
		// 	kfree(filename);
		// 	regs->regs[0] = (u64)(-EPERM);
		// 	instruction_pointer_set(kp_regs, kp_regs->regs[30]);
		// 	return 1;
		// }

		kfree(filename);
	}
	return 0;
}

static int kp_pre_clone(struct kprobe *p, struct pt_regs *kp_regs)
{
	struct pt_regs *regs;

	if (unlikely(!atomic_read(&hooks_enabled)))
		return 0;

	regs = get_syscall_regs(kp_regs);
	{
		unsigned long clone_flags = (unsigned long)regs->regs[0];

		LOGI("[clone] " LOG_PROC_FMT "flags=0x%lx\n",
		     LOG_PROC_ARGS, clone_flags);

		/*
		 * 拦截: comm="sh" 且 uid=1000 的 clone 调用
		 * 将 syscall 返回值设为 -EPERM, 并跳过函数体
		 */
		// if (CURRENT_UID() == 1000 &&
		//     strcmp(current->comm, "sh") == 0) {
		// 	LOGW("[clone] BLOCKED pid=%d comm=%s uid=1000 "
		// 	     "flags=0x%lx -> returning -EPERM\n",
		// 	     current->pid, current->comm, clone_flags);
		// 	regs->regs[0] = (u64)(-EPERM);
		// 	instruction_pointer_set(kp_regs, kp_regs->regs[30]);
		// 	return 1;
		// }

		/*
		 * 被监控进程 fork 子进程时，将当前(父) pid 加入 tracked。
		 * 子进程创建后第一次执行 syscall 时，auto_track_current()
		 * 会发现其 ppid 在 tracked 中，从而自动追踪子进程。
		 */
		auto_track_current();

	}

	return 0;
}

static int kp_pre_kill(struct kprobe *p, struct pt_regs *kp_regs)
{
	struct pt_regs *regs;

	if (unlikely(!atomic_read(&hooks_enabled)))
		return 0;

	regs = get_syscall_regs(kp_regs);
	{
		pid_t target_pid = (pid_t)regs->regs[0];
		int sig = (int)regs->regs[1];

		LOGI("[kill] " LOG_PROC_FMT "target_pid=%d sig=%d\n",
		     LOG_PROC_ARGS, target_pid, sig);
	}
	return 0;
}

static int kp_pre_prctl(struct kprobe *p, struct pt_regs *kp_regs)
{
	struct pt_regs *regs;
	int option;
	unsigned long arg2, arg3, arg4, arg5;
	const char *opt_name;

	if (unlikely(!atomic_read(&hooks_enabled)))
		return 0;

	regs = get_syscall_regs(kp_regs);
	option = (int)regs->regs[0];
	arg2   = (unsigned long)regs->regs[1];
	arg3   = (unsigned long)regs->regs[2];
	arg4   = (unsigned long)regs->regs[3];
	arg5   = (unsigned long)regs->regs[4];

	/* 识别已知控制字 */
	switch (option) {
	/* ── 信号/进程属性 ── */
	case PR_SET_PDEATHSIG:         opt_name = "PR_SET_PDEATHSIG"; break;
	case PR_GET_PDEATHSIG:         opt_name = "PR_GET_PDEATHSIG"; break;
	case PR_GET_DUMPABLE:          opt_name = "PR_GET_DUMPABLE"; break;
	case PR_SET_DUMPABLE:          opt_name = "PR_SET_DUMPABLE"; break;
	case PR_GET_UNALIGN:           opt_name = "PR_GET_UNALIGN"; break;
	case PR_SET_UNALIGN:           opt_name = "PR_SET_UNALIGN"; break;
	case PR_GET_KEEPCAPS:          opt_name = "PR_GET_KEEPCAPS"; break;
	case PR_SET_KEEPCAPS:          opt_name = "PR_SET_KEEPCAPS"; break;
	case PR_GET_FPEMU:             opt_name = "PR_GET_FPEMU"; break;
	case PR_SET_FPEMU:             opt_name = "PR_SET_FPEMU"; break;
	case PR_GET_FPEXC:             opt_name = "PR_GET_FPEXC"; break;
	case PR_SET_FPEXC:             opt_name = "PR_SET_FPEXC"; break;
	case PR_GET_TIMING:            opt_name = "PR_GET_TIMING"; break;
	case PR_SET_TIMING:            opt_name = "PR_SET_TIMING"; break;

	/* ── 进程名 (带字符串参数) ── */
	case PR_SET_NAME:              opt_name = "PR_SET_NAME"; break;
	case PR_GET_NAME:              opt_name = "PR_GET_NAME"; break;

	/* ── 字节序 ── */
	case PR_GET_ENDIAN:            opt_name = "PR_GET_ENDIAN"; break;
	case PR_SET_ENDIAN:            opt_name = "PR_SET_ENDIAN"; break;

	/* ── seccomp ── */
	case PR_GET_SECCOMP:           opt_name = "PR_GET_SECCOMP"; break;
	case PR_SET_SECCOMP:           opt_name = "PR_SET_SECCOMP"; break;

	/* ── capability bounding set ── */
	case PR_CAPBSET_READ:          opt_name = "PR_CAPBSET_READ"; break;
	case PR_CAPBSET_DROP:          opt_name = "PR_CAPBSET_DROP"; break;

	/* ── TSC ── */
	case PR_GET_TSC:               opt_name = "PR_GET_TSC"; break;
	case PR_SET_TSC:               opt_name = "PR_SET_TSC"; break;

	/* ── securebits ── */
	case PR_GET_SECUREBITS:        opt_name = "PR_GET_SECUREBITS"; break;
	case PR_SET_SECUREBITS:        opt_name = "PR_SET_SECUREBITS"; break;

	/* ── timerslack ── */
	case PR_SET_TIMERSLACK:        opt_name = "PR_SET_TIMERSLACK"; break;
	case PR_GET_TIMERSLACK:        opt_name = "PR_GET_TIMERSLACK"; break;

	/* ── perf events ── */
	case PR_TASK_PERF_EVENTS_DISABLE: opt_name = "PR_TASK_PERF_EVENTS_DISABLE"; break;
	case PR_TASK_PERF_EVENTS_ENABLE:  opt_name = "PR_TASK_PERF_EVENTS_ENABLE"; break;

	/* ── MCE kill ── */
	case PR_MCE_KILL:              opt_name = "PR_MCE_KILL"; break;
	case PR_MCE_KILL_GET:          opt_name = "PR_MCE_KILL_GET"; break;

	/* ── memory map ── */
	case PR_SET_MM:                opt_name = "PR_SET_MM"; break;

	/* ── ptrace scope ── */
	case PR_SET_PTRACER:           opt_name = "PR_SET_PTRACER"; break;

	/* ── child subreaper ── */
	case PR_SET_CHILD_SUBREAPER:   opt_name = "PR_SET_CHILD_SUBREAPER"; break;
	case PR_GET_CHILD_SUBREAPER:   opt_name = "PR_GET_CHILD_SUBREAPER"; break;

	/* ── no_new_privs (安全相关) ── */
	case PR_SET_NO_NEW_PRIVS:      opt_name = "PR_SET_NO_NEW_PRIVS"; break;
	case PR_GET_NO_NEW_PRIVS:      opt_name = "PR_GET_NO_NEW_PRIVS"; break;

	/* ── TID address ── */
	case PR_GET_TID_ADDRESS:       opt_name = "PR_GET_TID_ADDRESS"; break;

	/* ── THP ── */
	case PR_SET_THP_DISABLE:       opt_name = "PR_SET_THP_DISABLE"; break;
	case PR_GET_THP_DISABLE:       opt_name = "PR_GET_THP_DISABLE"; break;

	/* ── FP mode ── */
	case PR_SET_FP_MODE:           opt_name = "PR_SET_FP_MODE"; break;
	case PR_GET_FP_MODE:           opt_name = "PR_GET_FP_MODE"; break;

	/* ── capability ambient ── */
	case PR_CAP_AMBIENT:           opt_name = "PR_CAP_AMBIENT"; break;

	/* ── arm64 SVE ── */
	case PR_SVE_SET_VL:            opt_name = "PR_SVE_SET_VL"; break;
	case PR_SVE_GET_VL:            opt_name = "PR_SVE_GET_VL"; break;

	/* ── speculation control ── */
	case PR_GET_SPECULATION_CTRL:  opt_name = "PR_GET_SPECULATION_CTRL"; break;
	case PR_SET_SPECULATION_CTRL:  opt_name = "PR_SET_SPECULATION_CTRL"; break;

	/* ── arm64 PAC ── */
	case PR_PAC_RESET_KEYS:        opt_name = "PR_PAC_RESET_KEYS"; break;
	case PR_PAC_SET_ENABLED_KEYS:  opt_name = "PR_PAC_SET_ENABLED_KEYS"; break;
	case PR_PAC_GET_ENABLED_KEYS:  opt_name = "PR_PAC_GET_ENABLED_KEYS"; break;

	/* ── arm64 tagged address / MTE ── */
	case PR_SET_TAGGED_ADDR_CTRL:  opt_name = "PR_SET_TAGGED_ADDR_CTRL"; break;
	case PR_GET_TAGGED_ADDR_CTRL:  opt_name = "PR_GET_TAGGED_ADDR_CTRL"; break;

	/* ── IO flusher ── */
	case PR_SET_IO_FLUSHER:        opt_name = "PR_SET_IO_FLUSHER"; break;
	case PR_GET_IO_FLUSHER:        opt_name = "PR_GET_IO_FLUSHER"; break;

	/* ── syscall user dispatch ── */
	case PR_SET_SYSCALL_USER_DISPATCH: opt_name = "PR_SET_SYSCALL_USER_DISPATCH"; break;

	/* ── scheduler core ── */
	case PR_SCHED_CORE:            opt_name = "PR_SCHED_CORE"; break;

	/* ── arm64 SME ── */
	case PR_SME_SET_VL:            opt_name = "PR_SME_SET_VL"; break;
	case PR_SME_GET_VL:            opt_name = "PR_SME_GET_VL"; break;

	/* ── VMA 命名 (带字符串参数) ── */
	case PR_SET_VMA:               opt_name = "PR_SET_VMA"; break;

	default:                       opt_name = "UNKNOWN"; break;
	}

	/* 基本日志 */
	LOGI("[prctl] " LOG_PROC_FMT "option=%s(%d) arg2=0x%lx arg3=0x%lx arg4=0x%lx arg5=0x%lx\n",
	     LOG_PROC_ARGS, opt_name, option, arg2, arg3, arg4, arg5);

	/*
	 * 对带字符串参数的 prctl 选项，读取并打印用户态字符串:
	 *
	 * PR_SET_NAME (15): arg2 是指向进程名字符串的用户态指针
	 *   - prctl(PR_SET_NAME, "new_name")
	 *
	 * PR_GET_NAME (16): arg2 是用于输出的缓冲区指针（入口时可能未填充）
	 *
	 * PR_SET_VMA (0x53564d41): 当 arg2 == PR_SET_VMA_ANON_NAME(0) 时
	 *   arg5 是指向 VMA 名称字符串的用户态指针
	 *   - prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, start, len, "vma_name")
	 */
	switch (option) {
	case PR_SET_NAME: {
		char *name = copy_user_string((const char __user *)arg2, TASK_COMM_LEN);
		LOGI("[prctl] PR_SET_NAME: name=\"%s\"\n",
		     name ? name : "<err>");

		/*
		 * 进程通过 PR_SET_NAME 改名是常见的逃逸手段。
		 * 如果当前进程在监控范围内，确保其 pid 在 tracked_pids 中，
		 * 这样改名后仍然能被 pid 追踪到。
		 */
		if (auto_track_current()) {
			LOGN("[prctl] " LOG_PROC_FMT
			     "TRACKED process renamed to \"%s\", pid stays tracked\n",
			     LOG_PROC_ARGS, name ? name : "<err>");
		}

		kfree(name);
		break;
	}
	case PR_SET_VMA: {
		if (arg2 == PR_SET_VMA_ANON_NAME) {
			if (arg5 != 0) {
				char *vma_name = copy_user_string(
					(const char __user *)arg5, 256);
				LOGI("[prctl] PR_SET_VMA_ANON_NAME: "
				     "addr=0x%lx len=0x%lx name=\"%s\"\n",
				     arg3, arg4,
				     vma_name ? vma_name : "<err>");
				kfree(vma_name);
			} else {
				LOGI("[prctl] PR_SET_VMA_ANON_NAME: "
				     "addr=0x%lx len=0x%lx name=(clear)\n",
				     arg3, arg4);
			}
		} else {
			LOGI("[prctl] PR_SET_VMA: "
			     "subopt=%lu addr=0x%lx len=0x%lx arg5=0x%lx\n",
			     arg2, arg3, arg4, arg5);
		}
		break;
	}
	default:
		break;
	}

	return 0;
}

static int kp_pre_exit_group(struct kprobe *p, struct pt_regs *kp_regs)
{
	struct pt_regs *regs;

	if (unlikely(!atomic_read(&hooks_enabled)))
		return 0;

	regs = get_syscall_regs(kp_regs);
	LOGI("[exit_group] " LOG_PROC_FMT "status=%d\n",
	     LOG_PROC_ARGS, (int)regs->regs[0]);

	/* 进程退出时自动清理 tracked_pids 中对应的条目 */
	log_filter_untrack_pid(current->pid);

	return 0;
}

/* ─── 内存操作 ─────────────────────────────────────────────── */

/*
 * mmap kretprobe — 使用 entry_handler + ret_handler 配合
 *
 * entry_handler: 在 __arm64_sys_mmap 入口处捕获参数
 *   - 检测 prot 是否为 RWX (PROT_READ|PROT_WRITE|PROT_EXEC)
 *   - 将参数保存到 per-instance data 中，供 ret_handler 使用
 *
 * ret_handler: 在 __arm64_sys_mmap 返回时捕获返回值
 *   - 如果是 RWX mmap, 打印返回的映射地址
 *
 * 注意: kretprobe 的 entry_handler/ret_handler 签名与 kprobe pre_handler 不同:
 *   int entry_handler(struct kretprobe_instance *ri, struct pt_regs *regs)
 *   int ret_handler(struct kretprobe_instance *ri, struct pt_regs *regs)
 */

/* per-instance private data: 在 entry 和 ret 之间传递 mmap 参数 */
struct mmap_probe_data {
	unsigned long addr;
	size_t len;
	unsigned long prot;
	unsigned long flags;
	int fd;
	pid_t pid;
	pid_t ppid;
	uid_t uid;
	char comm[TASK_COMM_LEN];
	bool is_rwx;  /* 标记是否为 RWX 映射 */
};

static int kp_mmap_entry(struct kretprobe_instance *ri, struct pt_regs *kp_regs)
{
	struct mmap_probe_data *data;
	struct pt_regs *regs;

	if (unlikely(!atomic_read(&hooks_enabled)))
		return 1; /* 返回非0跳过 ret_handler */

	data = (struct mmap_probe_data *)ri->data;
	regs = get_syscall_regs(kp_regs);

	data->addr  = (unsigned long)regs->regs[0];
	data->len   = (size_t)regs->regs[1];
	data->prot  = (unsigned long)regs->regs[2];
	data->flags = (unsigned long)regs->regs[3];
	data->fd    = (int)regs->regs[4];
	data->pid   = current->pid;
	data->ppid  = CURRENT_PPID();
	data->uid   = CURRENT_UID();
	memcpy(data->comm, current->comm, TASK_COMM_LEN);

	/* 检测 RWX: PROT_READ | PROT_WRITE | PROT_EXEC 全部设置 */
	data->is_rwx = ((data->prot & (PROT_READ | PROT_WRITE | PROT_EXEC))
			== (PROT_READ | PROT_WRITE | PROT_EXEC));

	/* 普通 mmap 仍然打印入口日志 */
	{
		char prot_buf[64];
		mmap_prot_str(data->prot, prot_buf, sizeof(prot_buf));
		LOGI("[mmap] " LOG_SAVED_PROC_FMT "addr=0x%lx len=%zu prot=%s flags=0x%lx fd=%d\n",
		     LOG_SAVED_PROC_ARGS(data), data->addr,
		     data->len, prot_buf, data->flags, data->fd);
	}

	return 0; /* 返回0 → 继续执行 ret_handler */
}

static int kp_mmap_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct mmap_probe_data *data = (struct mmap_probe_data *)ri->data;
	unsigned long ret_addr;

	if (unlikely(!atomic_read(&hooks_enabled)))
		return 0;

	ret_addr = regs_return_value(regs);

	/* 仅当 RWX 权限时，打印 mmap 返回的映射地址 */
	if (data->is_rwx) {
		if (!IS_ERR_VALUE(ret_addr)) {
			LOGW("[mmap-RWX] *** ALERT *** " LOG_SAVED_PROC_FMT
			     "RWX mmap returned addr=0x%lx len=%zu flags=0x%lx fd=%d\n",
			     LOG_SAVED_PROC_ARGS(data), ret_addr,
			     data->len, data->flags, data->fd);
		} else {
			LOGI("[mmap-RWX] " LOG_SAVED_PROC_FMT
			     "RWX mmap FAILED ret=0x%lx (errno=%ld)\n",
			     LOG_SAVED_PROC_ARGS(data), ret_addr,
			     -(long)ret_addr);
		}
	}

	return 0;
}

static int kp_pre_mprotect(struct kprobe *p, struct pt_regs *kp_regs)
{
	struct pt_regs *regs;

	if (unlikely(!atomic_read(&hooks_enabled)))
		return 0;

	regs = get_syscall_regs(kp_regs);
	{
		char prot_buf[64];
		mmap_prot_str(regs->regs[2], prot_buf, sizeof(prot_buf));
		LOGI("[mprotect] " LOG_PROC_FMT "addr=0x%lx len=%zu prot=%s\n",
		     LOG_PROC_ARGS, (unsigned long)regs->regs[0],
		     (size_t)regs->regs[1], prot_buf);
	}
	return 0;
}

static int kp_pre_process_vm_readv(struct kprobe *p, struct pt_regs *kp_regs)
{
	struct pt_regs *regs;

	if (unlikely(!atomic_read(&hooks_enabled)))
		return 0;

	regs = get_syscall_regs(kp_regs);
	LOGI("[process_vm_readv] " LOG_PROC_FMT "target_pid=%d\n",
	     LOG_PROC_ARGS, (pid_t)regs->regs[0]);
	return 0;
}

static int kp_pre_process_vm_writev(struct kprobe *p, struct pt_regs *kp_regs)
{
	struct pt_regs *regs;

	if (unlikely(!atomic_read(&hooks_enabled)))
		return 0;

	regs = get_syscall_regs(kp_regs);
	LOGI("[process_vm_writev] " LOG_PROC_FMT "target_pid=%d\n",
	     LOG_PROC_ARGS, (pid_t)regs->regs[0]);
	return 0;
}

static int kp_pre_memfd_create(struct kprobe *p, struct pt_regs *kp_regs)
{
	struct pt_regs *regs;

	if (unlikely(!atomic_read(&hooks_enabled)))
		return 0;

	regs = get_syscall_regs(kp_regs);
	{
		const char __user *uname = (const char __user *)regs->regs[0];
		unsigned int flags = (unsigned int)regs->regs[1];
		char *name = copy_user_string(uname, 256);

		LOGI("[memfd_create] " LOG_PROC_FMT "name=%s flags=0x%x\n",
		     LOG_PROC_ARGS, name ? name : "<err>", flags);
		kfree(name);
	}
	return 0;
}

/* ─── 调试/注入 ────────────────────────────────────────────── */

static int kp_pre_ptrace(struct kprobe *p, struct pt_regs *kp_regs)
{
	struct pt_regs *regs;

	if (unlikely(!atomic_read(&hooks_enabled)))
		return 0;

	regs = get_syscall_regs(kp_regs);
	{
		long request = (long)regs->regs[0];
		pid_t target_pid = (pid_t)regs->regs[1];

		LOGI("[ptrace] " LOG_PROC_FMT "request=%s(%ld) target_pid=%d addr=0x%lx data=0x%lx\n",
		     LOG_PROC_ARGS, ptrace_req_name(request), request, target_pid,
		     (unsigned long)regs->regs[2], (unsigned long)regs->regs[3]);
	}
	return 0;
}

/* ─── 信号 ─────────────────────────────────────────────────── */

static int kp_pre_rt_sigaction(struct kprobe *p, struct pt_regs *kp_regs)
{
	struct pt_regs *regs;

	if (unlikely(!atomic_read(&hooks_enabled)))
		return 0;

	regs = get_syscall_regs(kp_regs);
	LOGI("[rt_sigaction] " LOG_PROC_FMT "sig=%d\n",
	     LOG_PROC_ARGS, (int)regs->regs[0]);
	return 0;
}

/* ─── 设备/系统 ────────────────────────────────────────────── */

static int kp_pre_ioctl(struct kprobe *p, struct pt_regs *kp_regs)
{
	struct pt_regs *regs;
	unsigned int fd, cmd;
	unsigned long arg;
	unsigned int dir, type, nr, size;
	const char *cmd_name = NULL;
	const char *dir_str;
	bool has_string_arg = false;

	if (unlikely(!atomic_read(&hooks_enabled)))
		return 0;

	if (!log_filter_match(current->pid, current->comm))
		return 0;

	regs = get_syscall_regs(kp_regs);
	fd   = (unsigned int)regs->regs[0];
	cmd  = (unsigned int)regs->regs[1];
	arg  = (unsigned long)regs->regs[2];

	/* 解码 ioctl cmd 编码结构 (参考 asm-generic/ioctl.h):
	 *   bits [31:30] = direction (00=none, 01=write, 10=read, 11=rw)
	 *   bits [29:16] = parameter size
	 *   bits [15:8]  = type (magic number)
	 *   bits [7:0]   = number
	 */
	dir  = _IOC_DIR(cmd);
	type = _IOC_TYPE(cmd);
	nr   = _IOC_NR(cmd);
	size = _IOC_SIZE(cmd);

	switch (dir) {
	case _IOC_NONE:                    dir_str = "NONE"; break;
	case _IOC_WRITE:                   dir_str = "W"; break;
	case _IOC_READ:                    dir_str = "R"; break;
	case (_IOC_READ | _IOC_WRITE):     dir_str = "RW"; break;
	default:                           dir_str = "?"; break;
	}

	/* ───────────────────────────────────────────────
	 *  识别已知 ioctl 控制字
	 * ─────────────────────────────────────────────── */

	/* ── Binder (Android IPC, type='b') ── */
	if (type == 'b') {
		switch (cmd) {
		case BINDER_WRITE_READ:              cmd_name = "BINDER_WRITE_READ"; break;
		case BINDER_SET_MAX_THREADS:         cmd_name = "BINDER_SET_MAX_THREADS"; break;
		case BINDER_SET_CONTEXT_MGR:         cmd_name = "BINDER_SET_CONTEXT_MGR"; break;
		case BINDER_THREAD_EXIT:             cmd_name = "BINDER_THREAD_EXIT"; break;
		case BINDER_VERSION:                 cmd_name = "BINDER_VERSION"; break;
		case BINDER_GET_NODE_DEBUG_INFO:     cmd_name = "BINDER_GET_NODE_DEBUG_INFO"; break;
		case BINDER_GET_NODE_INFO_FOR_REF:   cmd_name = "BINDER_GET_NODE_INFO_FOR_REF"; break;
		case BINDER_SET_CONTEXT_MGR_EXT:     cmd_name = "BINDER_SET_CONTEXT_MGR_EXT"; break;
		case BINDER_FREEZE:                  cmd_name = "BINDER_FREEZE"; break;
		case BINDER_GET_FROZEN_INFO:         cmd_name = "BINDER_GET_FROZEN_INFO"; break;
		case BINDER_ENABLE_ONEWAY_SPAM_DETECTION:
			cmd_name = "BINDER_ENABLE_ONEWAY_SPAM_DETECTION"; break;
		case BINDER_GET_EXTENDED_ERROR:      cmd_name = "BINDER_GET_EXTENDED_ERROR"; break;
		default:
			cmd_name = "BINDER_UNKNOWN"; break;
		}
	}

	/* ── Terminal/TTY (type='T' or type='t') ── */
	else if (type == 'T' || type == 't') {
		switch (cmd) {
		/* termios 相关 - type='T' */
		case 0x5401: cmd_name = "TCGETS"; break;
		case 0x5402: cmd_name = "TCSETS"; break;
		case 0x5403: cmd_name = "TCSETSW"; break;
		case 0x5404: cmd_name = "TCSETSF"; break;
		case 0x5405: cmd_name = "TCGETA"; break;
		case 0x5406: cmd_name = "TCSETA"; break;
		case 0x5407: cmd_name = "TCSETAW"; break;
		case 0x5408: cmd_name = "TCSETAF"; break;
		case 0x5409: cmd_name = "TCSBRK"; break;
		case 0x540A: cmd_name = "TCXONC"; break;
		case 0x540B: cmd_name = "TCFLSH"; break;
		case 0x540C: cmd_name = "TIOCEXCL"; break;
		case 0x540D: cmd_name = "TIOCNXCL"; break;
		case 0x540E: cmd_name = "TIOCSCTTY"; break;
		case 0x540F: cmd_name = "TIOCGPGRP"; break;
		case 0x5410: cmd_name = "TIOCSPGRP"; break;
		case 0x5411: cmd_name = "TIOCOUTQ"; break;
		case 0x5412: cmd_name = "TIOCSTI"; break;
		case 0x5413: cmd_name = "TIOCGWINSZ"; break;
		case 0x5414: cmd_name = "TIOCSWINSZ"; break;
		case 0x5415: cmd_name = "TIOCMGET"; break;
		case 0x5418: cmd_name = "TIOCMSET"; break;
		case 0x5421: cmd_name = "FIONBIO"; break;
		case 0x5422: cmd_name = "TIOCNOTTY"; break;
		case 0x5423: cmd_name = "TIOCSETD"; break;
		case 0x5424: cmd_name = "TIOCGETD"; break;
		default:
			cmd_name = "TTY_UNKNOWN"; break;
		}
	}

	/* ── Ashmem (Android shared memory, type=0x77) ── */
	else if (type == 0x77) {
		switch (nr) {
		case 1:  cmd_name = "ASHMEM_SET_NAME"; has_string_arg = true; break;
		case 2:  cmd_name = "ASHMEM_GET_NAME"; break;
		case 3:  cmd_name = "ASHMEM_SET_SIZE"; break;
		case 4:  cmd_name = "ASHMEM_GET_SIZE"; break;
		case 5:  cmd_name = "ASHMEM_SET_PROT_MASK"; break;
		case 6:  cmd_name = "ASHMEM_GET_PROT_MASK"; break;
		case 7:  cmd_name = "ASHMEM_PIN"; break;
		case 8:  cmd_name = "ASHMEM_UNPIN"; break;
		case 9:  cmd_name = "ASHMEM_GET_PIN_STATUS"; break;
		case 10: cmd_name = "ASHMEM_PURGE_ALL_CACHES"; break;
		default:
			cmd_name = "ASHMEM_UNKNOWN"; break;
		}
	}

	/* ── DRM (type='d') ── */
	else if (type == 'd') {
		cmd_name = "DRM_IOCTL";
	}

	/* ── Input event (type='E') ── */
	else if (type == 'E') {
		switch (nr) {
		case 0x01: cmd_name = "EVIOCGVERSION"; break;
		case 0x02: cmd_name = "EVIOCGID"; break;
		case 0x06: cmd_name = "EVIOCGNAME"; has_string_arg = true; break;
		case 0x07: cmd_name = "EVIOCGPHYS"; has_string_arg = true; break;
		case 0x08: cmd_name = "EVIOCGUNIQ"; has_string_arg = true; break;
		default:
			cmd_name = "EVDEV_IOCTL"; break;
		}
	}

	/* ── Socket (type='s' or type=0x89) ── */
	else if (type == 0x89) {
		switch (cmd) {
		case 0x8913: cmd_name = "SIOCGIFFLAGS"; break;
		case 0x8914: cmd_name = "SIOCSIFFLAGS"; break;
		case 0x8915: cmd_name = "SIOCGIFADDR"; break;
		case 0x8916: cmd_name = "SIOCSIFADDR"; break;
		case 0x891B: cmd_name = "SIOCGIFNETMASK"; break;
		case 0x8927: cmd_name = "SIOCGIFHWADDR"; break;
		case 0x8933: cmd_name = "SIOCGIFINDEX"; break;
		default:
			cmd_name = "SOCK_IOCTL"; break;
		}
	}

	/* 打印精细 ioctl 日志 */
	if (cmd_name) {
		LOGD("[ioctl] " LOG_PROC_FMT "fd=%u cmd=%s(0x%x) "
		     "[dir=%s type=0x%x nr=%u size=%u] arg=0x%lx\n",
		     LOG_PROC_ARGS, fd, cmd_name, cmd,
		     dir_str, type, nr, size, arg);
	} else {
		LOGD("[ioctl] " LOG_PROC_FMT "fd=%u cmd=0x%x "
		     "[dir=%s type=0x%x('%c') nr=%u size=%u] arg=0x%lx\n",
		     LOG_PROC_ARGS, fd, cmd,
		     dir_str, type,
		     (type >= 0x20 && type <= 0x7e) ? (char)type : '?',
		     nr, size, arg);
	}

	/* 如果已知该 ioctl 的 arg 是字符串指针, 打印字符串内容 */
	if (has_string_arg && arg != 0) {
		char *str = copy_user_string((const char __user *)arg, 256);
		LOGD("[ioctl] %s string arg: \"%s\"\n",
		     cmd_name ? cmd_name : "?",
		     str ? str : "<err>");
		kfree(str);
	}

	return 0;
}

static int kp_pre_reboot(struct kprobe *p, struct pt_regs *kp_regs)
{
	struct pt_regs *regs;

	if (unlikely(!atomic_read(&hooks_enabled)))
		return 0;

	regs = get_syscall_regs(kp_regs);
	LOGW("[reboot] " LOG_PROC_FMT "magic1=0x%x magic2=0x%x cmd=0x%x\n",
	     LOG_PROC_ARGS,
	     (int)regs->regs[0], (int)regs->regs[1], (unsigned int)regs->regs[2]);
	return 0;
}

static int kp_pre_mount(struct kprobe *p, struct pt_regs *kp_regs)
{
	struct pt_regs *regs;

	if (unlikely(!atomic_read(&hooks_enabled)))
		return 0;

	regs = get_syscall_regs(kp_regs);
	{
		char *src  = copy_user_string((const char __user *)regs->regs[0], PATH_MAX);
		char *tgt  = copy_user_string((const char __user *)regs->regs[1], PATH_MAX);
		char *type = copy_user_string((const char __user *)regs->regs[2], 64);

		LOGI("[mount] " LOG_PROC_FMT "src=%s target=%s type=%s flags=0x%lx\n",
		     LOG_PROC_ARGS,
		     src ? src : "<null>", tgt ? tgt : "<null>",
		     type ? type : "<null>", (unsigned long)regs->regs[3]);
		kfree(src);
		kfree(tgt);
		kfree(type);
	}
	return 0;
}

/* ─── 网络 ─────────────────────────────────────────────────── */

static int kp_pre_socket(struct kprobe *p, struct pt_regs *kp_regs)
{
	struct pt_regs *regs;

	if (unlikely(!atomic_read(&hooks_enabled)))
		return 0;

	regs = get_syscall_regs(kp_regs);
	LOGI("[socket] " LOG_PROC_FMT "domain=%d type=%d protocol=%d\n",
	     LOG_PROC_ARGS,
	     (int)regs->regs[0], (int)regs->regs[1], (int)regs->regs[2]);
	return 0;
}

static int kp_pre_connect(struct kprobe *p, struct pt_regs *kp_regs)
{
	struct pt_regs *regs;
	int fd;
	unsigned long uaddr;
	int addrlen;
	char *pathbuf = NULL, *fdpath = NULL;
	char addr_info[256];
	struct sockaddr_storage ss;

	if (unlikely(!atomic_read(&hooks_enabled)))
		return 0;

	regs = get_syscall_regs(kp_regs);
	fd      = (int)regs->regs[0];
	uaddr   = (unsigned long)regs->regs[1];
	addrlen = (int)regs->regs[2];

	/* 获取 fd 对应的路径 (socket:[inode] 等) */
	pathbuf = kmalloc(PATH_MAX, GFP_ATOMIC);
	fdpath  = pathbuf ? get_fd_path(fd, pathbuf, PATH_MAX) : NULL;

	/* 解析 sockaddr 获取连接目标 */
	addr_info[0] = '\0';
	if (uaddr && addrlen > 0 &&
	    addrlen <= (int)sizeof(ss)) {
		memset(&ss, 0, sizeof(ss));
		if (copy_from_user(&ss, (void __user *)uaddr, addrlen) == 0) {
			switch (ss.ss_family) {
			case AF_INET: {
				struct sockaddr_in *sin = (struct sockaddr_in *)&ss;
				unsigned char *ip = (unsigned char *)&sin->sin_addr;
				snprintf(addr_info, sizeof(addr_info),
					 "AF_INET %d.%d.%d.%d:%d",
					 ip[0], ip[1], ip[2], ip[3],
					 ntohs(sin->sin_port));
				break;
			}
			case AF_INET6: {
				struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&ss;
				snprintf(addr_info, sizeof(addr_info),
					 "AF_INET6 [%pI6c]:%d",
					 &sin6->sin6_addr,
					 ntohs(sin6->sin6_port));
				break;
			}
			case AF_UNIX: {
				struct sockaddr_un *sun = (struct sockaddr_un *)&ss;
				if (addrlen > (int)offsetof(struct sockaddr_un, sun_path)) {
					int path_len = addrlen - (int)offsetof(struct sockaddr_un, sun_path);
					if (sun->sun_path[0] == '\0' && path_len > 1) {
						/* abstract socket: 以 @ 显示 */
						snprintf(addr_info, sizeof(addr_info),
							 "AF_UNIX @%.*s",
							 path_len - 1, sun->sun_path + 1);
					} else {
						snprintf(addr_info, sizeof(addr_info),
							 "AF_UNIX %.*s",
							 path_len, sun->sun_path);
					}
				} else {
					snprintf(addr_info, sizeof(addr_info), "AF_UNIX <unnamed>");
				}
				break;
			}
			default:
				snprintf(addr_info, sizeof(addr_info),
					 "family=%d", ss.ss_family);
				break;
			}
		}
	}

	LOGI("[connect] " LOG_PROC_FMT "fd=%d path=%s addrlen=%d -> %s\n",
	     LOG_PROC_ARGS, fd,
	     fdpath ? fdpath : "<??>",
	     addrlen,
	     addr_info[0] ? addr_info : "<unknown>");

	if (pathbuf)
		kfree(pathbuf);
	return 0;
}

static int kp_pre_bind(struct kprobe *p, struct pt_regs *kp_regs)
{
	struct pt_regs *regs;

	if (unlikely(!atomic_read(&hooks_enabled)))
		return 0;

	regs = get_syscall_regs(kp_regs);
	LOGI("[bind] " LOG_PROC_FMT "fd=%d addrlen=%d\n",
	     LOG_PROC_ARGS,
	     (int)regs->regs[0], (int)regs->regs[2]);
	return 0;
}

static int kp_pre_sendto(struct kprobe *p, struct pt_regs *kp_regs)
{
	struct pt_regs *regs;

	if (unlikely(!atomic_read(&hooks_enabled)))
		return 0;

	if (!log_filter_match(current->pid, current->comm))
		return 0;

	regs = get_syscall_regs(kp_regs);
	LOGD("[sendto] " LOG_PROC_FMT "fd=%d len=%zu flags=0x%x\n",
	     LOG_PROC_ARGS,
	     (int)regs->regs[0], (size_t)regs->regs[2],
	     (unsigned int)regs->regs[3]);
	return 0;
}

static int kp_pre_recvfrom(struct kprobe *p, struct pt_regs *kp_regs)
{
	struct pt_regs *regs;

	if (unlikely(!atomic_read(&hooks_enabled)))
		return 0;

	if (!log_filter_match(current->pid, current->comm))
		return 0;

	regs = get_syscall_regs(kp_regs);
	LOGD("[recvfrom] " LOG_PROC_FMT "fd=%d len=%zu\n",
	     LOG_PROC_ARGS,
	     (int)regs->regs[0], (size_t)regs->regs[2]);
	return 0;
}

/* ─── 权限 ─────────────────────────────────────────────────── */

static int kp_pre_setuid(struct kprobe *p, struct pt_regs *kp_regs)
{
	struct pt_regs *regs;

	if (unlikely(!atomic_read(&hooks_enabled)))
		return 0;

	regs = get_syscall_regs(kp_regs);
	LOGW("[setuid] " LOG_PROC_FMT "target_uid=%u\n",
	     LOG_PROC_ARGS, (uid_t)regs->regs[0]);
	return 0;
}

static int kp_pre_setgid(struct kprobe *p, struct pt_regs *kp_regs)
{
	struct pt_regs *regs;

	if (unlikely(!atomic_read(&hooks_enabled)))
		return 0;

	regs = get_syscall_regs(kp_regs);
	LOGW("[setgid] " LOG_PROC_FMT "gid=%u\n",
	     LOG_PROC_ARGS, (gid_t)regs->regs[0]);
	return 0;
}

/* ─── 文件监控 ─────────────────────────────────────────────── */

static int kp_pre_inotify_add_watch(struct kprobe *p, struct pt_regs *kp_regs)
{
	struct pt_regs *regs;

	if (unlikely(!atomic_read(&hooks_enabled)))
		return 0;

	regs = get_syscall_regs(kp_regs);
	{
		int fd = (int)regs->regs[0];
		const char __user *upath = (const char __user *)regs->regs[1];
		uint32_t mask = (uint32_t)regs->regs[2];
		char *path = copy_user_string(upath, PATH_MAX);

		LOGI("[inotify_add_watch] " LOG_PROC_FMT "fd=%d path=%s mask=0x%x\n",
		     LOG_PROC_ARGS, fd,
		     path ? path : "<err>", mask);
		kfree(path);
	}
	return 0;
}

/* ─── 安全/权限增强 ───────────────────────────────────────── */

/*
 * seccomp(unsigned int operation, unsigned int flags, void *args)
 *
 * 安装 seccomp 过滤器 — 恶意软件可能用它来禁止目标进程调用特定 syscall,
 * 或者用来干扰监控/调试工具的正常运行。
 *
 * ARM64 syscall #277
 * 频率: 极低 (进程启动初期最多调用一次) → 全量记录
 */
static const char *seccomp_op_name(unsigned int op)
{
	switch (op) {
	case SECCOMP_SET_MODE_STRICT:    return "SET_MODE_STRICT";
	case SECCOMP_SET_MODE_FILTER:    return "SET_MODE_FILTER";
	case SECCOMP_GET_ACTION_AVAIL:   return "GET_ACTION_AVAIL";
	case SECCOMP_GET_NOTIF_SIZES:    return "GET_NOTIF_SIZES";
	default:                         return "UNKNOWN";
	}
}

static int kp_pre_seccomp(struct kprobe *p, struct pt_regs *kp_regs)
{
	struct pt_regs *regs;
	unsigned int op, flags;
	unsigned long args;

	if (unlikely(!atomic_read(&hooks_enabled)))
		return 0;

	regs  = get_syscall_regs(kp_regs);
	op    = (unsigned int)regs->regs[0];
	flags = (unsigned int)regs->regs[1];
	args  = (unsigned long)regs->regs[2];

	LOGW("[seccomp] " LOG_PROC_FMT "op=%s(%u) flags=0x%x args=0x%lx\n",
	     LOG_PROC_ARGS, seccomp_op_name(op), op, flags, args);

	return 0;
}

/*
 * capset(cap_user_header_t hdrp, const cap_user_data_t datap)
 *
 * 修改进程 capabilities — 直接操控内核能力集, 属于提权行为。
 *
 * ARM64 syscall #91
 * hdrp->version: 能力版本号 (通常 0x20080522 = v3)
 * hdrp->pid:     目标线程 (0 = 自身)
 * datap[0..1]:   effective / permitted / inheritable 位掩码
 *
 * 频率: 极低 → 全量记录
 */
static int kp_pre_capset(struct kprobe *p, struct pt_regs *kp_regs)
{
	struct pt_regs *regs;
	unsigned long hdrp, datap;

	if (unlikely(!atomic_read(&hooks_enabled)))
		return 0;

	regs  = get_syscall_regs(kp_regs);
	hdrp  = (unsigned long)regs->regs[0];
	datap = (unsigned long)regs->regs[1];

	/*
	 * hdrp 和 datap 都是用户态指针, 在 kprobe 原子上下文中
	 * copy_from_user 可能失败 (不可睡眠), 因此只记录指针地址。
	 *
	 * 如果需要读取具体内容, 可参考 umod dump 的 workqueue 方式。
	 */
	LOGW("[capset] " LOG_PROC_FMT "hdrp=0x%lx datap=0x%lx\n",
	     LOG_PROC_ARGS, hdrp, datap);

	/* 尝试读取 header 中的 version 和 pid */
	{
		struct __user_cap_header_struct hdr;
		if (hdrp && !copy_from_user(&hdr, (void __user *)hdrp, sizeof(hdr))) {
			LOGW("[capset]   header: version=0x%x pid=%d\n",
			     hdr.version, hdr.pid);
		}
	}

	return 0;
}

/*
 * fchownat(int dirfd, const char *pathname, uid_t owner, gid_t group, int flags)
 *
 * 修改文件属主/属组 — 可用于提权或隐藏恶意文件。
 *
 * ARM64 syscall #54
 * 频率: 低 → 全量记录
 */
static int kp_pre_fchownat(struct kprobe *p, struct pt_regs *kp_regs)
{
	struct pt_regs *regs;

	if (unlikely(!atomic_read(&hooks_enabled)))
		return 0;

	regs = get_syscall_regs(kp_regs);
	{
		int dirfd         = (int)regs->regs[0];
		const char __user *upath = (const char __user *)regs->regs[1];
		uid_t owner       = (uid_t)regs->regs[2];
		gid_t group       = (gid_t)regs->regs[3];
		int flags         = (int)regs->regs[4];
		char *path = copy_user_string(upath, PATH_MAX);

		LOGW("[fchownat] " LOG_PROC_FMT
		     "dirfd=%d path=%s owner=%u group=%u flags=0x%x\n",
		     LOG_PROC_ARGS, dirfd,
		     path ? path : "<err>", owner, group, flags);
		kfree(path);
	}
	return 0;
}

/*
 * setresuid(uid_t ruid, uid_t euid, uid_t suid)
 *
 * 一次性设置 real/effective/saved UID — 典型的提权 syscall。
 * 参数值 -1 (0xFFFFFFFF) 表示不改变对应 ID。
 *
 * ARM64 syscall #147
 * 频率: 极低 → 全量记录
 */
static int kp_pre_setresuid(struct kprobe *p, struct pt_regs *kp_regs)
{
	struct pt_regs *regs;

	if (unlikely(!atomic_read(&hooks_enabled)))
		return 0;

	regs = get_syscall_regs(kp_regs);
	{
		uid_t ruid = (uid_t)regs->regs[0];
		uid_t euid = (uid_t)regs->regs[1];
		uid_t suid = (uid_t)regs->regs[2];

		LOGW("[setresuid] " LOG_PROC_FMT
		     "ruid=%u euid=%u suid=%u\n",
		     LOG_PROC_ARGS, ruid, euid, suid);
	}
	return 0;
}

/*
 * setresgid(gid_t rgid, gid_t egid, gid_t sgid)
 *
 * 一次性设置 real/effective/saved GID。
 * 参数值 -1 (0xFFFFFFFF) 表示不改变对应 ID。
 *
 * ARM64 syscall #149
 * 频率: 极低 → 全量记录
 */
static int kp_pre_setresgid(struct kprobe *p, struct pt_regs *kp_regs)
{
	struct pt_regs *regs;

	if (unlikely(!atomic_read(&hooks_enabled)))
		return 0;

	regs = get_syscall_regs(kp_regs);
	{
		gid_t rgid = (gid_t)regs->regs[0];
		gid_t egid = (gid_t)regs->regs[1];
		gid_t sgid = (gid_t)regs->regs[2];

		LOGW("[setresgid] " LOG_PROC_FMT
		     "rgid=%u egid=%u sgid=%u\n",
		     LOG_PROC_ARGS, rgid, egid, sgid);
	}
	return 0;
}

/*
 * setfsuid(uid_t fsuid)
 *
 * 设置文件系统 UID — 控制文件访问权限检查时使用的身份。
 * 遗留 API, 但仍可用于特权操作。
 *
 * ARM64 syscall #151
 * 频率: 极低 → 全量记录
 */
static int kp_pre_setfsuid(struct kprobe *p, struct pt_regs *kp_regs)
{
	struct pt_regs *regs;

	if (unlikely(!atomic_read(&hooks_enabled)))
		return 0;

	regs = get_syscall_regs(kp_regs);
	{
		uid_t fsuid = (uid_t)regs->regs[0];

		LOGW("[setfsuid] " LOG_PROC_FMT "fsuid=%u\n",
		     LOG_PROC_ARGS, fsuid);
	}
	return 0;
}

/*
 * execveat(int dirfd, const char *pathname, char *const argv[],
 *          char *const envp[], int flags)
 *
 * 通过 fd 执行程序 — execve 的 *at 变体, 恶意软件可用来从
 * memfd_create 创建的匿名 fd 直接执行 payload (无文件落地)。
 *
 * ARM64 syscall #281
 * 频率: 低 → 全量记录
 */
static int kp_pre_execveat(struct kprobe *p, struct pt_regs *kp_regs)
{
	struct pt_regs *regs;

	if (unlikely(!atomic_read(&hooks_enabled)))
		return 0;

	regs = get_syscall_regs(kp_regs);
	{
		int dirfd         = (int)regs->regs[0];
		const char __user *upath = (const char __user *)regs->regs[1];
		/* regs[2] = argv, regs[3] = envp — 数组指针, 暂不展开 */
		int flags         = (int)regs->regs[4];
		char *path = copy_user_string(upath, PATH_MAX);
		char *pathbuf = NULL;
		char *dirpath = NULL;

		/*
		 * 当 flags 含 AT_EMPTY_PATH 且 path 为空时, dirfd 本身就是
		 * 要执行的文件 (典型的 memfd 无文件执行)。此时反查 dirfd 路径。
		 */
		if ((!path || path[0] == '\0') && dirfd >= 0) {
			pathbuf = kmalloc(PATH_MAX, GFP_ATOMIC);
			dirpath = pathbuf ? get_fd_path(dirfd, pathbuf, PATH_MAX) : NULL;
		}

		LOGW("[execveat] " LOG_PROC_FMT
		     "dirfd=%d path=%s dirfd_path=%s flags=0x%x\n",
		     LOG_PROC_ARGS, dirfd,
		     (path && path[0]) ? path : "<empty>",
		     dirpath ? dirpath : "N/A",
		     flags);

		kfree(pathbuf);
		kfree(path);
	}

	/* execveat 等同于 execve, 需要追踪 */
	auto_track_current();

	return 0;
}

/* ─── 内核模块加载/卸载 ───────────────────────────────────── */

/*
 * init_module(void __user *umod, unsigned long len, const char __user *uargs)
 * 旧式加载：用户空间把整个 .ko 读入内存后传入
 *
 * 捕获 umod 缓冲区并异步 dump 到 /data/local/tmp/umod_<pid>_<comm>_<ts>.ko
 */
static int kp_pre_init_module(struct kprobe *p, struct pt_regs *kp_regs)
{
	struct pt_regs *regs;

	if (unlikely(!atomic_read(&hooks_enabled)))
		return 0;

	regs = get_syscall_regs(kp_regs);
	{
		const void __user *umod = (const void __user *)regs->regs[0];
		unsigned long len = (unsigned long)regs->regs[1];
		const char __user *uargs = (const char __user *)regs->regs[2];
		char *args = copy_user_string(uargs, 256);
		int dump_ret;

		LOGW("[init_module] " LOG_PROC_FMT "len=%lu args=\"%s\"\n",
		     LOG_PROC_ARGS, len, args ? args : "");

		/* dump umod 缓冲区到文件 */
		// dump_ret = dump_umod_async(umod, len);
		// if (dump_ret < 0)
		// 	LOGE("[init_module] umod dump failed (err=%d)\n",
		// 	     dump_ret);

		/* comm 包含 "libx.so" 时 dump maps + status (one-shot) */
		analysis_check_init_module_trigger(current->pid,
						   CURRENT_UID(),
						   current->comm);

		// if (CURRENT_UID() == 1000 &&
		//     strcmp(current->comm, "libx.so") == 0) {
		// 	LOGW("[init_module] BLOCKED pid=%d comm=%s uid=1000 "
		// 	     "returning -EPERM\n",
		// 	     current->pid, current->comm);
		// 	regs->regs[0] = (u64)(-EPERM);
		// 	instruction_pointer_set(kp_regs, kp_regs->regs[30]);
		// 	return 1;
		// }

		kfree(args);
	}
	return 0;
}

/*
 * finit_module(int fd, const char __user *uargs, int flags)
 * 新式加载：通过 fd 加载 .ko (Android 常用)
 *
 * 通过 fdget() 获取 struct file，再用 d_path() 反查文件完整路径
 */
static int kp_pre_finit_module(struct kprobe *p, struct pt_regs *kp_regs)
{
	struct pt_regs *regs;

	if (unlikely(!atomic_read(&hooks_enabled)))
		return 0;

	regs = get_syscall_regs(kp_regs);
	{
		int fd = (int)regs->regs[0];
		const char __user *uargs = (const char __user *)regs->regs[1];
		int flags = (int)regs->regs[2];
		char *args = copy_user_string(uargs, 256);
		char *pathbuf = kmalloc(PATH_MAX, GFP_ATOMIC);
		char *filepath = pathbuf ? get_fd_path(fd, pathbuf, PATH_MAX) : NULL;

		LOGW("[finit_module] " LOG_PROC_FMT "fd=%d path=%s flags=0x%x args=\"%s\"\n",
		     LOG_PROC_ARGS, fd,
		     filepath ? filepath : "<unknown>",
		     flags, args ? args : "");
		kfree(pathbuf);
		kfree(args);
	}
	return 0;
}

/*
 * delete_module(const char __user *name, unsigned int flags)
 */
static int kp_pre_delete_module(struct kprobe *p, struct pt_regs *kp_regs)
{
	struct pt_regs *regs;

	if (unlikely(!atomic_read(&hooks_enabled)))
		return 0;

	regs = get_syscall_regs(kp_regs);
	{
		const char __user *uname = (const char __user *)regs->regs[0];
		unsigned int flags = (unsigned int)regs->regs[1];
		char *name = copy_user_string(uname, MODULE_NAME_LEN);

		LOGW("[delete_module] " LOG_PROC_FMT "module=%s flags=0x%x\n",
		     LOG_PROC_ARGS, name ? name : "<err>", flags);
		kfree(name);
	}
	return 0;
}

/* ============================================================
 *  Hook 注册表 — 使用 kprobe_hook_entry
 *
 *  ARM64 内核中 syscall handler 的函数名为 __arm64_sys_xxx
 * ============================================================ */

#define KP_ENTRY(sym, handler) \
	{ .name = (sym), .pre = (handler), .installed = false }

static struct kprobe_hook_entry syscall_kp_table[] = {
	/* 文件操作 */
	// KP_ENTRY("__arm64_sys_openat",             kp_pre_openat),
	// KP_ENTRY("__arm64_sys_close",              kp_pre_close),
	// KP_ENTRY("__arm64_sys_read",               kp_pre_read),
	// KP_ENTRY("__arm64_sys_write",              kp_pre_write),
	// KP_ENTRY("__arm64_sys_unlinkat",           kp_pre_unlinkat),
	// KP_ENTRY("__arm64_sys_mkdirat",            kp_pre_mkdirat),
	// KP_ENTRY("__arm64_sys_fchmodat",           kp_pre_fchmodat),
	// KP_ENTRY("__arm64_sys_faccessat",          kp_pre_faccessat),

	/* 进程控制 */
	KP_ENTRY("__arm64_sys_execve",             kp_pre_execve),
	// KP_ENTRY("__arm64_sys_clone",              kp_pre_clone),
	// KP_ENTRY("__arm64_sys_kill",               kp_pre_kill),
	// KP_ENTRY("__arm64_sys_prctl",              kp_pre_prctl),
	// KP_ENTRY("__arm64_sys_exit_group",         kp_pre_exit_group),

	/* 内存操作 (mmap 移至 kretprobe 表) */
	// KP_ENTRY("__arm64_sys_mprotect",           kp_pre_mprotect),
	// KP_ENTRY("__arm64_sys_process_vm_readv",   kp_pre_process_vm_readv),
	// KP_ENTRY("__arm64_sys_process_vm_writev",  kp_pre_process_vm_writev),
	// KP_ENTRY("__arm64_sys_memfd_create",       kp_pre_memfd_create),

	/* 调试/注入 */
	// KP_ENTRY("__arm64_sys_ptrace",             kp_pre_ptrace),

	/* 信号 */
	// KP_ENTRY("__arm64_sys_rt_sigaction",       kp_pre_rt_sigaction),

	/* 设备/系统 */
	// KP_ENTRY("__arm64_sys_ioctl",              kp_pre_ioctl),
	// KP_ENTRY("__arm64_sys_reboot",             kp_pre_reboot),
	// KP_ENTRY("__arm64_sys_mount",              kp_pre_mount),

	/* 网络 */
	// KP_ENTRY("__arm64_sys_socket",             kp_pre_socket),
	// KP_ENTRY("__arm64_sys_connect",            kp_pre_connect),
	// KP_ENTRY("__arm64_sys_bind",               kp_pre_bind),
	// KP_ENTRY("__arm64_sys_sendto",             kp_pre_sendto),
	// KP_ENTRY("__arm64_sys_recvfrom",           kp_pre_recvfrom),

	/* 权限 */
	// KP_ENTRY("__arm64_sys_setuid",             kp_pre_setuid),
	// KP_ENTRY("__arm64_sys_setgid",             kp_pre_setgid),

	/* 文件监控 */
	// KP_ENTRY("__arm64_sys_inotify_add_watch",  kp_pre_inotify_add_watch),

	/* 安全/权限增强 */
	// KP_ENTRY("__arm64_sys_seccomp",            kp_pre_seccomp),
	// KP_ENTRY("__arm64_sys_capset",             kp_pre_capset),
	// KP_ENTRY("__arm64_sys_fchownat",           kp_pre_fchownat),
	// KP_ENTRY("__arm64_sys_setresuid",          kp_pre_setresuid),
	// KP_ENTRY("__arm64_sys_setresgid",          kp_pre_setresgid),
	// KP_ENTRY("__arm64_sys_setfsuid",           kp_pre_setfsuid),
	// KP_ENTRY("__arm64_sys_execveat",           kp_pre_execveat),

	/* 内核模块加载/卸载 */
	KP_ENTRY("__arm64_sys_init_module",        kp_pre_init_module),
	KP_ENTRY("__arm64_sys_finit_module",       kp_pre_finit_module),
	KP_ENTRY("__arm64_sys_delete_module",      kp_pre_delete_module),
};

#define SYSCALL_KP_TABLE_SIZE (sizeof(syscall_kp_table) / sizeof(syscall_kp_table[0]))

/* ============================================================
 *  Kretprobe 注册表 — 需要捕获返回值的 syscall
 *
 *  mmap: 检测 RWX 权限并打印返回的映射地址
 * ============================================================ */

#define KRP_ENTRY(sym, entry, ret, dsize, maxact) \
	{ .name = (sym), .entry_handler = (entry), .ret_handler = (ret), \
	  .data_size = (dsize), .maxactive = (maxact), .installed = false }

static struct kretprobe_hook_entry syscall_krp_table[] = {
	// KRP_ENTRY("__arm64_sys_mmap", kp_mmap_entry, kp_mmap_ret,
	// 	  sizeof(struct mmap_probe_data), 32),
};

#define SYSCALL_KRP_TABLE_SIZE (sizeof(syscall_krp_table) / sizeof(syscall_krp_table[0]))

/* ============================================================
 *  安装/卸载
 * ============================================================ */

void syscall_hooks_install(void)
{
	int kp_count, krp_count;

	/* 初始化日志过滤系统 */
	log_filter_init();

	LOGN("installing %zu kprobe + %zu kretprobe syscall hooks...\n",
	     SYSCALL_KP_TABLE_SIZE, SYSCALL_KRP_TABLE_SIZE);

	kp_count  = kprobe_hooks_install(syscall_kp_table, SYSCALL_KP_TABLE_SIZE);
	krp_count = kretprobe_hooks_install(syscall_krp_table, SYSCALL_KRP_TABLE_SIZE);

	/* 所有 hook 安装完毕后才开启日志记录 */
	atomic_set(&hooks_enabled, 1);

	LOGN("all %d/%zu kprobe + %d/%zu kretprobe hooks installed\n",
	     kp_count, SYSCALL_KP_TABLE_SIZE,
	     krp_count, SYSCALL_KRP_TABLE_SIZE);
}

void syscall_hooks_uninstall(void)
{
	LOGN("uninstalling %zu kprobe + %zu kretprobe hooks...\n",
	     SYSCALL_KP_TABLE_SIZE, SYSCALL_KRP_TABLE_SIZE);

	/*
	 * 第 1 步: 关闭开关
	 * 此后所有 pre_handler/entry_handler/ret_handler 直接 return，不再做任何操作
	 */
	atomic_set(&hooks_enabled, 0);

	/*
	 * 第 2 步: 注销所有 kprobe 和 kretprobe
	 * 内核会等待所有在执行的 handler 完成后才返回
	 */
	kprobe_hooks_uninstall(syscall_kp_table, SYSCALL_KP_TABLE_SIZE);
	kretprobe_hooks_uninstall(syscall_krp_table, SYSCALL_KRP_TABLE_SIZE);

	LOGN("all syscall hooks uninstalled safely\n");

	/* 第 3 步: 销毁日志过滤系统 */
	log_filter_exit();
}

/*
 * log_filter.c — 高频 syscall 日志过滤 + 进程自动追踪
 *
 * 通过 /proc/labin_filter 配置 pid/comm 过滤条件。
 * 仅当进程匹配过滤条件时，高频 syscall 才会打印日志。
 *
 * 进程追踪 (tracked_pids):
 *   当被监控进程(通过 comm/pid 匹配)执行 clone/execve/prctl(PR_SET_NAME)
 *   时，子进程或新进程的 pid 会自动加入 tracked_pids 列表。
 */

#include "../include/pch.h"
#include "../include/log_filter.h"

#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/uaccess.h>
#include <linux/rwlock.h>

/* ============================================================
 *  过滤数据
 * ============================================================ */

static pid_t filter_pids[MAX_FILTER_PIDS];
static int   filter_pid_count;

static char  filter_comms[MAX_FILTER_COMMS][FILTER_COMM_LEN];
static int   filter_comm_count;

/* ── tracked_pids: 自动追踪的进程 pid 列表 ── */
static pid_t tracked_pids[MAX_TRACKED_PIDS];
static int   tracked_pid_count;

/* 用 rwlock: 读多写少场景，pre_handler 中只做读操作 */
static DEFINE_RWLOCK(filter_lock);

static struct proc_dir_entry *filter_proc_entry;

/* ============================================================
 *  内部辅助函数 (需要调用者持有适当的锁)
 * ============================================================ */

/* 检查 pid 是否在 tracked_pids 中 (调用者需持有 read_lock 或 write_lock) */
static bool __tracked_pid_exists(pid_t pid)
{
	int i;
	for (i = 0; i < tracked_pid_count; i++) {
		if (tracked_pids[i] == pid)
			return true;
	}
	return false;
}

/* 检查 comm 是否匹配 builtin 列表 (无锁，编译期确定) */
static bool __builtin_comm_match(const char *comm)
{
	int i;
	if (!comm)
		return false;

	/* 精确匹配 */
	for (i = 0; i < (int)BUILTIN_FILTER_COUNT; i++) {
		if (strcmp(comm, builtin_filter_comms[i]) == 0)
			return true;
	}

	/* 子串匹配 */
	for (i = 0; i < (int)BUILTIN_SUBSTR_COUNT; i++) {
		if (strstr(comm, builtin_filter_substr[i]))
			return true;
	}

	return false;
}

/* 检查是否匹配运行时 pid 过滤 (调用者需持有 read_lock) */
static bool __runtime_pid_match(pid_t pid)
{
	int i;
	for (i = 0; i < filter_pid_count; i++) {
		if (filter_pids[i] == pid)
			return true;
	}
	return false;
}

/* 检查是否匹配运行时 comm 过滤 (调用者需持有 read_lock) */
static bool __runtime_comm_match(const char *comm)
{
	int i;
	if (comm) {
		for (i = 0; i < filter_comm_count; i++) {
			if (strstr(comm, filter_comms[i]))
				return true;
		}
	}
	return false;
}

/* ============================================================
 *  过滤匹配 — 在 kprobe pre_handler (atomic) 中调用
 * ============================================================ */

bool log_filter_match(pid_t pid, const char *comm)
{
	bool matched = false;

	/* ── 第 1 层: 硬编码 comm 列表 (无锁，编译期确定) ── */
	if (__builtin_comm_match(comm))
		return true;

	/* ── 第 2 层: 运行时配置 + tracked_pids ── */
	read_lock(&filter_lock);

	/* 没有任何运行时过滤条件也没有 tracked_pids → 不打印 */
	if (filter_pid_count == 0 && filter_comm_count == 0 &&
	    tracked_pid_count == 0)
		goto out;

	/* pid 匹配 (手动配置) */
	if (__runtime_pid_match(pid)) {
		matched = true;
		goto out;
	}

	/* comm 子串匹配 (运行时配置) */
	if (__runtime_comm_match(comm)) {
		matched = true;
		goto out;
	}

	/* tracked_pids 匹配 (自动追踪) */
	if (__tracked_pid_exists(pid)) {
		matched = true;
		goto out;
	}

out:
	read_unlock(&filter_lock);
	return matched;
}

/*
 * 检查指定 pid 是否在监控范围内 (用于 clone/execve/prctl handler)
 * 匹配范围: builtin_filter_comms + 运行时 pid/comm + tracked_pids
 */
bool log_filter_is_tracked(pid_t pid, const char *comm)
{
	bool tracked = false;

	/* 硬编码 comm 匹配 → 直接算在监控范围内 */
	if (__builtin_comm_match(comm))
		return true;

	read_lock(&filter_lock);

	/* 运行时 pid 匹配 */
	if (__runtime_pid_match(pid)) {
		tracked = true;
		goto out;
	}

	/* 运行时 comm 匹配 */
	if (__runtime_comm_match(comm)) {
		tracked = true;
		goto out;
	}

	/* tracked_pids 匹配 */
	if (__tracked_pid_exists(pid)) {
		tracked = true;
		goto out;
	}

out:
	read_unlock(&filter_lock);
	return tracked;
}

/*
 * 将 pid 加入 tracked_pids 列表
 */
void log_filter_track_pid(pid_t pid, const char *reason)
{
	write_lock(&filter_lock);

	/* 检查重复 */
	if (__tracked_pid_exists(pid))
		goto done;

	if (tracked_pid_count < MAX_TRACKED_PIDS) {
		tracked_pids[tracked_pid_count++] = pid;
		LOGN("[filter] auto-tracked pid=%d reason=%s (total=%d)\n",
		     pid, reason, tracked_pid_count);
	} else {
		LOGW("[filter] tracked_pids full (%d), cannot track pid=%d\n",
		     MAX_TRACKED_PIDS, pid);
	}

done:
	write_unlock(&filter_lock);
}

/*
 * 将 pid 从 tracked_pids 列表中移除
 */
void log_filter_untrack_pid(pid_t pid)
{
	int i;

	write_lock(&filter_lock);

	for (i = 0; i < tracked_pid_count; i++) {
		if (tracked_pids[i] == pid) {
			tracked_pids[i] = tracked_pids[--tracked_pid_count];
			LOGN("[filter] untracked pid=%d (remaining=%d)\n",
			     pid, tracked_pid_count);
			break;
		}
	}

	write_unlock(&filter_lock);
}

/* ============================================================
 *  /proc/labin_filter — 读取当前过滤条件
 * ============================================================ */

static int filter_show(struct seq_file *m, void *v)
{
	int i;

	/* ── 硬编码过滤 (编译时) ── */
	seq_printf(m, "=== LABIN Log Filter ===\n\n");
	seq_printf(m, "Builtin COMMs - exact (%d, compile-time):\n",
		   (int)BUILTIN_FILTER_COUNT);
	if (BUILTIN_FILTER_COUNT == 0) {
		seq_printf(m, "  (none)\n");
	} else {
		for (i = 0; i < (int)BUILTIN_FILTER_COUNT; i++)
			seq_printf(m, "  [%d] comm=%s\n", i, builtin_filter_comms[i]);
	}

	seq_printf(m, "Builtin COMMs - substr (%d, compile-time):\n",
		   (int)BUILTIN_SUBSTR_COUNT);
	if (BUILTIN_SUBSTR_COUNT == 0) {
		seq_printf(m, "  (none)\n");
	} else {
		for (i = 0; i < (int)BUILTIN_SUBSTR_COUNT; i++)
			seq_printf(m, "  [%d] substr=%s\n", i, builtin_filter_substr[i]);
	}

	/* ── 运行时过滤 ── */
	read_lock(&filter_lock);

	seq_printf(m, "\nRuntime PIDs (%d/%d):\n", filter_pid_count, MAX_FILTER_PIDS);
	for (i = 0; i < filter_pid_count; i++)
		seq_printf(m, "  [%d] pid=%d\n", i, filter_pids[i]);

	seq_printf(m, "Runtime COMMs (%d/%d):\n", filter_comm_count, MAX_FILTER_COMMS);
	for (i = 0; i < filter_comm_count; i++)
		seq_printf(m, "  [%d] comm=%s\n", i, filter_comms[i]);

	/* ── tracked_pids (自动追踪) ── */
	seq_printf(m, "\nTracked PIDs (%d/%d, auto):\n",
		   tracked_pid_count, MAX_TRACKED_PIDS);
	for (i = 0; i < tracked_pid_count; i++)
		seq_printf(m, "  [%d] pid=%d\n", i, tracked_pids[i]);

	if (BUILTIN_FILTER_COUNT == 0 && filter_pid_count == 0 &&
	    filter_comm_count == 0 && tracked_pid_count == 0)
		seq_printf(m, "\n(no filter set, high-freq syscalls are silent)\n");

	read_unlock(&filter_lock);

	seq_printf(m, "\nUsage:\n");
	seq_printf(m, "  echo \"pid 1234\"       > /proc/labin_filter  # add pid\n");
	seq_printf(m, "  echo \"comm zygote\"    > /proc/labin_filter  # add comm\n");
	seq_printf(m, "  echo \"del_pid 1234\"   > /proc/labin_filter  # remove pid\n");
	seq_printf(m, "  echo \"del_comm zygote\"> /proc/labin_filter  # remove comm\n");
	seq_printf(m, "  echo \"clear\"          > /proc/labin_filter  # clear all\n");
	seq_printf(m, "  echo \"clear_tracked\"  > /proc/labin_filter  # clear tracked pids\n");

	return 0;
}

static int filter_open(struct inode *inode, struct file *file)
{
	return single_open(file, filter_show, NULL);
}

/* ============================================================
 *  /proc/labin_filter — 写入配置命令
 * ============================================================ */

static ssize_t filter_write(struct file *file, const char __user *ubuf,
			     size_t count, loff_t *ppos)
{
	char buf[128];
	size_t len;
	pid_t pid;
	int i;

	if (count >= sizeof(buf))
		return -EINVAL;

	if (copy_from_user(buf, ubuf, count))
		return -EFAULT;

	buf[count] = '\0';
	/* 去掉末尾换行 */
	len = strlen(buf);
	while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r'))
		buf[--len] = '\0';

	if (len == 0)
		return count;

	write_lock(&filter_lock);

	/* ─── pid <N> ─── */
	if (strncmp(buf, "pid ", 4) == 0) {
		if (kstrtoint(buf + 4, 10, &pid) == 0 && pid > 0) {
			/* 检查重复 */
			for (i = 0; i < filter_pid_count; i++) {
				if (filter_pids[i] == pid)
					goto done;
			}
			if (filter_pid_count < MAX_FILTER_PIDS) {
				filter_pids[filter_pid_count++] = pid;
				LOGN("[filter] added pid=%d\n", pid);
			} else {
				LOGW("[filter] pid list full (%d)\n", MAX_FILTER_PIDS);
			}
		}
	}
	/* ─── comm <name> ─── */
	else if (strncmp(buf, "comm ", 5) == 0) {
		const char *name = buf + 5;
		/* 检查重复 */
		for (i = 0; i < filter_comm_count; i++) {
			if (strcmp(filter_comms[i], name) == 0)
				goto done;
		}
		if (filter_comm_count < MAX_FILTER_COMMS) {
			strlcpy(filter_comms[filter_comm_count], name, FILTER_COMM_LEN);
			filter_comm_count++;
			LOGN("[filter] added comm=%s\n", name);
		} else {
			LOGW("[filter] comm list full (%d)\n", MAX_FILTER_COMMS);
		}
	}
	/* ─── del_pid <N> ─── */
	else if (strncmp(buf, "del_pid ", 8) == 0) {
		if (kstrtoint(buf + 8, 10, &pid) == 0) {
			for (i = 0; i < filter_pid_count; i++) {
				if (filter_pids[i] == pid) {
					filter_pids[i] = filter_pids[--filter_pid_count];
					LOGN("[filter] removed pid=%d\n", pid);
					break;
				}
			}
		}
	}
	/* ─── del_comm <name> ─── */
	else if (strncmp(buf, "del_comm ", 9) == 0) {
		const char *name = buf + 9;
		for (i = 0; i < filter_comm_count; i++) {
			if (strcmp(filter_comms[i], name) == 0) {
				strlcpy(filter_comms[i],
					filter_comms[--filter_comm_count],
					FILTER_COMM_LEN);
				LOGN("[filter] removed comm=%s\n", name);
				break;
			}
		}
	}
	/* ─── clear_tracked ─── */
	else if (strcmp(buf, "clear_tracked") == 0) {
		tracked_pid_count = 0;
		LOGN("[filter] cleared all tracked pids\n");
	}
	/* ─── clear ─── */
	else if (strcmp(buf, "clear") == 0) {
		filter_pid_count = 0;
		filter_comm_count = 0;
		tracked_pid_count = 0;
		LOGN("[filter] cleared all filters (including tracked pids)\n");
	}
	else {
		LOGW("[filter] unknown command: %s\n", buf);
	}

done:
	write_unlock(&filter_lock);
	return count;
}

/* ============================================================
 *  proc 文件操作
 * ============================================================ */

static const struct proc_ops filter_proc_ops = {
	.proc_open    = filter_open,
	.proc_read    = seq_read,
	.proc_write   = filter_write,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

int log_filter_init(void)
{
	filter_proc_entry = proc_create("labin_filter", 0666, NULL, &filter_proc_ops);
	if (!filter_proc_entry) {
		LOGE("[filter] failed to create /proc/labin_filter\n");
		return -ENOMEM;
	}
	LOGN("[filter] /proc/labin_filter created\n");
	return 0;
}

void log_filter_exit(void)
{
	if (filter_proc_entry) {
		proc_remove(filter_proc_entry);
		LOGN("[filter] /proc/labin_filter removed\n");
	}
}

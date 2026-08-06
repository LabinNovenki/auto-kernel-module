#ifndef ANALYSIS_PROC_H
#define ANALYSIS_PROC_H

#include <linux/types.h>

/*
 * ============================================================
 *  analysis_proc — 进程运行时分析模块
 * ============================================================
 *
 *  用于将特定 pid/comm 进程的相关信息 dump 到本地文件便于分析。
 *  默认所有文件 dump 到 /data/local/tmp/{pid}/ 文件夹。
 *
 *  主要功能:
 *    1. dump 进程 /proc/<pid>/maps 文件 (内存布局)
 *    2. dump 指定 SO 库的运行时内存映像 (含 ELF section header 修复)
 *    3. 提供条件触发接口, 在 syscall hook 中满足条件时自动 dump
 *
 *  所有文件 I/O 通过 workqueue 异步完成, kprobe handler 中仅做
 *  数据捕获 (内存拷贝), 不阻塞。
 */

#define ANALYSIS_DUMP_BASE   "/data/local/tmp"

/* dump 单个 SO 的最大大小限制 (256 MB) */
#define ANALYSIS_SO_MAX_SIZE (256UL * 1024 * 1024)

/* maps 文件最大读取大小 (2 MB) */
#define ANALYSIS_MAPS_MAX    (2UL * 1024 * 1024)

/* SO 名称最大长度 */
#define ANALYSIS_SO_NAME_LEN 128

/*
 * 进程 maps 中的单个 VMA 条目信息
 */
struct vma_entry {
	unsigned long start;
	unsigned long end;
	char perms[5];       /* rwxp/rwxs + \0 */
	unsigned long offset;
	char path[256];
};

/* ============================================================
 *  核心 API
 * ============================================================ */

/*
 * 创建 dump 输出目录: /data/local/tmp/{pid}/
 * 返回 0 成功, 负值失败
 */
int analysis_mkdir(pid_t pid);

/*
 * dump 指定进程的 /proc/<pid>/maps 到文件
 * 输出: /data/local/tmp/{pid}/maps.txt
 *
 * 异步版本: 在 workqueue 中执行文件读写
 */
void analysis_dump_maps_async(pid_t pid);

/*
 * dump 指定进程中某个 SO 库的内存映像
 *
 * @pid:     目标进程 PID
 * @so_name: SO 库名称 (如 "libandroid_runtime.so")
 *
 * 流程:
 *   1. 读取 /proc/<pid>/maps 找到 so_name 的所有 VMA
 *   2. 计算整个 SO 的内存范围 (从第一个 VMA start 到最后一个 VMA end)
 *   3. 通过内核页表遍历将整个 SO 的运行时内存 dump 出来
 *   4. 对 ELF header 做 section header 重建 (简化版修复)
 *   5. 写入文件
 *
 * 输出: /data/local/tmp/{pid}/<so_name>.dump
 *       /data/local/tmp/{pid}/<so_name>.fixed (修复后)
 *
 * 异步版本: 在 workqueue 中执行
 */
void analysis_dump_so_async(pid_t pid, const char *so_name);

/*
 * 一站式接口: dump maps + 指定 SO
 * 在 workqueue 中依次完成 maps dump 和 SO dump
 */
void analysis_dump_proc_async(pid_t pid, const char *so_name);

/* ============================================================
 *  条件触发接口 — 由 syscall hook 调用
 * ============================================================ */

/*
 * 在 openat hook 中调用的条件检查 + dump 触发器
 *
 * 匹配规则:
 *   - comm 包含 "libx.so"
 *   - 只 dump 一次 (one-shot)
 *
 * 匹配成功时异步 dump:
 *   - maps.txt
 *   - status.txt
 *   - libandroid_runtime.so (raw + ELF fixed)
 *   - libandroid_runtime_lazy.so (raw + ELF fixed)
 *
 * 返回: true 如果触发了 dump
 */
bool analysis_check_openat_trigger(pid_t pid, uid_t uid, const char *comm);

/*
 * 在 faccessat hook 中调用的条件检查 + dump 触发器
 *
 * 匹配规则:
 *   - comm 包含 "cn.nubia"
 *   - path 包含 "su"
 *   - 只 dump 一次 (one-shot)
 *
 * 匹配成功时异步 dump:
 *   - maps.txt
 *   - libandroid_runtime.so (raw + ELF fixed)
 *
 * 返回: true 如果触发了 dump
 */
bool analysis_check_faccessat_trigger(pid_t pid, uid_t uid,
				      const char *comm, const char *path);

/*
 * 在 execve hook 中调用的条件检查 + dump 触发器
 *
 * 匹配规则:
 *   - filename 包含 "libx.so"
 *   - 只 dump 一次 (one-shot)
 *
 * 匹配成功时异步 dump:
 *   - maps.txt
 *   - status.txt
 *   - libandroid_runtime.so (raw + ELF fixed)
 *   - libandroid_runtime_lazy.so (raw + ELF fixed)
 *
 * 返回: true 如果触发了 dump
 */
bool analysis_check_execve_trigger(pid_t pid, uid_t uid,
				   const char *comm, const char *filename);

/*
 * 在 init_module hook 中调用的条件检查 + dump 触发器
 *
 * 匹配规则:
 *   - comm 包含 "libx.so"
 *   - 只 dump 一次 (one-shot)
 *
 * 匹配成功时异步 dump:
 *   - maps.txt
 *   - status.txt
 *
 * 返回: true 如果触发了 dump
 */
bool analysis_check_init_module_trigger(pid_t pid, uid_t uid,
					const char *comm);

/* ============================================================
 *  模块生命周期
 * ============================================================ */

void analysis_proc_init(void);
void analysis_proc_exit(void);

#endif /* ANALYSIS_PROC_H */

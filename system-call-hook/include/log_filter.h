#ifndef LOG_FILTER_H
#define LOG_FILTER_H

#include <linux/types.h>

/*
 * ============================================================
 *  日志过滤系统
 * ============================================================
 *
 *  高频 syscall (read/write/ioctl/sendto/recvfrom/close/faccessat)
 *  默认不打印日志。通过配置过滤条件，可以对特定 pid 或 comm
 *  的进程打印这些高频 syscall 日志。
 *
 *  进程追踪 (tracked_pids):
 *    当被监控进程(通过 comm/pid 匹配)执行 clone/execve/prctl(PR_SET_NAME)
 *    时，子进程或新进程的 pid 会自动加入 tracked_pids 列表，实现
 *    对恶意进程改名/fork/execve 逃逸行为的持续追踪。
 *
 *  用法 (adb shell):
 *    # 添加 pid 过滤 (最多 MAX_FILTER_PIDS 个)
 *    echo "pid 1234" > /proc/labin_filter
 *
 *    # 添加 comm 过滤 (最多 MAX_FILTER_COMMS 个, 支持子串匹配)
 *    echo "comm zygote" > /proc/labin_filter
 *
 *    # 移除 pid 过滤
 *    echo "del_pid 1234" > /proc/labin_filter
 *
 *    # 移除 comm 过滤
 *    echo "del_comm zygote" > /proc/labin_filter
 *
 *    # 清空所有过滤条件 (包括 tracked_pids)
 *    echo "clear" > /proc/labin_filter
 *
 *    # 仅清空 tracked_pids
 *    echo "clear_tracked" > /proc/labin_filter
 *
 *    # 查看当前过滤条件
 *    cat /proc/labin_filter
 */

#define MAX_FILTER_PIDS    16
#define MAX_FILTER_COMMS   16
#define FILTER_COMM_LEN    64

/* tracked pid 列表大小 — 自动追踪的子进程可能较多 */
#define MAX_TRACKED_PIDS   256

/* ============================================================
 *  硬编码过滤列表 (编译时生效，不需要运行时配置)
 * ============================================================
 *
 *  两个数组，匹配到其一即纳入监控。
 *
 *  builtin_filter_comms  — 精确匹配 (strcmp)
 *    "magisk" 只匹配 comm 恰好为 "magisk" 的进程
 *
 *  builtin_filter_substr — 子串匹配 (strstr)
 *    "magisk" 会匹配 "magiskd"、"magiskinit" 等
 *
 *  留空 {} 表示不硬编码任何条目。
 */

/* ── 精确匹配列表 ── */
static const char * const builtin_filter_comms[] = {
	/* ── 在此添加需要精确匹配的进程名 ── */
	// "magisk",
	// "su",
	"om.zte.aiengine",
	"x",
	"libx.so",
	"cn.nubia.x",
};

#define BUILTIN_FILTER_COUNT \
	(sizeof(builtin_filter_comms) / sizeof(builtin_filter_comms[0]))

/* ── 子串匹配列表 ── */
static const char * const builtin_filter_substr[] = {
	/* ── 在此添加需要子串匹配的关键词 ── */
	// "frida",
	// "inject",
	"cn.nubia",
};

#define BUILTIN_SUBSTR_COUNT \
	(sizeof(builtin_filter_substr) / sizeof(builtin_filter_substr[0]))

/*
 * 检查当前进程是否匹配过滤条件 (用于高频 syscall 过滤)
 * 返回: true = 匹配(应打印日志), false = 不匹配(静默)
 *
 * 匹配逻辑:
 *   1. 先检查硬编码列表 (builtin_filter_comms) — 无锁，零开销
 *   2. 再检查运行时配置 (/proc/labin_filter)
 *   3. 再检查 tracked_pids 列表 (自动追踪的子进程)
 *   4. 任一匹配即返回 true
 *   5. 全都没有配置 → 返回 false (默认不打印)
 */
bool log_filter_match(pid_t pid, const char *comm);

/*
 * 检查指定 pid 是否在监控范围内 (用于 clone/execve/prctl handler)
 * 匹配范围: builtin_filter_comms + 运行时 pid/comm + tracked_pids
 * 返回: true = 该 pid 正在被监控
 *
 * 注意: 此函数同时检查 comm，因为 builtin_filter_comms 是基于 comm 匹配的
 */
bool log_filter_is_tracked(pid_t pid, const char *comm);

/*
 * 将 pid 加入 tracked_pids 列表 (自动追踪)
 * 由 clone/execve/prctl handler 在检测到被监控进程派生时调用
 * reason: 追踪原因字符串，用于日志 (如 "clone", "execve", "prctl")
 */
void log_filter_track_pid(pid_t pid, const char *reason);

/*
 * 将 pid 从 tracked_pids 列表中移除
 * 由 exit_group handler 在进程退出时调用
 */
void log_filter_untrack_pid(pid_t pid);

/* 初始化 /proc/labin_filter */
int log_filter_init(void);

/* 销毁 /proc/labin_filter */
void log_filter_exit(void);

#endif /* LOG_FILTER_H */

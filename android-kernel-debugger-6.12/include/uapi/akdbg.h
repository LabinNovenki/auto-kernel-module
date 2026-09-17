/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef AKDBG_UAPI_H
#define AKDBG_UAPI_H

#include <linux/ioctl.h>
#include <linux/types.h>

#define AKDBG_PROTOCOL_MAGIC ((__u64)0x4b444247deadbeefULL)
#define AKDBG_ABI_VERSION 11
#define AKDBG_ABI_COMPAT_VERSION 9
#define AKDBG_IOC_MAGIC 0xDB
#define AKDBG_MAX_READ (256U * 1024U)
#define AKDBG_PERF_HANDLE_BUDGET 64U
#define AKDBG_STOP_RECORD_BUDGET 64U
#define AKDBG_EVENT_CAPACITY 256U
#define AKDBG_COMM_LEN 16
#define AKDBG_GP_REG_COUNT 31
#define AKDBG_EVENT_REGS_GP 0x1U
#define AKDBG_EVENT_REGS_TPIDR (1U << 1)
#define AKDBG_EVENT_REGS_SIMD (1U << 2)
#define AKDBG_EVENT_STOPPED (1U << 0)
#define AKDBG_EVENT_BREAKPOINT_DISABLED (1U << 1)
#define AKDBG_EVENT_SINGLE_STEP (1U << 2)
#define AKDBG_EVENT_EARLY_STOP (1U << 3)
#define AKDBG_EVENT_AUTO_RESUMED (1U << 4)
#define AKDBG_EVENT_WATCH_EXPIRED (1U << 5)
#define AKDBG_EVENT_EXTERNAL_DEBUGGER_HANDOFF (1U << 6)
#define AKDBG_EVENT_LIFECYCLE (1U << 7)

#define AKDBG_FEATURE_MEMORY (1U << 0)
#define AKDBG_FEATURE_PROCESS_INFO (1U << 1)
#define AKDBG_FEATURE_HW_BREAKPOINT (1U << 2)
#define AKDBG_FEATURE_REGISTER_SNAPSHOT (1U << 3)
#define AKDBG_FEATURE_EXECUTION_CONTROL (1U << 4)
#define AKDBG_FEATURE_EARLY_ATTACH (1U << 5)
#define AKDBG_FEATURE_EXTERNAL_DEBUGGER_HANDOFF (1U << 6)
#define AKDBG_FEATURE_MEMORY_WRITE (1U << 7)
#define AKDBG_FEATURE_INJECT (1U << 8)
#define AKDBG_FEATURE_SIMD_SNAPSHOT (1U << 9)
#define AKDBG_FEATURE_EXCLUSIVE_OWNER (1U << 10)
#define AKDBG_FEATURE_GROUP_SNAPSHOT (1U << 11)

#define AKDBG_CAPTURE_SIMD (1U << 0)

#define AKDBG_CLEAR_PRESERVE_STOPPED (1U << 0)
#define AKDBG_CLEAR_STOP_RETAINED (1U << 1)

#define AKDBG_WATCH_ALLOW_EXTERNAL_DEBUGGER (1U << 0)

enum akdbg_command {
	AKDBG_CMD_GET_VERSION = 1,
	AKDBG_CMD_READ_MEMORY = 2,
	AKDBG_CMD_QUERY_PROCESS = 3,
	AKDBG_CMD_QUERY_ADDRESS = 4,
	AKDBG_CMD_SET_BREAKPOINT = 5,
	AKDBG_CMD_CLEAR_BREAKPOINT = 6,
	AKDBG_CMD_RESUME_BREAKPOINT = 7,
	AKDBG_CMD_ADD_WATCH = 8,
	AKDBG_CMD_CLEAR_WATCH = 9,
	AKDBG_CMD_WRITE_MEMORY = 10,
	AKDBG_CMD_MMAP_INJECT = 11,
	AKDBG_CMD_RESUME_WITH_REGS = 12,
	AKDBG_CMD_INJECT_FD = 13,
	AKDBG_CMD_GET_STATS = 14,
	AKDBG_CMD_SET_CAPTURE_OPTIONS = 15,
	AKDBG_CMD_GET_STOP_SIMD = 16,
	AKDBG_CMD_GROUP_SNAPSHOT = 17,
	AKDBG_CMD_BREAKPOINT_CAPACITY = 18,
	AKDBG_CMD_SET_FUTURE_BREAKPOINT = 19,
	AKDBG_CMD_ADD_SCOPED_WATCH = 20,
	AKDBG_CMD_CLEAR_WATCH_STATUS = 21,
};

enum akdbg_watch_type {
	AKDBG_WATCH_EXEC = 1,
	AKDBG_WATCH_PROCESS_NAME = 2,
	AKDBG_WATCH_LIBRARY = 3,
};

enum akdbg_stop_reason {
	AKDBG_STOP_EXEC = 1,
	AKDBG_STOP_PROCESS_NAME = 2,
	AKDBG_STOP_LIBRARY = 3,
	AKDBG_STOP_FUTURE_THREAD = 104,
};

/* Lifecycle notifications reuse the stop_reason field with values >= 100 to
 * avoid colliding with early-attach stop reasons above. */
enum akdbg_lifecycle_reason {
	AKDBG_LIFECYCLE_THREAD_CREATE = 100,
	AKDBG_LIFECYCLE_THREAD_EXIT = 101,
	AKDBG_LIFECYCLE_PROCESS_EXIT = 102,
};

#define AKDBG_WATCH_PATTERN_LEN 128
#define AKDBG_WATCH_UID_ANY ((__u32)~0U)
#define AKDBG_WATCH_TIMEOUT_MIN_MS 1000U
#define AKDBG_WATCH_TIMEOUT_MAX_MS 300000U

enum akdbg_resume_action {
	AKDBG_RESUME_CONTINUE = 1,
	AKDBG_RESUME_SINGLE_STEP = 2,
};

enum akdbg_breakpoint_type {
	AKDBG_BP_EXECUTE = 1,
	AKDBG_BP_WRITE = 2,
	AKDBG_BP_READWRITE = 3,
};

struct akdbg_header {
	__u64 magic;
	__u32 abi_version;
	__u32 command;
};

struct akdbg_version {
	struct akdbg_header hdr;
	__u32 kernel_abi;
	__u32 feature_flags;
};

struct akdbg_read_memory {
	struct akdbg_header hdr;
	__s32 pid;
	__u32 reserved;
	__u64 address;
	__u64 user_buffer;
	__u32 length;
	__u32 bytes_read;
};

/* Write bytes from caller's user_buffer into target process address space. */
struct akdbg_write_memory {
	struct akdbg_header hdr;
	__s32 pid;
	__u32 reserved;
	__u64 address;
	__u64 user_buffer;  /* kernel reads from here */
	__u32 length;
	__u32 bytes_written;
};

/*
 * Create an anonymous RWX mapping in the address space of process pid.
 * hint_address is advisory (0 = kernel chooses).
 * length is rounded up to PAGE_SIZE; max AKDBG_INJECT_MAX_MAP.
 * result_address [out] holds the actual mapped address.
 */
#define AKDBG_INJECT_MAX_MAP (64U * 1024U)
struct akdbg_mmap_inject {
	struct akdbg_header hdr;
	__s32 pid;
	__u32 reserved;
	__u64 hint_address;
	__u32 length;
	__u32 pad;
	__u64 result_address;  /* [out] */
};

/*
 * Open src_path with kernel (root) credentials, copy its contents into an
 * anonymous shmem file, and install that file into the target process's fd
 * table.  Returns the installed fd number in result_fd.
 *
 * This completely bypasses DAC / SELinux restrictions on the target process:
 * the kernel opens the file, the target process only receives an already-open
 * anonymous file descriptor — no path-based permission check occurs.
 *
 * src_path must be a NUL-terminated absolute path (max AKDBG_INJECT_PATH_MAX).
 */
#define AKDBG_INJECT_PATH_MAX 256
struct akdbg_inject_fd {
	struct akdbg_header hdr;
	__s32 pid;
	__s32 result_fd;        /* [out] fd number installed in target process */
	char  src_path[AKDBG_INJECT_PATH_MAX];
};

/*
 * Resume a stopped breakpoint AND overwrite selected user registers before
 * the thread returns to userspace.
 * reg_mask bit i: overwrite regs[i].
 * pc_mask  bit 0: overwrite PC; bit 1: overwrite SP.
 */
#define AKDBG_RESUME_REGS_GP_COUNT 31
struct akdbg_resume_with_regs {
	struct akdbg_header hdr;
	__u32 handle;
	__u32 action;
	__u64 reg_mask;
	__u32 pc_mask;
	__u32 pstate_mask; /* bit 0: overwrite NZCV in PSTATE */
	__u64 regs[AKDBG_RESUME_REGS_GP_COUNT];
	__u64 pc;
	__u64 sp;
	__u64 pstate;
};

struct akdbg_process_info {
	struct akdbg_header hdr;
	__s32 pid;
	__s32 tgid;
	__u64 mm_cookie;
	__u64 pgd_phys;
	__u64 start_code;
	__u64 end_code;
	__u64 start_data;
	__u64 end_data;
	__u64 start_brk;
	__u64 brk;
	__u64 start_stack;
	__u32 uid;
	__u32 state;
	char comm[AKDBG_COMM_LEN];
};

struct akdbg_address_info {
	struct akdbg_header hdr;
	__s32 pid;
	__u32 mapped;
	__u64 address;
	__u64 vma_start;
	__u64 vma_end;
	__u64 vm_flags;
};

struct akdbg_breakpoint_request {
	struct akdbg_header hdr;
	__s32 tid;
	__u32 type;
	__u64 address;
	__u32 length;
	__u32 handle;
};

struct akdbg_breakpoint_clear {
	struct akdbg_header hdr;
	__u32 handle;
	__u32 flags;
};

struct akdbg_breakpoint_resume {
	struct akdbg_header hdr;
	__u32 handle;
	__u32 action;
};

struct akdbg_watch_request {
	struct akdbg_header hdr;
	__u32 type;
	__u32 uid;
	__u32 timeout_ms;
	__u32 handle;
	__u32 flags;
	__u32 reserved;
	char pattern[AKDBG_WATCH_PATTERN_LEN];
};

struct akdbg_watch_clear {
	struct akdbg_header hdr;
	__u32 handle;
	__u32 reserved;
};

struct akdbg_event {
	__u64 sequence;
	__u64 timestamp_ns;
	__u64 address;
	__u64 pc;
	__u64 sp;
	__s32 pid;
	__s32 tid;
	__u32 handle;
	__u32 type;
	__u32 reg_flags;
	__u32 event_flags;
	__u32 rule_handle;
	__u32 stop_reason;
	__u64 regs[AKDBG_GP_REG_COUNT];
	__u64 pstate;
	__u64 tpidr_el0;
};

/*
 * Read-only diagnostic counters. dropped_events counts how many events were
 * overwritten in the ring buffer because the bridge did not drain it in time;
 * a non-zero value means the sequence numbers alone cannot prove completeness.
 */
struct akdbg_stats {
	struct akdbg_header hdr;
	__u64 dropped_events;
	__u64 last_sequence;
};

/* ABI 10 additive commands. Existing ABI 9 event layout is unchanged. SIMD is
 * opt-in, read-only, and fetched while the exact handle remains stopped. */
struct akdbg_capture_options {
	struct akdbg_header hdr;
	__u32 flags;
	__u32 reserved;
};

struct akdbg_stop_simd {
	struct akdbg_header hdr;
	__u32 handle;
	__u32 flags;
	__u64 vregs[32][2]; /* little-endian low/high 64-bit halves */
	__u32 fpsr;
	__u32 fpcr;
};

/* Bounded, best-effort group stop. The file owner must release it explicitly;
 * the kernel also sends SIGCONT on owner close or lease expiration. */
#define AKDBG_GROUP_PAUSE 1U
#define AKDBG_GROUP_RESUME 2U
#define AKDBG_GROUP_QUERY 3U
#define AKDBG_GROUP_ACTIVE 1U
struct akdbg_group_snapshot {
	struct akdbg_header hdr;
	__s32 pid;
	__u32 action;
	__u32 timeout_ms; /* 10..2000; never an indefinite group stop */
	__u32 flags;
};

/* Physical per-task slot ceilings, not a global count of logical breakpoints.
 * Zero means unavailable; perf remains authoritative for actual allocation. */
struct akdbg_breakpoint_capacity {
 struct akdbg_header hdr;
 __u32 execute_slots;
 __u32 watchpoint_slots;
 __u32 perf_handle_budget;
 __u32 reserved;
};
struct akdbg_scoped_watch {
 struct akdbg_watch_request watch;
 __s32 pid;
 __u32 reserved;
};
#define AKDBG_IOC_CLEAR_WATCH_STATUS _IOWR(AKDBG_IOC_MAGIC, 0x15, struct akdbg_watch_clear)
#define AKDBG_IOC_ADD_SCOPED_WATCH _IOWR(AKDBG_IOC_MAGIC, 0x14, struct akdbg_scoped_watch)
#define AKDBG_IOC_SET_FUTURE_BREAKPOINT _IOWR(AKDBG_IOC_MAGIC, 0x13, struct akdbg_breakpoint_request)
#define AKDBG_IOC_BREAKPOINT_CAPACITY _IOWR(AKDBG_IOC_MAGIC, 0x12, struct akdbg_breakpoint_capacity)

#define AKDBG_IOC_VERSION        _IOWR(AKDBG_IOC_MAGIC, 0x01, struct akdbg_version)
#define AKDBG_IOC_READ_MEMORY    _IOWR(AKDBG_IOC_MAGIC, 0x02, struct akdbg_read_memory)
#define AKDBG_IOC_QUERY_PROCESS  _IOWR(AKDBG_IOC_MAGIC, 0x03, struct akdbg_process_info)
#define AKDBG_IOC_QUERY_ADDRESS  _IOWR(AKDBG_IOC_MAGIC, 0x04, struct akdbg_address_info)
#define AKDBG_IOC_SET_BREAKPOINT _IOWR(AKDBG_IOC_MAGIC, 0x05, struct akdbg_breakpoint_request)
#define AKDBG_IOC_CLEAR_BREAKPOINT _IOWR(AKDBG_IOC_MAGIC, 0x06, struct akdbg_breakpoint_clear)
#define AKDBG_IOC_RESUME_BREAKPOINT _IOWR(AKDBG_IOC_MAGIC, 0x07, struct akdbg_breakpoint_resume)
#define AKDBG_IOC_ADD_WATCH      _IOWR(AKDBG_IOC_MAGIC, 0x08, struct akdbg_watch_request)
#define AKDBG_IOC_CLEAR_WATCH    _IOWR(AKDBG_IOC_MAGIC, 0x09, struct akdbg_watch_clear)
#define AKDBG_IOC_WRITE_MEMORY   _IOWR(AKDBG_IOC_MAGIC, 0x0A, struct akdbg_write_memory)
#define AKDBG_IOC_MMAP_INJECT    _IOWR(AKDBG_IOC_MAGIC, 0x0B, struct akdbg_mmap_inject)
#define AKDBG_IOC_RESUME_WITH_REGS _IOWR(AKDBG_IOC_MAGIC, 0x0C, struct akdbg_resume_with_regs)
#define AKDBG_IOC_INJECT_FD      _IOWR(AKDBG_IOC_MAGIC, 0x0D, struct akdbg_inject_fd)
#define AKDBG_IOC_GET_STATS      _IOR(AKDBG_IOC_MAGIC, 0x0E, struct akdbg_stats)
#define AKDBG_IOC_SET_CAPTURE_OPTIONS _IOW(AKDBG_IOC_MAGIC, 0x0F, struct akdbg_capture_options)
#define AKDBG_IOC_GET_STOP_SIMD _IOWR(AKDBG_IOC_MAGIC, 0x10, struct akdbg_stop_simd)
#define AKDBG_IOC_GROUP_SNAPSHOT _IOWR(AKDBG_IOC_MAGIC, 0x11, struct akdbg_group_snapshot)

#endif

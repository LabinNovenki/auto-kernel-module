/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef AKDBG_UAPI_H
#define AKDBG_UAPI_H

#include <linux/ioctl.h>
#include <linux/types.h>

#define AKDBG_PROTOCOL_MAGIC ((__u64)0x4b444247deadbeefULL)
#define AKDBG_ABI_VERSION 1
#define AKDBG_IOC_MAGIC 0xDB
#define AKDBG_MAX_READ (256U * 1024U)
#define AKDBG_COMM_LEN 16

enum akdbg_command {
	AKDBG_CMD_GET_VERSION = 1,
	AKDBG_CMD_READ_MEMORY = 2,
	AKDBG_CMD_QUERY_PROCESS = 3,
	AKDBG_CMD_QUERY_ADDRESS = 4,
	AKDBG_CMD_SET_BREAKPOINT = 5,
	AKDBG_CMD_CLEAR_BREAKPOINT = 6,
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

struct akdbg_process_info {
	struct akdbg_header hdr;
	__s32 pid;
	__s32 tgid;
	__u64 mm_cookie; /* opaque diagnostic identifier; never a kernel pointer */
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
};

#define AKDBG_IOC_VERSION _IOWR(AKDBG_IOC_MAGIC, 0x01, struct akdbg_version)
#define AKDBG_IOC_READ_MEMORY _IOWR(AKDBG_IOC_MAGIC, 0x02, struct akdbg_read_memory)
#define AKDBG_IOC_QUERY_PROCESS _IOWR(AKDBG_IOC_MAGIC, 0x03, struct akdbg_process_info)
#define AKDBG_IOC_QUERY_ADDRESS _IOWR(AKDBG_IOC_MAGIC, 0x04, struct akdbg_address_info)
#define AKDBG_IOC_SET_BREAKPOINT _IOWR(AKDBG_IOC_MAGIC, 0x05, struct akdbg_breakpoint_request)
#define AKDBG_IOC_CLEAR_BREAKPOINT _IOWR(AKDBG_IOC_MAGIC, 0x06, struct akdbg_breakpoint_clear)

#endif

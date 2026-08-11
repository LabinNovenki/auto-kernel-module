// SPDX-License-Identifier: GPL-2.0
#include <linux/capability.h>
#include <linux/uaccess.h>
#include "akdbg_internal.h"

static int akdbg_validate(const struct akdbg_header *hdr, u32 command)
{
	if (hdr->magic != AKDBG_PROTOCOL_MAGIC)
		return -EPROTO;
	if (hdr->abi_version != AKDBG_ABI_VERSION || hdr->command != command)
		return -EPROTONOSUPPORT;
	return 0;
}

#define AKDBG_COPY_IN(type, name, uptr, expected) \
	type name; \
	do { \
		if (copy_from_user(&(name), (uptr), sizeof(name))) return -EFAULT; \
		ret = akdbg_validate(&(name).hdr, (expected)); \
		if (ret) return ret; \
	} while (0)

long akdbg_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	void __user *uptr = (void __user *)arg;
	int ret;

	if (_IOC_TYPE(cmd) != AKDBG_IOC_MAGIC)
		return -ENOTTY;
	if (!capable(CAP_SYS_PTRACE))
		return -EPERM;

	switch (cmd) {
	case AKDBG_IOC_VERSION: {
		AKDBG_COPY_IN(struct akdbg_version, req, uptr, AKDBG_CMD_GET_VERSION);
		req.kernel_abi = AKDBG_ABI_VERSION;
		req.feature_flags = 0x7; /* memory, process metadata, hw breakpoints */
		ret = 0;
		if (copy_to_user(uptr, &req, sizeof(req))) ret = -EFAULT;
		return ret;
	}
	case AKDBG_IOC_READ_MEMORY: {
		AKDBG_COPY_IN(struct akdbg_read_memory, req, uptr, AKDBG_CMD_READ_MEMORY);
		ret = akdbg_read_memory(&req);
		if (!ret && copy_to_user(uptr, &req, sizeof(req))) ret = -EFAULT;
		return ret;
	}
	case AKDBG_IOC_QUERY_PROCESS: {
		AKDBG_COPY_IN(struct akdbg_process_info, req, uptr, AKDBG_CMD_QUERY_PROCESS);
		ret = akdbg_query_process(&req);
		if (!ret && copy_to_user(uptr, &req, sizeof(req))) ret = -EFAULT;
		return ret;
	}
	case AKDBG_IOC_QUERY_ADDRESS: {
		AKDBG_COPY_IN(struct akdbg_address_info, req, uptr, AKDBG_CMD_QUERY_ADDRESS);
		ret = akdbg_query_address(&req);
		if (!ret && copy_to_user(uptr, &req, sizeof(req))) ret = -EFAULT;
		return ret;
	}
	case AKDBG_IOC_SET_BREAKPOINT: {
		AKDBG_COPY_IN(struct akdbg_breakpoint_request, req, uptr, AKDBG_CMD_SET_BREAKPOINT);
		ret = akdbg_set_breakpoint(&req);
		if (!ret && copy_to_user(uptr, &req, sizeof(req))) ret = -EFAULT;
		return ret;
	}
	case AKDBG_IOC_CLEAR_BREAKPOINT: {
		AKDBG_COPY_IN(struct akdbg_breakpoint_clear, req, uptr, AKDBG_CMD_CLEAR_BREAKPOINT);
		return akdbg_clear_breakpoint(req.handle);
	}
	default:
		return -ENOTTY;
	}
}

// SPDX-License-Identifier: GPL-2.0
/* Custom build services may ignore Kbuild ccflags-y. Keep every function in
 * this translation unit safe for task/perf context without borrowing NEON. */
#if defined(__clang__) && defined(__aarch64__)
#pragma clang attribute push (__attribute__((target("no-neon,no-fp-armv8"))), apply_to = function)
#endif
#include <linux/capability.h>
#include <linux/uaccess.h>
#include "akdbg_internal.h"

static int akdbg_validate(const struct akdbg_header *hdr, u32 command)
{
	if (hdr->magic != AKDBG_PROTOCOL_MAGIC)
		return -EPROTO;
	if ((hdr->abi_version != AKDBG_ABI_VERSION &&
	     !(hdr->abi_version == AKDBG_ABI_COMPAT_VERSION && command <= AKDBG_CMD_GET_STATS) &&
	     !(hdr->abi_version == 10 && command <= AKDBG_CMD_GROUP_SNAPSHOT)) ||
	    hdr->command != command)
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
	case AKDBG_IOC_BREAKPOINT_CAPACITY: {
        AKDBG_COPY_IN(struct akdbg_breakpoint_capacity, req, uptr, AKDBG_CMD_BREAKPOINT_CAPACITY);
        if (req.reserved) return -EINVAL;
        req.execute_slots = akdbg_hardware_slots(false);
        req.watchpoint_slots = akdbg_hardware_slots(true);
        req.perf_handle_budget = AKDBG_PERF_HANDLE_BUDGET;
        return copy_to_user(uptr, &req, sizeof(req)) ? -EFAULT : 0;
    }
    case AKDBG_IOC_VERSION: {
		AKDBG_COPY_IN(struct akdbg_version, req, uptr, AKDBG_CMD_GET_VERSION);
		req.kernel_abi = AKDBG_ABI_VERSION;
		req.feature_flags = AKDBG_FEATURE_MEMORY |
			AKDBG_FEATURE_PROCESS_INFO |
			AKDBG_FEATURE_HW_BREAKPOINT |
			AKDBG_FEATURE_REGISTER_SNAPSHOT |
			AKDBG_FEATURE_EXECUTION_CONTROL |
			AKDBG_FEATURE_EARLY_ATTACH |
			AKDBG_FEATURE_EXTERNAL_DEBUGGER_HANDOFF |
			AKDBG_FEATURE_MEMORY_WRITE |
			AKDBG_FEATURE_INJECT |
			AKDBG_FEATURE_EXCLUSIVE_OWNER |
			AKDBG_FEATURE_GROUP_SNAPSHOT;
		if (akdbg_simd_available())
			req.feature_flags |= AKDBG_FEATURE_SIMD_SNAPSHOT;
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
	case AKDBG_IOC_SET_FUTURE_BREAKPOINT:
	case AKDBG_IOC_SET_BREAKPOINT: {
		AKDBG_COPY_IN(struct akdbg_breakpoint_request, req, uptr, cmd == AKDBG_IOC_SET_FUTURE_BREAKPOINT ? AKDBG_CMD_SET_FUTURE_BREAKPOINT : AKDBG_CMD_SET_BREAKPOINT);
		ret = akdbg_set_breakpoint(file, &req);
		if (!ret && copy_to_user(uptr, &req, sizeof(req))) {
			int clear_ret;
			u32 clear_flags = 0;

			clear_ret = akdbg_clear_breakpoint(file, req.handle, &clear_flags);
			if (clear_ret)
				pr_warn("akdbg: failed to roll back breakpoint %u: %d\n",
					req.handle, clear_ret);
			ret = -EFAULT;
		}
		return ret;
	}
	case AKDBG_IOC_CLEAR_BREAKPOINT: {
		AKDBG_COPY_IN(struct akdbg_breakpoint_clear, req, uptr, AKDBG_CMD_CLEAR_BREAKPOINT);
		ret = akdbg_clear_breakpoint(file, req.handle, &req.flags);
		if (!ret && copy_to_user(uptr, &req, sizeof(req)))
			ret = -EFAULT;
		return ret;
	}
	case AKDBG_IOC_RESUME_BREAKPOINT: {
		AKDBG_COPY_IN(struct akdbg_breakpoint_resume, req, uptr,
			      AKDBG_CMD_RESUME_BREAKPOINT);
		return akdbg_resume_breakpoint(file, req.handle, req.action);
	}
	case AKDBG_IOC_ADD_SCOPED_WATCH: {
        struct akdbg_scoped_watch req;
        if (copy_from_user(&req, uptr, sizeof(req))) return -EFAULT;
        ret = akdbg_validate(&req.watch.hdr, AKDBG_CMD_ADD_SCOPED_WATCH);
        if (ret) return ret;
        if (req.pid <= 0 || req.reserved) return -EINVAL;
        ret = akdbg_add_scoped_watch(file, &req.watch, req.pid);
        if (!ret && copy_to_user(uptr, &req, sizeof(req))) {
            akdbg_clear_watch(file, req.watch.handle); return -EFAULT;
        }
        return ret;
    }
    case AKDBG_IOC_ADD_WATCH: {
		AKDBG_COPY_IN(struct akdbg_watch_request, req, uptr,
			      AKDBG_CMD_ADD_WATCH);
		ret = akdbg_add_watch(file, &req);
		if (!ret && copy_to_user(uptr, &req, sizeof(req))) {
			akdbg_clear_watch(file, req.handle);
			ret = -EFAULT;
		}
		return ret;
	}
	case AKDBG_IOC_CLEAR_WATCH_STATUS: {
        AKDBG_COPY_IN(struct akdbg_watch_clear, req, uptr, AKDBG_CMD_CLEAR_WATCH_STATUS);
        req.reserved = 0;
        ret = akdbg_clear_watch_status(file, req.handle, &req.reserved);
        if (!ret && copy_to_user(uptr, &req, sizeof(req))) return -EFAULT;
        return ret;
    }
    case AKDBG_IOC_CLEAR_WATCH: {
		AKDBG_COPY_IN(struct akdbg_watch_clear, req, uptr,
			      AKDBG_CMD_CLEAR_WATCH);
		return akdbg_clear_watch(file, req.handle);
	}
	case AKDBG_IOC_WRITE_MEMORY: {
		AKDBG_COPY_IN(struct akdbg_write_memory, req, uptr, AKDBG_CMD_WRITE_MEMORY);
		ret = akdbg_write_memory(&req);
		if (!ret && copy_to_user(uptr, &req, sizeof(req))) ret = -EFAULT;
		return ret;
	}
	case AKDBG_IOC_MMAP_INJECT: {
		AKDBG_COPY_IN(struct akdbg_mmap_inject, req, uptr, AKDBG_CMD_MMAP_INJECT);
		ret = akdbg_mmap_inject(&req);
		if (!ret && copy_to_user(uptr, &req, sizeof(req))) ret = -EFAULT;
		return ret;
	}
	case AKDBG_IOC_RESUME_WITH_REGS: {
		AKDBG_COPY_IN(struct akdbg_resume_with_regs, req, uptr, AKDBG_CMD_RESUME_WITH_REGS);
		return akdbg_resume_with_regs(file, &req);
	}
	case AKDBG_IOC_INJECT_FD: {
		AKDBG_COPY_IN(struct akdbg_inject_fd, req, uptr, AKDBG_CMD_INJECT_FD);
		ret = akdbg_inject_fd(&req);
		if (!ret && copy_to_user(uptr, &req, sizeof(req))) ret = -EFAULT;
		return ret;
	}
	case AKDBG_IOC_GET_STATS: {
		AKDBG_COPY_IN(struct akdbg_stats, req, uptr, AKDBG_CMD_GET_STATS);
		akdbg_event_stats(&req.dropped_events, &req.last_sequence);
		ret = 0;
		if (copy_to_user(uptr, &req, sizeof(req))) ret = -EFAULT;
		return ret;
	}
	case AKDBG_IOC_SET_CAPTURE_OPTIONS: {
		AKDBG_COPY_IN(struct akdbg_capture_options, req, uptr, AKDBG_CMD_SET_CAPTURE_OPTIONS);
		if (req.reserved)
			return -EINVAL;
		return akdbg_set_capture_options(req.flags);
	}
	case AKDBG_IOC_GET_STOP_SIMD: {
		AKDBG_COPY_IN(struct akdbg_stop_simd, req, uptr, AKDBG_CMD_GET_STOP_SIMD);
		ret = akdbg_get_stop_simd(file, &req);
		if (!ret && copy_to_user(uptr, &req, sizeof(req))) ret = -EFAULT;
		return ret;
	}
	case AKDBG_IOC_GROUP_SNAPSHOT: {
		AKDBG_COPY_IN(struct akdbg_group_snapshot, req, uptr, AKDBG_CMD_GROUP_SNAPSHOT);
		ret = akdbg_group_snapshot(file, &req);
		if (!ret && copy_to_user(uptr, &req, sizeof(req))) {
			akdbg_release_group_snapshot(file);
			ret = -EFAULT;
		}
		return ret;
	}
	default:
		return -ENOTTY;
	}
}

#if defined(__clang__) && defined(__aarch64__)
#pragma clang attribute pop
#endif

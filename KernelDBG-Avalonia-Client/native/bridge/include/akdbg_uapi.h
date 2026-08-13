/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef AKDBG_BRIDGE_UAPI_WRAPPER_H
#define AKDBG_BRIDGE_UAPI_WRAPPER_H

/* Compile against the kernel module's canonical UAPI, never a copied ABI. */
#include "../../../../android-kernel-debugger/include/uapi/akdbg.h"

#ifdef __cplusplus
#include <cstddef>

static_assert(sizeof(void*) == 8, "AKDBG bridge is an ARM64-only binary");
static_assert(sizeof(unsigned long) == 8, "AKDBG ioctl ABI requires a 64-bit userspace");
static_assert(AKDBG_ABI_VERSION == 6);
static_assert(AKDBG_WATCH_ALLOW_EXTERNAL_DEBUGGER == (1U << 0));
static_assert(AKDBG_EVENT_EXTERNAL_DEBUGGER_HANDOFF == (1U << 6));
static_assert(sizeof(akdbg_header) == 16);
static_assert(sizeof(akdbg_version) == 24);
static_assert(sizeof(akdbg_read_memory) == 48);
static_assert(sizeof(akdbg_process_info) == 120);
static_assert(sizeof(akdbg_address_info) == 56);
static_assert(sizeof(akdbg_breakpoint_request) == 40);
static_assert(sizeof(akdbg_breakpoint_clear) == 24);
static_assert(sizeof(akdbg_breakpoint_resume) == 24);
static_assert(sizeof(akdbg_watch_request) == 168);
static_assert(sizeof(akdbg_watch_clear) == 24);
static_assert(sizeof(akdbg_event) == 328);
static_assert(offsetof(akdbg_read_memory, user_buffer) == 32);
static_assert(offsetof(akdbg_read_memory, bytes_read) == 44);
static_assert(offsetof(akdbg_process_info, mm_cookie) == 24);
static_assert(offsetof(akdbg_process_info, pgd_phys) == 32);
static_assert(offsetof(akdbg_process_info, comm) == 104);
static_assert(offsetof(akdbg_address_info, address) == 24);
static_assert(offsetof(akdbg_address_info, vm_flags) == 48);
static_assert(offsetof(akdbg_breakpoint_request, address) == 24);
static_assert(offsetof(akdbg_breakpoint_request, handle) == 36);
static_assert(offsetof(akdbg_watch_request, flags) == 32);
static_assert(offsetof(akdbg_watch_request, pattern) == 40);
static_assert(offsetof(akdbg_event, reg_flags) == 56);
static_assert(offsetof(akdbg_event, rule_handle) == 64);
static_assert(offsetof(akdbg_event, regs) == 72);
static_assert(offsetof(akdbg_event, pstate) == 320);
static_assert(_IOC_SIZE(AKDBG_IOC_VERSION) == sizeof(akdbg_version));
static_assert(_IOC_SIZE(AKDBG_IOC_READ_MEMORY) == sizeof(akdbg_read_memory));
static_assert(_IOC_SIZE(AKDBG_IOC_QUERY_PROCESS) == sizeof(akdbg_process_info));
static_assert(_IOC_SIZE(AKDBG_IOC_QUERY_ADDRESS) == sizeof(akdbg_address_info));
static_assert(_IOC_SIZE(AKDBG_IOC_SET_BREAKPOINT) == sizeof(akdbg_breakpoint_request));
static_assert(_IOC_SIZE(AKDBG_IOC_CLEAR_BREAKPOINT) == sizeof(akdbg_breakpoint_clear));
static_assert(_IOC_SIZE(AKDBG_IOC_RESUME_BREAKPOINT) == sizeof(akdbg_breakpoint_resume));
static_assert(_IOC_SIZE(AKDBG_IOC_ADD_WATCH) == sizeof(akdbg_watch_request));
static_assert(_IOC_SIZE(AKDBG_IOC_CLEAR_WATCH) == sizeof(akdbg_watch_clear));
static_assert(AKDBG_IOC_VERSION == 0xC018DB01UL);
static_assert(AKDBG_IOC_READ_MEMORY == 0xC030DB02UL);
static_assert(AKDBG_IOC_QUERY_PROCESS == 0xC078DB03UL);
static_assert(AKDBG_IOC_QUERY_ADDRESS == 0xC038DB04UL);
static_assert(AKDBG_IOC_SET_BREAKPOINT == 0xC028DB05UL);
static_assert(AKDBG_IOC_CLEAR_BREAKPOINT == 0xC018DB06UL);
static_assert(AKDBG_IOC_RESUME_BREAKPOINT == 0xC018DB07UL);
static_assert(AKDBG_IOC_ADD_WATCH == 0xC0A8DB08UL);
static_assert(AKDBG_IOC_CLEAR_WATCH == 0xC018DB09UL);
#endif

#endif

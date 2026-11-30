/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef AKDBG_BRIDGE_UAPI_WRAPPER_H
#define AKDBG_BRIDGE_UAPI_WRAPPER_H

/* Compile against the kernel module's canonical UAPI, never a copied ABI. */
#include "../../../../android-kernel-debugger-6.12/include/uapi/akdbg.h"

#ifdef __cplusplus
#include <cstddef>

static_assert(sizeof(void*) == 8, "AKDBG bridge is an ARM64-only binary");
static_assert(sizeof(unsigned long) == 8, "AKDBG ioctl ABI requires a 64-bit userspace");
static_assert(AKDBG_ABI_VERSION == 11);
static_assert(sizeof(akdbg_breakpoint_capacity) == 32);
static_assert(sizeof(akdbg_scoped_watch) == 176);
static_assert(AKDBG_IOC_BREAKPOINT_CAPACITY == 0xC020DB12UL);
static_assert(AKDBG_IOC_SET_FUTURE_BREAKPOINT == 0xC028DB13UL);
static_assert(AKDBG_IOC_ADD_SCOPED_WATCH == 0xC0B0DB14UL);
static_assert(AKDBG_IOC_CLEAR_WATCH_STATUS == 0xC018DB15UL);
static_assert(sizeof(akdbg_capture_options) == 24);
static_assert(sizeof(akdbg_stop_simd) == 544);
static_assert(offsetof(akdbg_stop_simd, vregs) == 24);
static_assert(AKDBG_WATCH_ALLOW_EXTERNAL_DEBUGGER == (1U << 0));
static_assert(AKDBG_EVENT_EXTERNAL_DEBUGGER_HANDOFF == (1U << 6));
static_assert(AKDBG_EVENT_REGS_TPIDR == (1U << 1));
static_assert(AKDBG_EVENT_REGS_SIMD == (1U << 2));

/* Size checks */
static_assert(sizeof(akdbg_header) == 16);
static_assert(sizeof(akdbg_version) == 24);
static_assert(sizeof(akdbg_read_memory) == 48);
static_assert(sizeof(akdbg_write_memory) == 48);
static_assert(sizeof(akdbg_mmap_inject) == 48);
static_assert(sizeof(akdbg_inject_fd) == 280);
static_assert(sizeof(akdbg_resume_with_regs) == 312);
static_assert(sizeof(akdbg_process_info) == 120);
static_assert(sizeof(akdbg_address_info) == 56);
static_assert(sizeof(akdbg_breakpoint_request) == 40);
static_assert(sizeof(akdbg_breakpoint_clear) == 24);
static_assert(sizeof(akdbg_breakpoint_resume) == 24);
static_assert(sizeof(akdbg_watch_request) == 168);
static_assert(sizeof(akdbg_watch_clear) == 24);
static_assert(sizeof(akdbg_event) == 336);
static_assert(sizeof(akdbg_stats) == 32);

/* Offset checks */
static_assert(offsetof(akdbg_read_memory, user_buffer) == 32);
static_assert(offsetof(akdbg_read_memory, bytes_read) == 44);
static_assert(offsetof(akdbg_write_memory, user_buffer) == 32);
static_assert(offsetof(akdbg_write_memory, bytes_written) == 44);
static_assert(offsetof(akdbg_mmap_inject, hint_address) == 24);
static_assert(offsetof(akdbg_mmap_inject, result_address) == 40);
static_assert(offsetof(akdbg_inject_fd, result_fd) == 20);
static_assert(offsetof(akdbg_inject_fd, src_path) == 24);
static_assert(offsetof(akdbg_resume_with_regs, reg_mask) == 24);
static_assert(offsetof(akdbg_resume_with_regs, pstate_mask) == 36);
static_assert(offsetof(akdbg_resume_with_regs, regs) == 40);
static_assert(offsetof(akdbg_resume_with_regs, pc) == 288);
static_assert(offsetof(akdbg_resume_with_regs, sp) == 296);
static_assert(offsetof(akdbg_resume_with_regs, pstate) == 304);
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
static_assert(offsetof(akdbg_event, tpidr_el0) == 328);
static_assert(offsetof(akdbg_stats, dropped_events) == 16);
static_assert(offsetof(akdbg_stats, last_sequence) == 24);

/* ioctl size checks */
static_assert(_IOC_SIZE(AKDBG_IOC_VERSION) == sizeof(akdbg_version));
static_assert(_IOC_SIZE(AKDBG_IOC_READ_MEMORY) == sizeof(akdbg_read_memory));
static_assert(_IOC_SIZE(AKDBG_IOC_QUERY_PROCESS) == sizeof(akdbg_process_info));
static_assert(_IOC_SIZE(AKDBG_IOC_QUERY_ADDRESS) == sizeof(akdbg_address_info));
static_assert(_IOC_SIZE(AKDBG_IOC_SET_BREAKPOINT) == sizeof(akdbg_breakpoint_request));
static_assert(_IOC_SIZE(AKDBG_IOC_CLEAR_BREAKPOINT) == sizeof(akdbg_breakpoint_clear));
static_assert(_IOC_SIZE(AKDBG_IOC_RESUME_BREAKPOINT) == sizeof(akdbg_breakpoint_resume));
static_assert(_IOC_SIZE(AKDBG_IOC_ADD_WATCH) == sizeof(akdbg_watch_request));
static_assert(_IOC_SIZE(AKDBG_IOC_CLEAR_WATCH) == sizeof(akdbg_watch_clear));
static_assert(_IOC_SIZE(AKDBG_IOC_WRITE_MEMORY) == sizeof(akdbg_write_memory));
static_assert(_IOC_SIZE(AKDBG_IOC_MMAP_INJECT) == sizeof(akdbg_mmap_inject));
static_assert(_IOC_SIZE(AKDBG_IOC_RESUME_WITH_REGS) == sizeof(akdbg_resume_with_regs));
static_assert(_IOC_SIZE(AKDBG_IOC_INJECT_FD) == sizeof(akdbg_inject_fd));
static_assert(_IOC_SIZE(AKDBG_IOC_GET_STATS) == sizeof(akdbg_stats));

/* ioctl value checks */
static_assert(AKDBG_IOC_VERSION == 0xC018DB01UL);
static_assert(AKDBG_IOC_READ_MEMORY == 0xC030DB02UL);
static_assert(AKDBG_IOC_QUERY_PROCESS == 0xC078DB03UL);
static_assert(AKDBG_IOC_QUERY_ADDRESS == 0xC038DB04UL);
static_assert(AKDBG_IOC_SET_BREAKPOINT == 0xC028DB05UL);
static_assert(AKDBG_IOC_CLEAR_BREAKPOINT == 0xC018DB06UL);
static_assert(AKDBG_IOC_RESUME_BREAKPOINT == 0xC018DB07UL);
static_assert(AKDBG_IOC_ADD_WATCH == 0xC0A8DB08UL);
static_assert(AKDBG_IOC_CLEAR_WATCH == 0xC018DB09UL);
static_assert(AKDBG_IOC_GET_STATS == 0x8020DB0EUL);
#endif

#endif

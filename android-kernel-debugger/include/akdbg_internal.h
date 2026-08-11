/* SPDX-License-Identifier: GPL-2.0 */
#ifndef AKDBG_INTERNAL_H
#define AKDBG_INTERNAL_H

#include <linux/fs.h>
#include <linux/list.h>
#include <linux/perf_event.h>
#include <linux/poll.h>
#include <linux/spinlock.h>
#include <linux/wait.h>
#include "uapi/akdbg.h"

#define AKDBG_DEVICE_NAME "akdbg"
#define AKDBG_MAX_BREAKPOINTS 64
#define AKDBG_EVENT_CAPACITY 256

struct akdbg_breakpoint {
	struct list_head node;
	struct perf_event *event;
	u32 handle;
	u32 type;
	pid_t tid;
	u64 address;
};

int akdbg_authorize_task(struct task_struct *task);
long akdbg_ioctl(struct file *file, unsigned int cmd, unsigned long arg);
int akdbg_read_memory(struct akdbg_read_memory *req);
int akdbg_query_process(struct akdbg_process_info *req);
int akdbg_query_address(struct akdbg_address_info *req);
int akdbg_set_breakpoint(struct akdbg_breakpoint_request *req);
int akdbg_clear_breakpoint(u32 handle);
void akdbg_clear_all_breakpoints(void);
int akdbg_symbols_init(void);
struct perf_event *akdbg_register_task_breakpoint(
	struct perf_event_attr *attr, perf_overflow_handler_t handler,
	void *context, struct task_struct *task);
void akdbg_unregister_task_breakpoint(struct perf_event *event);

void akdbg_event_push(const struct akdbg_event *event);
ssize_t akdbg_event_read(char __user *buf, size_t count, bool nonblock);
__poll_t akdbg_event_poll(struct file *file, poll_table *wait);
void akdbg_events_init(void);

#endif

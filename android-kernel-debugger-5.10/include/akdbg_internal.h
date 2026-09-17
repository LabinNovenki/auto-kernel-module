/* SPDX-License-Identifier: GPL-2.0 */
#ifndef AKDBG_INTERNAL_H
#define AKDBG_INTERNAL_H

#include <linux/completion.h>
#include <linux/fs.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/perf_event.h>
#include <linux/poll.h>
#include <linux/refcount.h>
#include <linux/spinlock.h>
#include <linux/task_work.h>
#include <linux/tracepoint.h>
#include <linux/wait.h>
#include <asm/debug-monitors.h>
#include "uapi/akdbg.h"

#define AKDBG_DEVICE_NAME "akdbg"

struct akdbg_breakpoint {
	struct list_head node;
	struct perf_event *event;
	struct file *owner;
	u32 handle;
	u32 type;
	pid_t tid;
	u64 address;
	u32 base_event_flags;
	u32 rule_handle;
	u32 stop_reason;
	u32 timeout_ms;
	u32 watch_flags;
	bool future_threads;
	struct task_struct *task;
	atomic_t state;
	atomic_t detached;
	atomic_t removed;
	atomic_t step_active;
	atomic_t resume_action;
	wait_queue_head_t resume_wait;
	struct completion step_finished;
	struct mutex control_lock;
	refcount_t refs;
	struct akdbg_stop_simd simd;
};

int akdbg_authorize_task(struct task_struct *task);
long akdbg_ioctl(struct file *file, unsigned int cmd, unsigned long arg);
int akdbg_read_memory(struct akdbg_read_memory *req);
int akdbg_write_memory(struct akdbg_write_memory *req);
int akdbg_mmap_inject(struct akdbg_mmap_inject *req);
int akdbg_inject_fd(struct akdbg_inject_fd *req);
int akdbg_query_process(struct akdbg_process_info *req);
int akdbg_query_address(struct akdbg_address_info *req);
int akdbg_set_breakpoint(struct file *owner,
			 struct akdbg_breakpoint_request *req);
int akdbg_clear_breakpoint(struct file *owner, u32 handle, u32 *flags);
int akdbg_resume_breakpoint(struct file *owner, u32 handle, u32 action);
int akdbg_resume_with_regs(struct file *owner,
			    struct akdbg_resume_with_regs *req);
struct akdbg_breakpoint *akdbg_prepare_watch_stop(struct file *owner,
						 u32 rule_handle,
						 u32 stop_reason,
						 u32 timeout_ms,
						 u32 watch_flags);
void akdbg_run_prepared_watch_stop(struct akdbg_breakpoint *slot);
void akdbg_clear_file_breakpoints(struct file *owner);
void akdbg_clear_all_breakpoints(void);
int akdbg_breakpoints_init(void);
void akdbg_breakpoints_exit(void);
int akdbg_set_capture_options(u32 flags);
int akdbg_get_stop_simd(struct file *owner, struct akdbg_stop_simd *request);
bool akdbg_simd_available(void);
void akdbg_preserve_user_simd(void);
int akdbg_group_snapshot(struct file *owner, struct akdbg_group_snapshot *request);
void akdbg_release_group_snapshot(struct file *owner);
int akdbg_add_scoped_watch(struct file *owner, struct akdbg_watch_request *request, pid_t pid);
int akdbg_clear_watch_status(struct file *owner, u32 handle, u32 *matched);
bool akdbg_stop_pending(struct file *owner, u32 handle);
int akdbg_symbols_init(void);
void akdbg_poll_wait(struct file *file, wait_queue_head_t *queue, poll_table *wait);
u32 akdbg_hardware_slots(bool watchpoint);
int akdbg_tracepoint_register(struct tracepoint *tracepoint, void *probe,
			      void *data);
int akdbg_tracepoint_unregister(struct tracepoint *tracepoint, void *probe,
				void *data);
struct tracepoint *akdbg_tracepoint_lookup(const char *name);
struct perf_event *akdbg_register_task_breakpoint(
	struct perf_event_attr *attr, perf_overflow_handler_t handler,
	void *context, struct task_struct *task);
void akdbg_unregister_task_breakpoint(struct perf_event *event);
void akdbg_perf_event_disable_local(struct perf_event *event);
void akdbg_perf_event_enable(struct perf_event *event);
int akdbg_task_work_add(struct task_struct *task, struct callback_head *work,
			enum task_work_notify_mode mode);
void akdbg_user_enable_single_step(struct task_struct *task);
void akdbg_user_disable_single_step(struct task_struct *task);
void akdbg_register_user_step_hook(struct step_hook *hook);
void akdbg_unregister_user_step_hook(struct step_hook *hook);
int akdbg_alloc_fd(unsigned int start, unsigned int end, unsigned int flags);
struct file *akdbg_filp_open(const char *path, int flags, umode_t mode);
int akdbg_filp_close(struct file *filp);
ssize_t akdbg_kernel_read(struct file *file, void *buf, size_t count,
			   loff_t *pos);
ssize_t akdbg_kernel_write(struct file *file, const void *buf, size_t count,
			    loff_t *pos);
struct file *akdbg_shmem_file_setup(const char *name, loff_t size,
				     unsigned long flags);

int akdbg_add_watch(struct file *owner, struct akdbg_watch_request *request);
int akdbg_clear_watch(struct file *owner, u32 handle);
void akdbg_clear_file_watches(struct file *owner);
void akdbg_clear_all_watches(void);
void akdbg_clear_file_state(struct file *owner);
int akdbg_watches_init(void);
void akdbg_watches_exit(void);

void akdbg_event_push(const struct akdbg_event *event);
void akdbg_event_push_watch_expired(u32 rule_handle);
void akdbg_event_stats(u64 *dropped, u64 *sequence);
ssize_t akdbg_event_read(char __user *buf, size_t count, bool nonblock);
__poll_t akdbg_event_poll(struct file *file, poll_table *wait);
void akdbg_events_init(void);
void akdbg_events_discard(void);

#endif

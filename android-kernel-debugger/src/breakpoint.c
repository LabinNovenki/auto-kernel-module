// SPDX-License-Identifier: GPL-2.0
#include <linux/hw_breakpoint.h>
#include <linux/ktime.h>
#include <linux/ptrace.h>
#include <linux/sched/signal.h>
#include <asm/ptrace.h>
#include "akdbg_internal.h"

static LIST_HEAD(breakpoints);
static DEFINE_MUTEX(breakpoints_lock);
static atomic_t next_handle = ATOMIC_INIT(1);
static atomic64_t next_sequence = ATOMIC64_INIT(0);

static struct task_struct *akdbg_bp_get_task(pid_t tid)
{
	struct task_struct *task;
	rcu_read_lock();
	task = find_task_by_vpid(tid);
	if (task) get_task_struct(task);
	rcu_read_unlock();
	return task;
}

static void akdbg_bp_hit(struct perf_event *bp, struct perf_sample_data *data,
			 struct pt_regs *regs)
{
	struct akdbg_breakpoint *slot = bp->overflow_handler_context;
	struct akdbg_event event = { };

	event.sequence = atomic64_inc_return(&next_sequence);
	event.timestamp_ns = ktime_get_ns();
	event.address = slot->address;
	event.pc = instruction_pointer(regs);
	event.sp = user_stack_pointer(regs);
	event.pid = task_tgid_nr(current);
	event.tid = task_pid_nr(current);
	event.handle = slot->handle;
	event.type = slot->type;
	akdbg_event_push(&event);
}

int akdbg_set_breakpoint(struct akdbg_breakpoint_request *req)
{
	struct perf_event_attr attr;
	struct akdbg_breakpoint *slot;
	struct task_struct *task;
	int ret = 0;

	if (!req->address || !req->length)
		return -EINVAL;
	task = akdbg_bp_get_task(req->tid);
	if (!task)
		return -ESRCH;
	ret = akdbg_authorize_task(task);
	if (ret)
		goto out_task;

	slot = kzalloc(sizeof(*slot), GFP_KERNEL);
	if (!slot) { ret = -ENOMEM; goto out_task; }
	slot->handle = atomic_inc_return(&next_handle);
	slot->tid = task_pid_nr(task);
	slot->type = req->type;
	slot->address = req->address;

	ptrace_breakpoint_init(&attr);
	attr.bp_addr = req->address;
	attr.bp_len = req->length;
	switch (req->type) {
	case AKDBG_BP_EXECUTE: attr.bp_type = HW_BREAKPOINT_X; break;
	case AKDBG_BP_WRITE: attr.bp_type = HW_BREAKPOINT_W; break;
	case AKDBG_BP_READWRITE: attr.bp_type = HW_BREAKPOINT_RW; break;
	default: ret = -EINVAL; goto out_slot;
	}

	mutex_lock(&breakpoints_lock);
	{
		unsigned int count = 0;
		struct akdbg_breakpoint *it;
		list_for_each_entry(it, &breakpoints, node) count++;
		if (count >= AKDBG_MAX_BREAKPOINTS) { ret = -ENOSPC; goto out_unlock; }
	}
	slot->event = akdbg_register_task_breakpoint(&attr, akdbg_bp_hit, slot, task);
	if (IS_ERR(slot->event)) {
		ret = PTR_ERR(slot->event);
		goto out_unlock;
	}
	list_add_tail(&slot->node, &breakpoints);
	req->handle = slot->handle;
	mutex_unlock(&breakpoints_lock);
	put_task_struct(task);
	return 0;
out_unlock:
	mutex_unlock(&breakpoints_lock);
out_slot:
	kfree(slot);
out_task:
	put_task_struct(task);
	return ret;
}

int akdbg_clear_breakpoint(u32 handle)
{
	struct akdbg_breakpoint *slot, *tmp;
	int ret = -ENOENT;
	mutex_lock(&breakpoints_lock);
	list_for_each_entry_safe(slot, tmp, &breakpoints, node) {
		if (slot->handle != handle) continue;
		list_del(&slot->node);
		akdbg_unregister_task_breakpoint(slot->event);
		kfree(slot);
		ret = 0;
		break;
	}
	mutex_unlock(&breakpoints_lock);
	return ret;
}

void akdbg_clear_all_breakpoints(void)
{
	struct akdbg_breakpoint *slot, *tmp;
	mutex_lock(&breakpoints_lock);
	list_for_each_entry_safe(slot, tmp, &breakpoints, node) {
		list_del(&slot->node);
		akdbg_unregister_task_breakpoint(slot->event);
		kfree(slot);
	}
	mutex_unlock(&breakpoints_lock);
}

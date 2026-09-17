// SPDX-License-Identifier: GPL-2.0
/* Custom build services may ignore Kbuild ccflags-y. Keep every function in
 * this translation unit safe for task/perf context without borrowing NEON. */
#if defined(__clang__) && defined(__aarch64__)
#pragma clang attribute push (__attribute__((target("no-neon,no-fp-armv8"))), apply_to = function)
#endif
#include <linux/bug.h>
#include <linux/hw_breakpoint.h>
#include <linux/jiffies.h>
#include <linux/ktime.h>
#include <linux/pid.h>
#include <linux/ptrace.h>
#include <linux/rcupdate.h>
#include <linux/rculist.h>
#include <linux/sched/jobctl.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/task_work.h>
#include <asm/debug-monitors.h>
#include <asm/fpsimd.h>
#include <asm/processor.h>
#include <asm/ptrace.h>
#include "akdbg_internal.h"

enum akdbg_bp_state {
	AKDBG_BP_ARMED = 0,
	AKDBG_BP_PARK_PENDING,
	AKDBG_BP_STOPPED,
	AKDBG_BP_RESUMING,
	AKDBG_BP_STEPPING,
	AKDBG_BP_REARM_PENDING,
	AKDBG_BP_DISABLED,
	AKDBG_BP_DETACHED,
};

enum akdbg_work_action {
	AKDBG_WORK_PARK_HIT = 1,
	AKDBG_WORK_REARM_CONTINUE,
	AKDBG_WORK_REARM_AND_PARK,
};

struct akdbg_bp_work {
	struct callback_head work;
	struct akdbg_breakpoint *slot;
	u32 action;
	struct akdbg_event event;
};

static LIST_HEAD(breakpoints);
static DEFINE_MUTEX(breakpoints_lock);
static DEFINE_MUTEX(future_lifecycle_lock);
static atomic_t next_handle = ATOMIC_INIT(1);
static atomic64_t next_sequence = ATOMIC64_INIT(0);
static u32 capture_options;

int akdbg_set_capture_options(u32 flags)
{
	if (flags & ~AKDBG_CAPTURE_SIMD)
		return -EINVAL;
	if ((flags & AKDBG_CAPTURE_SIMD) && !akdbg_simd_available())
		return -EOPNOTSUPP;
	WRITE_ONCE(capture_options, flags);
	return 0;
}

/* Only call at the sleepable return-to-user boundary, never from perf/NMI. */
static void akdbg_capture_simd(struct akdbg_breakpoint *slot,
			       struct akdbg_event *event)
{
	slot->simd.flags = 0;
	if (!(READ_ONCE(capture_options) & AKDBG_CAPTURE_SIMD))
		return;
	akdbg_preserve_user_simd();
	BUILD_BUG_ON(sizeof(slot->simd.vregs) !=
		     sizeof(current->thread.uw.fpsimd_state.vregs));
	memcpy(slot->simd.vregs, current->thread.uw.fpsimd_state.vregs,
	       sizeof(slot->simd.vregs));
	/* SVE saves vector data separately. Materialize only the low 128 bits;
	 * do not modify the task's FP type, SVE state or live vector registers. */
	/* Android 12 / 5.10 tracks the live SVE format in TIF_SVE; fp_type
	 * and thread_get_cur_vl were introduced in newer ARM64 kernels. */
	if (test_thread_flag(TIF_SVE)) {
		unsigned int vq = sve_vq_from_vl(current->thread.sve_vl);
		unsigned int i;
		if (!current->thread.sve_state || !vq)
			return;
		for (i = 0; i < 32; i++)
			memcpy(slot->simd.vregs[i], (char *)current->thread.sve_state +
			       SVE_SIG_ZREG_OFFSET(vq, i) - SVE_SIG_REGS_OFFSET, 16);
	}
	slot->simd.fpsr = current->thread.uw.fpsimd_state.fpsr;
	slot->simd.fpcr = current->thread.uw.fpsimd_state.fpcr;
	slot->simd.flags = AKDBG_EVENT_REGS_SIMD;
	event->reg_flags |= AKDBG_EVENT_REGS_SIMD;
}

int akdbg_get_stop_simd(struct file *owner, struct akdbg_stop_simd *request)
{
	struct akdbg_breakpoint *slot;
	int ret = -ENOENT;
	mutex_lock(&breakpoints_lock);
	list_for_each_entry(slot, &breakpoints, node) {
		if (slot->handle != request->handle)
			continue;
		if (slot->owner != owner) {
			ret = -EPERM;
			break;
		}
		mutex_lock(&slot->control_lock);
		if (atomic_read(&slot->detached) ||
		    atomic_read(&slot->state) != AKDBG_BP_STOPPED) {
			ret = -EAGAIN;
		} else if (!slot->simd.flags) {
			ret = -ENODATA;
		} else {
			request->flags = slot->simd.flags;
			memcpy(request->vregs, slot->simd.vregs, sizeof(request->vregs));
			request->fpsr = slot->simd.fpsr;
			request->fpcr = slot->simd.fpcr;
			ret = 0;
		}
		mutex_unlock(&slot->control_lock);
		break;
	}
	mutex_unlock(&breakpoints_lock);
	return ret;
}

#define AKDBG_HANDOFF_POLL_MS 50U

void akdbg_event_push_watch_expired(u32 rule_handle)
{
	struct akdbg_event event = {
		.sequence = atomic64_inc_return(&next_sequence),
		.timestamp_ns = ktime_get_ns(),
		.event_flags = AKDBG_EVENT_WATCH_EXPIRED,
		.rule_handle = rule_handle,
	};

	akdbg_event_push(&event);
}

static void akdbg_bp_work_run(struct callback_head *callback);
static int akdbg_single_step_hit(struct pt_regs *regs, unsigned int esr);
static int akdbg_detach_slot(struct akdbg_breakpoint *slot);

static struct step_hook akdbg_step_hook = {
	.fn = akdbg_single_step_hit,
};

static struct task_struct *akdbg_bp_get_task(pid_t tid)
{
	struct task_struct *task;

	rcu_read_lock();
	task = find_task_by_vpid(tid);
	if (task)
		get_task_struct(task);
	rcu_read_unlock();
	return task;
}

static void akdbg_slot_put(struct akdbg_breakpoint *slot)
{
	if (refcount_dec_and_test(&slot->refs)) {
		if (slot->task)
			put_task_struct(slot->task);
		kfree(slot);
	}
}

static void akdbg_capture_event(struct akdbg_breakpoint *slot,
				struct pt_regs *regs,
				struct akdbg_event *event)
{
	int index;

	memset(event, 0, sizeof(*event));
	event->sequence = atomic64_inc_return(&next_sequence);
	event->timestamp_ns = ktime_get_ns();
	event->address = slot->address;
	event->pc = instruction_pointer(regs);
	event->sp = user_stack_pointer(regs);
	event->pid = task_tgid_nr(current);
	event->tid = task_pid_nr(current);
	event->handle = slot->handle;
	event->type = slot->type;
	event->reg_flags = AKDBG_EVENT_REGS_GP | AKDBG_EVENT_REGS_TPIDR;
	event->event_flags = slot->base_event_flags;
	event->rule_handle = slot->rule_handle;
	event->stop_reason = slot->stop_reason;
	for (index = 0; index < AKDBG_GP_REG_COUNT; index++)
		event->regs[index] = regs->regs[index];
	event->pstate = regs->pstate;
	/* TPIDR_EL0 is the userspace TLS register; task_user_tls returns a
	 * pointer to the kernel's per-task copy, so a plain dereference is a
	 * read-only access that is safe even in NMI context. */
	event->tpidr_el0 = *task_user_tls(current);
}

static void akdbg_retire_removed_slot(struct akdbg_breakpoint *slot)
{
	mutex_lock(&breakpoints_lock);
	if (!atomic_read(&slot->detached) && atomic_read(&slot->removed) &&
	    atomic_read(&slot->state) == AKDBG_BP_DISABLED)
		akdbg_detach_slot(slot);
	mutex_unlock(&breakpoints_lock);
}

/*
 * PTRACE_SEIZE does not stop a task.  PTRACE_INTERRUPT subsequently sets
 * JOBCTL_TRAP_STOP, while the legacy PTRACE_ATTACH path installs a private
 * SIGSTOP.  Neither operation wakes our TASK_KILLABLE wait, because ptrace
 * deliberately wakes stopped/traced states.  Poll these task-owned fields at
 * a low frequency and hand execution back to the native ptrace state machine.
 *
 * Requiring both a live ptrace parent and the request specific to that attach
 * path is important: an unrelated SIGSTOP must never release an AKDBG stop.
 */
static bool akdbg_external_debugger_stop_pending(struct task_struct *task)
{
	struct task_struct *tracer;
	struct sighand_struct *sighand;
	unsigned long irq_flags;
	unsigned long ptrace_flags;
	bool has_tracer = false;
	bool sigstop_pending = false;

	ptrace_flags = READ_ONCE(task->ptrace);
	if (!(ptrace_flags & PT_PTRACED))
		return false;

	rcu_read_lock();
	tracer = ptrace_parent(task);
	if (tracer && pid_alive(tracer))
		has_tracer = true;
	rcu_read_unlock();
	if (!has_tracer)
		return false;

	/* PTRACE_INTERRUPT on a seized tracee requests this exact trap. */
	if (ptrace_flags & PT_SEIZED)
		return (READ_ONCE(task->jobctl) & JOBCTL_TRAP_STOP) != 0;

	/* Legacy PTRACE_ATTACH queues a task-private SIGSTOP. */
	sighand = READ_ONCE(task->sighand);
	if (!sighand)
		return false;
	spin_lock_irqsave(&sighand->siglock, irq_flags);
	sigstop_pending = sigismember(&task->pending.signal, SIGSTOP);
	spin_unlock_irqrestore(&sighand->siglock, irq_flags);
	return sigstop_pending;
}

static bool akdbg_try_external_debugger_handoff(
	struct akdbg_breakpoint *slot)
{
	struct akdbg_event event;
	bool handoff = false;
	bool retire = false;

	if (!(slot->watch_flags & AKDBG_WATCH_ALLOW_EXTERNAL_DEBUGGER) ||
	    !akdbg_external_debugger_stop_pending(current))
		return false;

	mutex_lock(&slot->control_lock);
	/* Recheck after serialization with Resume, Clear and file teardown. */
	if (!atomic_read(&slot->detached) &&
	    atomic_read(&slot->state) == AKDBG_BP_STOPPED &&
	    akdbg_external_debugger_stop_pending(current)) {
		atomic_set(&slot->state, AKDBG_BP_DISABLED);
		retire = atomic_read(&slot->removed) != 0;
		handoff = true;
	}
	mutex_unlock(&slot->control_lock);
	if (!handoff)
		return false;

	/* STOPPED is intentionally absent: AKDBG no longer owns this stop. */
	akdbg_capture_event(slot, task_pt_regs(current), &event);
	event.event_flags |= AKDBG_EVENT_EXTERNAL_DEBUGGER_HANDOFF |
		AKDBG_EVENT_BREAKPOINT_DISABLED;
	akdbg_event_push(&event);
	if (retire)
		akdbg_retire_removed_slot(slot);
	return true;
}

static void akdbg_wait_and_resume(struct akdbg_breakpoint *slot)
{
	struct akdbg_event event;
	bool retire = false;
	bool timed_out = false;
	bool allow_handoff;
	unsigned long deadline = 0;
	long wait_ret;
	int action;

	allow_handoff = (slot->watch_flags &
		AKDBG_WATCH_ALLOW_EXTERNAL_DEBUGGER) != 0;
	if (allow_handoff) {
		if (slot->timeout_ms)
			deadline = jiffies + msecs_to_jiffies(slot->timeout_ms);
		for (;;) {
			unsigned long poll_jiffies =
				msecs_to_jiffies(AKDBG_HANDOFF_POLL_MS);

			if (deadline) {
				if (time_after_eq(jiffies, deadline)) {
					wait_ret = 0;
					break;
				}
				poll_jiffies = min(poll_jiffies,
						   deadline - jiffies);
			}
			wait_ret = wait_event_timeout(slot->resume_wait,
				atomic_read(&slot->detached) ||
				atomic_read(&slot->state) != AKDBG_BP_STOPPED ||
				akdbg_external_debugger_stop_pending(current),
				max_t(unsigned long, poll_jiffies, 1));
			if (atomic_read(&slot->detached))
				return;
			if (akdbg_try_external_debugger_handoff(slot))
				return;
			if (atomic_read(&slot->state) != AKDBG_BP_STOPPED)
				break;
			/* A poll elapsed, or the tracer raced with detach. */
			if (deadline && time_after_eq(jiffies, deadline)) {
				wait_ret = 0;
				break;
			}
		}
	} else if (slot->timeout_ms) {
		deadline = jiffies + msecs_to_jiffies(slot->timeout_ms);
		do {
			unsigned long remaining;

			if (time_after_eq(jiffies, deadline)) {
				wait_ret = 0;
				break;
			}
			remaining = deadline - jiffies;
			wait_ret = wait_event_timeout(slot->resume_wait,
				atomic_read(&slot->detached) ||
				atomic_read(&slot->state) != AKDBG_BP_STOPPED,
				remaining);
		} while (wait_ret < 0);
	} else {
		wait_event(slot->resume_wait,
			atomic_read(&slot->detached) ||
			atomic_read(&slot->state) != AKDBG_BP_STOPPED);
		wait_ret = 1;
	}
	if (atomic_read(&slot->detached))
		return;

	if (slot->timeout_ms && wait_ret == 0) {
		mutex_lock(&slot->control_lock);
		if (!atomic_read(&slot->detached) &&
		    atomic_read(&slot->state) == AKDBG_BP_STOPPED) {
			atomic_set(&slot->state, AKDBG_BP_DISABLED);
			timed_out = true;
			retire = atomic_read(&slot->removed) != 0;
		}
		mutex_unlock(&slot->control_lock);
		if (timed_out) {
			akdbg_capture_event(slot, task_pt_regs(current), &event);
			event.event_flags |= AKDBG_EVENT_AUTO_RESUMED |
				AKDBG_EVENT_BREAKPOINT_DISABLED;
			akdbg_event_push(&event);
			if (retire)
				akdbg_retire_removed_slot(slot);
			return;
		}
	}
	mutex_lock(&slot->control_lock);
	if (atomic_read(&slot->detached) ||
	    atomic_read(&slot->state) != AKDBG_BP_RESUMING) {
		mutex_unlock(&slot->control_lock);
		return;
	}
	action = atomic_read(&slot->resume_action);
	if (action != AKDBG_RESUME_CONTINUE &&
	    action != AKDBG_RESUME_SINGLE_STEP) {
		atomic_set(&slot->state, AKDBG_BP_DISABLED);
		mutex_unlock(&slot->control_lock);
		return;
	}
	if (atomic_read(&slot->removed) && action == AKDBG_RESUME_CONTINUE) {
		atomic_set(&slot->state, AKDBG_BP_DISABLED);
		retire = true;
	} else {
		reinit_completion(&slot->step_finished);
		akdbg_user_enable_single_step(current);
		atomic_set(&slot->step_active, 1);
		atomic_set(&slot->state, AKDBG_BP_STEPPING);
	}
	mutex_unlock(&slot->control_lock);
	if (retire)
		akdbg_retire_removed_slot(slot);
}

static int akdbg_schedule_bp_work(struct akdbg_breakpoint *slot, u32 action,
				  const struct akdbg_event *event)
{
	struct akdbg_bp_work *work;
	int ret;

	work = kzalloc(sizeof(*work), GFP_ATOMIC);
	if (!work)
		return -ENOMEM;
	if (!refcount_inc_not_zero(&slot->refs)) {
		kfree(work);
		return -ENOENT;
	}
	work->slot = slot;
	work->action = action;
	if (event)
		work->event = *event;
	work->work.func = akdbg_bp_work_run;
	ret = akdbg_task_work_add(current, &work->work, TWA_RESUME);
	if (ret) {
		akdbg_slot_put(slot);
		kfree(work);
	}
	return ret;
}

/*
 * This runs on the target task immediately before it returns to userspace.
 * Unlike the perf overflow callback, task-work may sleep, so parking here
 * preserves the exact userspace register frame without blocking exception
 * context or the independent bridge process.
 */
static void akdbg_bp_work_run(struct callback_head *callback)
{
	struct akdbg_bp_work *work = container_of(callback, struct akdbg_bp_work,
						  work);
	struct akdbg_breakpoint *slot = work->slot;
	bool park = false;

	mutex_lock(&slot->control_lock);
	if (atomic_read(&slot->detached)) {
		mutex_unlock(&slot->control_lock);
		goto out;
	}

	switch (work->action) {
	case AKDBG_WORK_PARK_HIT:
		atomic_set(&slot->state, AKDBG_BP_STOPPED);
		work->event.event_flags |= AKDBG_EVENT_STOPPED |
			AKDBG_EVENT_BREAKPOINT_DISABLED;
		park = true;
		break;
	case AKDBG_WORK_REARM_CONTINUE:
		akdbg_perf_event_enable(slot->event);
		atomic_set(&slot->state, AKDBG_BP_ARMED);
		break;
	case AKDBG_WORK_REARM_AND_PARK:
		if (!atomic_read(&slot->removed))
			akdbg_perf_event_enable(slot->event);
		atomic_set(&slot->state, AKDBG_BP_STOPPED);
		work->event.event_flags |= AKDBG_EVENT_STOPPED |
			AKDBG_EVENT_SINGLE_STEP;
		if (atomic_read(&slot->removed))
			work->event.event_flags |=
				AKDBG_EVENT_BREAKPOINT_DISABLED;
		park = true;
		break;
	default:
		atomic_set(&slot->state, AKDBG_BP_DISABLED);
		break;
	}
	if (park)
		akdbg_capture_simd(slot, &work->event);
	mutex_unlock(&slot->control_lock);

	if (park)
		akdbg_event_push(&work->event);
	if (!park)
		goto out;
	akdbg_wait_and_resume(slot);

out:
	akdbg_slot_put(slot);
	kfree(work);
}

struct akdbg_breakpoint *akdbg_prepare_watch_stop(struct file *owner,
						 u32 rule_handle,
						 u32 stop_reason,
						 u32 timeout_ms,
						 u32 watch_flags)
{
	struct akdbg_breakpoint *slot;
	unsigned int count = 0;
	struct akdbg_breakpoint *it;

	if (!owner || !rule_handle)
		return ERR_PTR(-EINVAL);
	slot = kzalloc(sizeof(*slot), GFP_KERNEL);
	if (!slot)
		return ERR_PTR(-ENOMEM);
	slot->owner = owner;
	slot->handle = atomic_inc_return(&next_handle);
	slot->tid = task_pid_nr(current);
	slot->type = AKDBG_BP_EXECUTE;
	slot->address = instruction_pointer(task_pt_regs(current));
	slot->base_event_flags = AKDBG_EVENT_EARLY_STOP;
	slot->rule_handle = rule_handle;
	slot->stop_reason = stop_reason;
	slot->timeout_ms = timeout_ms;
	slot->watch_flags = watch_flags;
	slot->task = current;
	get_task_struct(slot->task);
	atomic_set(&slot->state, AKDBG_BP_STOPPED);
	atomic_set(&slot->detached, 0);
	atomic_set(&slot->removed, 1);
	atomic_set(&slot->step_active, 0);
	atomic_set(&slot->resume_action, 0);
	init_waitqueue_head(&slot->resume_wait);
	init_completion(&slot->step_finished);
	mutex_init(&slot->control_lock);
	/* One reference belongs to the list and one to the running task-work. */
	refcount_set(&slot->refs, 2);

	mutex_lock(&breakpoints_lock);
	list_for_each_entry(it, &breakpoints, node)
		if (!it->event) count++;
	if (count >= AKDBG_STOP_RECORD_BUDGET) {
		mutex_unlock(&breakpoints_lock);
		akdbg_slot_put(slot);
		akdbg_slot_put(slot);
		return ERR_PTR(-ENOSPC);
	}
	list_add_tail_rcu(&slot->node, &breakpoints);
	mutex_unlock(&breakpoints_lock);
	return slot;
}

void akdbg_run_prepared_watch_stop(struct akdbg_breakpoint *slot)
{
	struct akdbg_event event;

	if (!slot || IS_ERR(slot))
		return;
	akdbg_capture_event(slot, task_pt_regs(current), &event);
	mutex_lock(&slot->control_lock);
	akdbg_capture_simd(slot, &event);
	mutex_unlock(&slot->control_lock);
	event.event_flags |= AKDBG_EVENT_STOPPED |
		AKDBG_EVENT_BREAKPOINT_DISABLED;
	akdbg_event_push(&event);
	akdbg_wait_and_resume(slot);
	akdbg_slot_put(slot);
}

static void akdbg_bp_hit(struct perf_event *bp, struct perf_sample_data *data,
			 struct pt_regs *regs)
{
	struct akdbg_breakpoint *slot = bp->overflow_handler_context;
	struct akdbg_event event;

	(void)data;
	if (atomic_cmpxchg(&slot->state, AKDBG_BP_ARMED,
			   AKDBG_BP_PARK_PENDING) != AKDBG_BP_ARMED)
		return;

	/* Prevent returning to the same PC with an armed custom overflow handler. */
	akdbg_perf_event_disable_local(bp);
	akdbg_capture_event(slot, regs, &event);
	if (akdbg_schedule_bp_work(slot, AKDBG_WORK_PARK_HIT, &event)) {
		/* Fail open: keep the event disabled and let the target run. */
		atomic_set(&slot->state, AKDBG_BP_DISABLED);
		event.event_flags = AKDBG_EVENT_BREAKPOINT_DISABLED;
		akdbg_event_push(&event);
	}
}

static int akdbg_single_step_hit(struct pt_regs *regs, unsigned int esr)
{
	struct akdbg_breakpoint *slot;
	struct akdbg_event event;
	u32 action;
	int ret = DBG_HOOK_ERROR;

	(void)esr;
	rcu_read_lock();
	list_for_each_entry_rcu(slot, &breakpoints, node) {
		if (slot->task != current ||
		    atomic_cmpxchg(&slot->step_active, 1, 0) != 1)
			continue;
		if (!refcount_inc_not_zero(&slot->refs))
			break;

		action = atomic_read(&slot->resume_action);
		akdbg_user_disable_single_step(current);
		complete(&slot->step_finished);
		if (atomic_read(&slot->detached)) {
			akdbg_slot_put(slot);
			ret = DBG_HOOK_HANDLED;
			break;
		}

		atomic_set(&slot->state, AKDBG_BP_REARM_PENDING);
		if (action == AKDBG_RESUME_SINGLE_STEP) {
			akdbg_capture_event(slot, regs, &event);
			if (akdbg_schedule_bp_work(slot,
						   AKDBG_WORK_REARM_AND_PARK,
						   &event))
				atomic_set(&slot->state, AKDBG_BP_DISABLED);
		} else if (akdbg_schedule_bp_work(slot,
						 AKDBG_WORK_REARM_CONTINUE, NULL)) {
			atomic_set(&slot->state, AKDBG_BP_DISABLED);
		}
		akdbg_slot_put(slot);
		ret = DBG_HOOK_HANDLED;
		break;
	}
	rcu_read_unlock();
	return ret;
}

static struct tracepoint *fork_tracepoint;
static struct tracepoint *exit_tracepoint;

static bool akdbg_tgid_has_breakpoint(pid_t tgid)
{
	struct akdbg_breakpoint *slot;
	bool found = false;

	rcu_read_lock();
	list_for_each_entry_rcu(slot, &breakpoints, node) {
		if (slot->task && task_tgid_nr(slot->task) == tgid) {
			found = true;
			break;
		}
	}
	rcu_read_unlock();
	return found;
}

static void akdbg_push_lifecycle_event(struct task_struct *task, u32 reason)
{
	struct akdbg_event event = {
		.sequence = atomic64_inc_return(&next_sequence),
		.timestamp_ns = ktime_get_ns(),
		.event_flags = AKDBG_EVENT_LIFECYCLE,
		.pid = task_tgid_nr(task),
		.tid = task_pid_nr(task),
		.stop_reason = reason,
	};

	akdbg_event_push(&event);
}

/* Hold a new thread at its first return to user mode. A bounded lease and
 * owner cleanup prevent a dead bridge from stranding the child. */
struct akdbg_future_work {
 struct callback_head work;
 struct akdbg_breakpoint *parent;
};
static void akdbg_future_work_run(struct callback_head *cb)
{
 struct akdbg_future_work *work = container_of(cb, struct akdbg_future_work, work);
 struct akdbg_breakpoint *parent = work->parent, *stop = NULL;
 mutex_lock(&future_lifecycle_lock);
 if (!atomic_read(&parent->detached) && !atomic_read(&parent->removed))
  stop = akdbg_prepare_watch_stop(parent->owner, parent->handle, AKDBG_STOP_FUTURE_THREAD, 2000, 0);
 mutex_unlock(&future_lifecycle_lock);
 if (!IS_ERR_OR_NULL(stop)) akdbg_run_prepared_watch_stop(stop);
 akdbg_slot_put(parent);
 kfree(work);
 module_put(THIS_MODULE);
}
static void akdbg_schedule_future_thread(struct task_struct *child)
{
 struct akdbg_breakpoint *slot;
 struct akdbg_future_work *work;
 rcu_read_lock();
 list_for_each_entry_rcu(slot, &breakpoints, node) {
  if (!slot->future_threads || atomic_read(&slot->detached) || atomic_read(&slot->removed) ||
      !slot->task || task_tgid_nr(slot->task) != task_tgid_nr(child)) continue;
  if (!refcount_inc_not_zero(&slot->refs)) continue;
  if (!try_module_get(THIS_MODULE)) { akdbg_slot_put(slot); break; }
  work = kzalloc(sizeof(*work), GFP_ATOMIC);
  if (!work) { module_put(THIS_MODULE); akdbg_slot_put(slot); break; }
  work->parent = slot; work->work.func = akdbg_future_work_run;
  if (akdbg_task_work_add(child, &work->work, TWA_RESUME)) {
   kfree(work); module_put(THIS_MODULE); akdbg_slot_put(slot);
  }
  break;
 }
 rcu_read_unlock();
}

static void akdbg_fork_probe(void *data, struct task_struct *parent,
			     struct task_struct *child)
{
	(void)data;
	if (!parent || !child || !parent->mm)
		return;
	/* Only report lifecycle for processes we actually instrumented. */
	if (!akdbg_tgid_has_breakpoint(task_tgid_nr(parent)))
		return;
	/* A thread keeps the parent tgid; a new process changes it. */
	if (task_tgid_nr(child) != task_tgid_nr(parent))
		return;
	akdbg_schedule_future_thread(child);
	akdbg_push_lifecycle_event(child, AKDBG_LIFECYCLE_THREAD_CREATE);
}

static void akdbg_exit_probe(void *data, struct task_struct *task)
{
	(void)data;
	if (!task)
		return;
	if (!akdbg_tgid_has_breakpoint(task_tgid_nr(task)))
		return;
	akdbg_push_lifecycle_event(task,
		task_pid_nr(task) == task_tgid_nr(task) ?
		AKDBG_LIFECYCLE_PROCESS_EXIT : AKDBG_LIFECYCLE_THREAD_EXIT);
}

int akdbg_breakpoints_init(void)
{
	int ret;

	INIT_LIST_HEAD(&akdbg_step_hook.node);
	akdbg_register_user_step_hook(&akdbg_step_hook);

	fork_tracepoint = akdbg_tracepoint_lookup("sched_process_fork");
	exit_tracepoint = akdbg_tracepoint_lookup("sched_process_exit");
	if (!fork_tracepoint || !exit_tracepoint) {
		pr_err("akdbg: lifecycle tracepoints unavailable\n");
		return -ENOENT;
	}
	ret = akdbg_tracepoint_register(fork_tracepoint, akdbg_fork_probe, NULL);
	if (ret)
		return ret;
	ret = akdbg_tracepoint_register(exit_tracepoint, akdbg_exit_probe, NULL);
	if (ret) {
		akdbg_tracepoint_unregister(fork_tracepoint, akdbg_fork_probe, NULL);
		return ret;
	}
	pr_info("akdbg: lifecycle tracepoints registered\n");
	return 0;
}

void akdbg_breakpoints_exit(void)
{
	if (exit_tracepoint)
		akdbg_tracepoint_unregister(exit_tracepoint, akdbg_exit_probe, NULL);
	if (fork_tracepoint)
		akdbg_tracepoint_unregister(fork_tracepoint, akdbg_fork_probe, NULL);
	akdbg_unregister_user_step_hook(&akdbg_step_hook);
}

int akdbg_set_breakpoint(struct file *owner,
			 struct akdbg_breakpoint_request *req)
{
	struct perf_event_attr attr;
	struct akdbg_breakpoint *slot;
	struct task_struct *task;
	int ret = 0;

	if (!owner || !req->address || !req->length)
		return -EINVAL;
	task = akdbg_bp_get_task(req->tid);
	if (!task)
		return -ESRCH;
	ret = akdbg_authorize_task(task);
	if (ret)
		goto out_task;

	slot = kzalloc(sizeof(*slot), GFP_KERNEL);
	if (!slot) {
		ret = -ENOMEM;
		goto out_task;
	}
	slot->owner = owner;
	slot->handle = atomic_inc_return(&next_handle);
	slot->tid = task_pid_nr(task);
	slot->task = task;
	get_task_struct(slot->task);
	slot->type = req->type;
	slot->address = req->address;
	slot->future_threads = req->hdr.command == AKDBG_CMD_SET_FUTURE_BREAKPOINT;
	atomic_set(&slot->state, AKDBG_BP_ARMED);
	atomic_set(&slot->detached, 0);
	atomic_set(&slot->removed, 0);
	atomic_set(&slot->step_active, 0);
	atomic_set(&slot->resume_action, 0);
	init_waitqueue_head(&slot->resume_wait);
	init_completion(&slot->step_finished);
	mutex_init(&slot->control_lock);
	refcount_set(&slot->refs, 1);

	ptrace_breakpoint_init(&attr);
	/* Validate the perf context before arming a trigger on a vendor kernel. */
	attr.disabled = 1;
	attr.bp_addr = req->address;
	attr.bp_len = req->length;
	switch (req->type) {
	case AKDBG_BP_EXECUTE:
		attr.bp_type = HW_BREAKPOINT_X;
		break;
	case AKDBG_BP_WRITE:
		attr.bp_type = HW_BREAKPOINT_W;
		break;
	case AKDBG_BP_READWRITE:
		attr.bp_type = HW_BREAKPOINT_RW;
		break;
	default:
		ret = -EINVAL;
		goto out_slot;
	}

	mutex_lock(&breakpoints_lock);
	{
		unsigned int count = 0;
		struct akdbg_breakpoint *it;

		list_for_each_entry(it, &breakpoints, node)
			if (it->event) count++;
		if (count >= AKDBG_PERF_HANDLE_BUDGET) {
			ret = -ENOSPC;
			goto out_unlock;
		}
	}
	slot->event = akdbg_register_task_breakpoint(&attr, akdbg_bp_hit, slot,
						     task);
	if (IS_ERR(slot->event)) {
		ret = PTR_ERR(slot->event);
		slot->event = NULL;
		goto out_unlock;
	}
	if (READ_ONCE(slot->event->overflow_handler_context) != slot) {
		pr_err("akdbg: incompatible perf_event context layout\n");
		akdbg_unregister_task_breakpoint(slot->event);
		slot->event = NULL;
		ret = -EPROTO;
		goto out_unlock;
	}
	list_add_tail_rcu(&slot->node, &breakpoints);
	akdbg_perf_event_enable(slot->event);
	req->handle = slot->handle;
	mutex_unlock(&breakpoints_lock);
	put_task_struct(task);
	return 0;

out_unlock:
	mutex_unlock(&breakpoints_lock);
out_slot:
	akdbg_slot_put(slot);
out_task:
	put_task_struct(task);
	return ret;
}

bool akdbg_stop_pending(struct file *owner, u32 handle)
{
	struct akdbg_breakpoint *slot;
	bool pending = false;
	mutex_lock(&breakpoints_lock);
	list_for_each_entry(slot, &breakpoints, node) {
		if (slot->owner == owner && slot->handle == handle &&
		    !atomic_read(&slot->detached) && atomic_read(&slot->state) == AKDBG_BP_STOPPED) {
			pending = true;
			break;
		}
	}
	mutex_unlock(&breakpoints_lock);
	return pending;
}

int akdbg_resume_breakpoint(struct file *owner, u32 handle, u32 action)
{
	struct akdbg_breakpoint *slot;
	int ret = -ENOENT;

	if (action != AKDBG_RESUME_CONTINUE &&
	    action != AKDBG_RESUME_SINGLE_STEP)
		return -EINVAL;

	mutex_lock(&breakpoints_lock);
	list_for_each_entry(slot, &breakpoints, node) {
		if (slot->handle != handle)
			continue;
		if (slot->owner != owner) {
			ret = -EPERM;
			break;
		}
		mutex_lock(&slot->control_lock);
		if (atomic_read(&slot->detached)) {
			ret = -ENOENT;
		} else if (atomic_read(&slot->state) != AKDBG_BP_STOPPED) {
			ret = -EALREADY;
		} else {
			atomic_set(&slot->resume_action, action);
			atomic_set(&slot->state, AKDBG_BP_RESUMING);
			wake_up_all(&slot->resume_wait);
			ret = 0;
		}
		mutex_unlock(&slot->control_lock);
		break;
	}
	mutex_unlock(&breakpoints_lock);
	return ret;
}

static int akdbg_detach_slot(struct akdbg_breakpoint *slot)
{
	bool stepping;
	long waited;

	mutex_lock(&slot->control_lock);
	atomic_set(&slot->detached, 1);
	atomic_set(&slot->state, AKDBG_BP_DETACHED);
	stepping = atomic_read(&slot->step_active) != 0;
	mutex_unlock(&slot->control_lock);
	wake_up_all(&slot->resume_wait);
	if (stepping) {
		waited = wait_for_completion_timeout(&slot->step_finished,
						     msecs_to_jiffies(1000));
		if (!waited) {
			mutex_lock(&slot->control_lock);
			atomic_set(&slot->detached, 0);
			atomic_set(&slot->state, AKDBG_BP_DISABLED);
			mutex_unlock(&slot->control_lock);
			return -EBUSY;
		}
	}

	list_del_rcu(&slot->node);
	mutex_lock(&slot->control_lock);
	if (slot->event) {
		akdbg_unregister_task_breakpoint(slot->event);
		slot->event = NULL;
	}
	mutex_unlock(&slot->control_lock);
	synchronize_rcu();
	akdbg_slot_put(slot);
	return 0;
}

int akdbg_clear_breakpoint(struct file *owner, u32 handle, u32 *flags)
{
	struct akdbg_breakpoint *slot;
	struct perf_event *event = NULL;
	u32 request_flags;
	int ret = -ENOENT;

	if (!flags)
		return -EINVAL;
	request_flags = *flags;
	*flags = 0;
	if (request_flags & ~AKDBG_CLEAR_PRESERVE_STOPPED)
		return -EINVAL;

	mutex_lock(&breakpoints_lock);
	list_for_each_entry(slot, &breakpoints, node) {
		if (slot->handle != handle)
			continue;
		if (slot->owner != owner) {
			ret = -EPERM;
			break;
		}
		/*
		 * Removing a breakpoint from the debugger UI must not implicitly
		 * continue a thread that is already stopped on it. Keep the disabled
		 * event and slot as a private execution token until Resume or teardown.
		 */
		if (request_flags & AKDBG_CLEAR_PRESERVE_STOPPED) {
			mutex_lock(&slot->control_lock);
			if (!atomic_read(&slot->detached) &&
			    atomic_read(&slot->state) == AKDBG_BP_STOPPED) {
				atomic_set(&slot->removed, 1);
				event = slot->event;
				slot->event = NULL;
				*flags = AKDBG_CLEAR_STOP_RETAINED;
				ret = 0;
				mutex_unlock(&slot->control_lock);
				if (event)
					akdbg_unregister_task_breakpoint(event);
				break;
			}
			mutex_unlock(&slot->control_lock);
		}
		ret = akdbg_detach_slot(slot);
		break;
	}
	mutex_unlock(&breakpoints_lock);
	return ret;
}

void akdbg_clear_file_breakpoints(struct file *owner)
{
	struct akdbg_breakpoint *slot, *tmp;

	mutex_lock(&future_lifecycle_lock);
	mutex_lock(&breakpoints_lock);
	list_for_each_entry_safe(slot, tmp, &breakpoints, node) {
		if (slot->owner != owner)
			continue;
		if (akdbg_detach_slot(slot))
			pr_warn("akdbg: breakpoint %u is still single-stepping\n",
				slot->handle);
	}
	mutex_unlock(&breakpoints_lock);
	mutex_unlock(&future_lifecycle_lock);
}

void akdbg_clear_all_breakpoints(void)
{
	struct akdbg_breakpoint *slot, *tmp;

	mutex_lock(&breakpoints_lock);
	list_for_each_entry_safe(slot, tmp, &breakpoints, node) {
		if (akdbg_detach_slot(slot))
			pr_warn("akdbg: breakpoint %u is still single-stepping\n",
				slot->handle);
	}
	mutex_unlock(&breakpoints_lock);
}

/* ---------------------------------------------------------------------------
 * resume_with_regs: resume a STOPPED breakpoint and atomically overwrite
 * selected registers before the thread returns to userspace.
 *
 * A task_work callback (akdbg_reg_patch_run) is queued on the target thread
 * with TWA_RESUME *before* the resume_wait is signalled.  task_work runs at
 * the kernel-to-user boundary, which is exactly where we need to patch
 * pt_regs.  The ordering guarantee: task_work_add() happens while holding
 * control_lock; the thread cannot observe AKDBG_BP_RESUMING until after both
 * task_work_add and the state flip, so the patch is always installed first.
 * ---------------------------------------------------------------------------
 */
struct akdbg_reg_patch {
	struct callback_head work;
	u64 reg_mask;
	u32 pc_mask;
	u32 pstate_mask;
	u64 regs[AKDBG_RESUME_REGS_GP_COUNT];
	u64 pc;
	u64 sp;
	u64 pstate;
};

static void akdbg_reg_patch_run(struct callback_head *cb)
{
	struct akdbg_reg_patch *p = container_of(cb, struct akdbg_reg_patch, work);
	struct pt_regs *regs = task_pt_regs(current);
	int i;

	pr_info("akdbg: reg_patch_run pid=%d pc_mask=%u new_pc=0x%llx\n",
		current->pid, p->pc_mask, (unsigned long long)p->pc);

	if (regs) {
		for (i = 0; i < AKDBG_RESUME_REGS_GP_COUNT; i++) {
			if (p->reg_mask & (1ULL << i))
				regs->regs[i] = p->regs[i];
		}
		if (p->pc_mask & 1U)
			instruction_pointer_set(regs, p->pc);
		if (p->pc_mask & 2U)
			regs->sp = p->sp;
		if (p->pstate_mask & 1U)
			regs->pstate = (regs->pstate & ~0xf0000000ULL) |
				(p->pstate & 0xf0000000ULL);
		pr_info("akdbg: reg_patch_run done, pc now=0x%llx\n",
			(unsigned long long)regs->pc);
	}
	kfree(p);
}

int akdbg_resume_with_regs(struct file *owner,
			    struct akdbg_resume_with_regs *req)
{
	struct akdbg_breakpoint *slot;
	struct akdbg_reg_patch *patch;
	struct task_struct *target;
	int ret = -ENOENT;

	if (req->action != AKDBG_RESUME_CONTINUE &&
	    req->action != AKDBG_RESUME_SINGLE_STEP)
		return -EINVAL;
	if (req->reg_mask & ~((1ULL << AKDBG_RESUME_REGS_GP_COUNT) - 1) ||
	    req->pc_mask & ~3U || req->pstate_mask & ~1U)
		return -EINVAL;

	patch = kzalloc(sizeof(*patch), GFP_KERNEL);
	if (!patch)
		return -ENOMEM;

	patch->reg_mask = req->reg_mask;
	patch->pc_mask = req->pc_mask;
	patch->pstate_mask = req->pstate_mask;
	BUILD_BUG_ON(sizeof(patch->regs) != sizeof(req->regs));
	memcpy(patch->regs, req->regs, sizeof(patch->regs));
	patch->pc = req->pc;
	patch->sp = req->sp;
	patch->pstate = req->pstate;
	patch->work.func = akdbg_reg_patch_run;

	mutex_lock(&breakpoints_lock);
	list_for_each_entry(slot, &breakpoints, node) {
		target = NULL;
		if (slot->handle != req->handle)
			continue;
		if (slot->owner != owner) {
			ret = -EPERM;
			break;
		}
		mutex_lock(&slot->control_lock);
		if (atomic_read(&slot->detached)) {
			ret = -ENOENT;
			goto unlock_slot;
		}
		if (atomic_read(&slot->state) != AKDBG_BP_STOPPED) {
			ret = -EALREADY;
			goto unlock_slot;
		}

		target = slot->task;
		if (!target || !pid_alive(target)) {
			ret = -ESRCH;
			goto unlock_slot;
		}
		get_task_struct(target);

		/* Queue register patch on the exact task that owns this stop. */
		ret = akdbg_task_work_add(target, &patch->work, TWA_RESUME);
		pr_info("akdbg: resume_with_regs tw_add=%d pid=%d pc=0x%llx\n",
			ret, target->pid, (unsigned long long)patch->pc);
		put_task_struct(target);

		if (ret == 0) {
			patch = NULL; /* owned by task_work now */
			atomic_set(&slot->resume_action, (int)req->action);
			atomic_set(&slot->state, AKDBG_BP_RESUMING);
			wake_up_all(&slot->resume_wait);
		}

unlock_slot:
		mutex_unlock(&slot->control_lock);
		break;
	}
	mutex_unlock(&breakpoints_lock);
	kfree(patch); /* NULL if handed to task_work */
	return ret;
}

#if defined(__clang__) && defined(__aarch64__)
#pragma clang attribute pop
#endif

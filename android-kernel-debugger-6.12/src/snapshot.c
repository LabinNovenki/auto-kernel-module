// SPDX-License-Identifier: GPL-2.0
#if defined(__clang__) && defined(__aarch64__)
#pragma clang attribute push (__attribute__((target("no-neon,no-fp-armv8"))), apply_to = function)
#endif
#include <linux/pid.h>
#include <linux/sched/signal.h>
#include <linux/workqueue.h>
#include "akdbg_internal.h"

static DEFINE_MUTEX(group_control);
static DEFINE_MUTEX(group_state);
static struct task_struct *group_task;
static struct file *group_owner;
static void akdbg_group_expire(struct work_struct *work);
static DECLARE_DELAYED_WORK(group_expiry, akdbg_group_expire);

static void akdbg_group_resume_locked(void)
{
	if (group_task) {
		/* A held task reference prevents a reused PID receiving our SIGCONT. */
		send_sig(SIGCONT, group_task, 1);
		put_task_struct(group_task);
		group_task = NULL;
		group_owner = NULL;
	}
}

static void akdbg_group_expire(struct work_struct *work)
{
	mutex_lock(&group_state);
	akdbg_group_resume_locked();
	mutex_unlock(&group_state);
}

void akdbg_release_group_snapshot(struct file *owner)
{
	mutex_lock(&group_control);
	cancel_delayed_work_sync(&group_expiry);
	mutex_lock(&group_state);
	if (!owner || group_owner == owner)
		akdbg_group_resume_locked();
	mutex_unlock(&group_state);
	mutex_unlock(&group_control);
}

int akdbg_group_snapshot(struct file *owner, struct akdbg_group_snapshot *request)
{
	struct task_struct *task = NULL, *thread, *signal_task = NULL;
	int ret = 0;
	bool already_stopped = false;

	if (!owner || request->pid <= 1 || request->flags)
		return -EINVAL;
	if (request->action == AKDBG_GROUP_RESUME) {
		akdbg_release_group_snapshot(owner);
		return 0;
	}
	if (request->action == AKDBG_GROUP_QUERY) {
		mutex_lock(&group_state);
		request->flags = group_owner == owner && group_task &&
			task_tgid_nr(group_task) == request->pid ? AKDBG_GROUP_ACTIVE : 0;
		mutex_unlock(&group_state);
		return 0;
	}
	if (request->action != AKDBG_GROUP_PAUSE ||
	    request->timeout_ms < 10 || request->timeout_ms > 2000)
		return -EINVAL;

	mutex_lock(&group_control);
	mutex_lock(&group_state);
	if (group_task) {
		ret = -EBUSY;
		goto out;
	}
	rcu_read_lock();
	task = find_task_by_vpid(request->pid);
	if (task) {
		task = task->group_leader;
		get_task_struct(task);
		signal_task = task;
		already_stopped = task_is_stopped_or_traced(task);
		for_each_thread(task, thread) {
			already_stopped |= task_is_stopped_or_traced(thread);
			/* A task in the AKDBG wait cannot handle SIGSTOP until resumed.
			 * Let another runnable/interruptible thread enter group stop. */
			if (!(READ_ONCE(thread->__state) & TASK_UNINTERRUPTIBLE))
				signal_task = thread;
		}
		get_task_struct(signal_task);
	}
	rcu_read_unlock();
	if (!task) {
		ret = -ESRCH;
		goto out;
	}
	ret = akdbg_authorize_task(task);
	if (ret)
		goto put_task;
	if (already_stopped || task_tgid_nr(task) == task_tgid_nr(current)) {
		ret = -EBUSY;
		goto put_task;
	}
	group_owner = owner;
	group_task = task;
	ret = send_sig(SIGSTOP, signal_task, 1);
	if (ret) {
		group_task = NULL;
		group_owner = NULL;
		goto put_task;
	}
	schedule_delayed_work(&group_expiry, msecs_to_jiffies(request->timeout_ms));
	request->flags = AKDBG_GROUP_ACTIVE;
	goto out;
put_task:
	put_task_struct(task);
out:
	if (signal_task)
		put_task_struct(signal_task);
	mutex_unlock(&group_state);
	mutex_unlock(&group_control);
	return ret;
}

#if defined(__clang__) && defined(__aarch64__)
#pragma clang attribute pop
#endif

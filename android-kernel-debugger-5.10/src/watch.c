// SPDX-License-Identifier: GPL-2.0
/* Custom build services may ignore Kbuild ccflags-y. Keep every function in
 * this translation unit safe for task/perf context without borrowing NEON. */
#if defined(__clang__) && defined(__aarch64__)
#pragma clang attribute push (__attribute__((target("no-neon,no-fp-armv8"))), apply_to = function)
#endif
#include <linux/binfmts.h>
#include <linux/cred.h>
#include <linux/pid.h>
#include <linux/sched/signal.h>
#include <linux/dcache.h>
#include <linux/jiffies.h>
#include <linux/mman.h>
#include <linux/module.h>
#include <linux/rculist.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/task_work.h>
#include <linux/workqueue.h>
#include "akdbg_internal.h"

#define AKDBG_MAX_WATCHES 32

struct akdbg_watch {
	struct list_head node;
	struct file *owner;
	struct pid *target;
	u32 stop_created;
	u32 handle;
	u32 type;
	u32 uid;
	u32 timeout_ms;
	u32 flags;
	char pattern[AKDBG_WATCH_PATTERN_LEN];
	atomic_t armed;
	atomic_t expired;
	atomic_t removed;
	refcount_t refs;
	struct delayed_work expiry_work;
};

struct akdbg_watch_work {
	struct callback_head work;
	struct akdbg_watch *watch;
	u32 reason;
};

static LIST_HEAD(watches);
static DEFINE_MUTEX(watches_lock);
/* Serializes asynchronous stop creation against file-release cleanup. */
static DEFINE_MUTEX(watch_lifecycle_lock);
static atomic_t next_watch_handle = ATOMIC_INIT(1);

static struct tracepoint *exec_tracepoint;
static struct tracepoint *rename_tracepoint;
static struct tracepoint *mmap_tracepoint;

static void akdbg_watch_put(struct akdbg_watch *watch)
{
	if (refcount_dec_and_test(&watch->refs)) {
		put_pid(watch->target);
		kfree(watch);
	}
}

/*
 * The timeout belongs to the rule while it is waiting for a match.  It must
 * never be reused as a timeout for a thread that has already been stopped.
 * Expired rules remain owned by the file until the bridge clears them, but
 * armed=0 makes them inert immediately and keeps the tracepoint path lockless.
 */
static void akdbg_watch_expire(struct work_struct *work)
{
	struct akdbg_watch *watch = container_of(to_delayed_work(work),
		struct akdbg_watch, expiry_work);

	if (atomic_cmpxchg(&watch->armed, 1, 0) == 1) {
		atomic_set(&watch->expired, 1);
		akdbg_event_push_watch_expired(watch->handle);
	}
	akdbg_watch_put(watch); /* delayed-work reference */
}

static bool akdbg_watch_uid_matches(const struct akdbg_watch *watch,
				    const struct task_struct *task)
{
	return watch->uid == AKDBG_WATCH_UID_ANY ||
		watch->uid == __kuid_val(task_uid(task));
}

static const char *akdbg_basename(const char *path)
{
	const char *slash;

	if (!path)
		return "";
	slash = strrchr(path, '/');
	return slash ? slash + 1 : path;
}

static bool akdbg_watch_name_matches(const struct akdbg_watch *watch,
				     const char *name, bool task_name)
{
	size_t rule_length;
	size_t task_comm_length;

	if (!name)
		return false;
	rule_length = strnlen(watch->pattern, sizeof(watch->pattern));
	if (!rule_length)
		return false;
	if (task_name && rule_length >= TASK_COMM_LEN) {
		task_comm_length = strnlen(name, TASK_COMM_LEN);
		if (task_comm_length != TASK_COMM_LEN - 1)
			return false;
		/*
		 * Linux callers commonly truncate a long comm at the front,
		 * while Android Runtime keeps the final TASK_COMM_LEN - 1 bytes
		 * of long package names (for example com.android.camera becomes
		 * .android.camera).  Accept either representation so a rule can
		 * use the full process name shown by Android userspace.
		 */
		return !memcmp(watch->pattern, name, TASK_COMM_LEN - 1) ||
			!memcmp(watch->pattern + rule_length -
				(TASK_COMM_LEN - 1), name, TASK_COMM_LEN - 1);
	}
	return strlen(name) == rule_length &&
		!memcmp(watch->pattern, name, rule_length);
}

static void akdbg_watch_work_run(struct callback_head *callback)
{
	struct akdbg_watch_work *work = container_of(callback,
		struct akdbg_watch_work, work);
	struct akdbg_breakpoint *stop = NULL;
	struct akdbg_watch *watch = work->watch;

	mutex_lock(&watch_lifecycle_lock);
	if (!atomic_read(&watch->removed))
		stop = akdbg_prepare_watch_stop(watch->owner, watch->handle,
						work->reason, 0, watch->flags);
	if (!IS_ERR_OR_NULL(stop)) watch->stop_created = stop->handle;
	mutex_unlock(&watch_lifecycle_lock);
	if (!IS_ERR_OR_NULL(stop))
		akdbg_run_prepared_watch_stop(stop);
	akdbg_watch_put(watch);
	module_put(THIS_MODULE);
	kfree(work);
}

static bool akdbg_schedule_watch(struct akdbg_watch *watch, u32 reason)
{
	struct akdbg_watch_work *work;
	int ret;

	if (atomic_cmpxchg(&watch->armed, 1, 0) != 1)
		return false;
	if (!refcount_inc_not_zero(&watch->refs)) {
		atomic_set(&watch->armed, 1);
		return false;
	}
	if (!try_module_get(THIS_MODULE)) {
		akdbg_watch_put(watch);
		atomic_set(&watch->armed, 1);
		return false;
	}
	work = kzalloc(sizeof(*work), GFP_ATOMIC);
	if (!work) {
		module_put(THIS_MODULE);
		akdbg_watch_put(watch);
		atomic_set(&watch->armed, 1);
		return false;
	}
	work->watch = watch;
	work->reason = reason;
	work->work.func = akdbg_watch_work_run;
	ret = akdbg_task_work_add(current, &work->work, TWA_RESUME);
	if (ret) {
		kfree(work);
		module_put(THIS_MODULE);
		akdbg_watch_put(watch);
		atomic_set(&watch->armed, 1);
		return false;
	}
	return true;
}

static void akdbg_match_current(u32 type, const char *name, bool task_name,
				u32 reason)
{
	struct akdbg_watch *watch;

	if (!current->mm)
		return;
	rcu_read_lock();
	list_for_each_entry_rcu(watch, &watches, node) {
		if (watch->type != type || atomic_read(&watch->removed) ||
		    (watch->target && task_tgid(current) != watch->target) ||
		    !akdbg_watch_uid_matches(watch, current) ||
		    !akdbg_watch_name_matches(watch, name, task_name))
			continue;
		if (akdbg_schedule_watch(watch, reason))
			break;
	}
	rcu_read_unlock();
}

static void akdbg_exec_probe(void *data, struct task_struct *task,
			     pid_t old_pid, struct linux_binprm *bprm)
{
	(void)data;
	(void)old_pid;
	if (task != current || !bprm)
		return;
	akdbg_match_current(AKDBG_WATCH_EXEC, akdbg_basename(bprm->filename),
			    false, AKDBG_STOP_EXEC);
}

static void akdbg_rename_probe(void *data, struct task_struct *task,
			       const char *comm)
{
	(void)data;
	if (task != current)
		return;
	akdbg_match_current(AKDBG_WATCH_PROCESS_NAME, comm, true,
			    AKDBG_STOP_PROCESS_NAME);
}

static void akdbg_mmap_probe(void *data, const struct file *file,
			     unsigned long prot, unsigned long flags,
			     unsigned long ret)
{
	const char *name;

	(void)data;
	(void)flags;
	(void)ret;
	if (!file || !(prot & PROT_EXEC))
		return;
	name = READ_ONCE(file->f_path.dentry->d_name.name);
	akdbg_match_current(AKDBG_WATCH_LIBRARY, name, false,
			    AKDBG_STOP_LIBRARY);
}

int akdbg_add_scoped_watch(struct file *owner, struct akdbg_watch_request *request, pid_t pid)
{
	struct akdbg_watch *watch;
	struct akdbg_watch *it;
	unsigned int count = 0;

	if (!owner || !request ||
	    request->type < AKDBG_WATCH_EXEC ||
	    request->type > AKDBG_WATCH_LIBRARY ||
	    request->timeout_ms < AKDBG_WATCH_TIMEOUT_MIN_MS ||
	    request->timeout_ms > AKDBG_WATCH_TIMEOUT_MAX_MS ||
	    request->flags & ~AKDBG_WATCH_ALLOW_EXTERNAL_DEBUGGER ||
	    request->reserved ||
	    !memchr(request->pattern, '\0', sizeof(request->pattern)) ||
	    !request->pattern[0])
		return -EINVAL;

	watch = kzalloc(sizeof(*watch), GFP_KERNEL);
	if (!watch)
		return -ENOMEM;
	if (pid > 0) {
        struct task_struct *task;
        rcu_read_lock();
        task = find_task_by_vpid(pid);
        if (task) watch->target = get_pid(task_tgid(task));
        rcu_read_unlock();
        if (!watch->target) { kfree(watch); return -ESRCH; }
    }
    watch->owner = owner;
	watch->handle = atomic_inc_return(&next_watch_handle);
	watch->type = request->type;
	watch->uid = request->uid;
	watch->timeout_ms = request->timeout_ms;
	watch->flags = request->flags;
	strscpy(watch->pattern, request->pattern, sizeof(watch->pattern));
	atomic_set(&watch->armed, 1);
	atomic_set(&watch->expired, 0);
	atomic_set(&watch->removed, 0);
	/* One reference belongs to the list and one to the expiry work. */
	refcount_set(&watch->refs, 2);
	INIT_DELAYED_WORK(&watch->expiry_work, akdbg_watch_expire);

	mutex_lock(&watches_lock);
	list_for_each_entry(it, &watches, node)
		count++;
	if (count >= AKDBG_MAX_WATCHES) {
		mutex_unlock(&watches_lock);
		akdbg_watch_put(watch);
		akdbg_watch_put(watch);
		return -ENOSPC;
	}
	list_add_tail_rcu(&watch->node, &watches);
	mutex_unlock(&watches_lock);
	if (!schedule_delayed_work(&watch->expiry_work,
				   msecs_to_jiffies(watch->timeout_ms))) {
		mutex_lock(&watches_lock);
		list_del_rcu(&watch->node);
		mutex_unlock(&watches_lock);
		synchronize_rcu();
		akdbg_watch_put(watch);
		akdbg_watch_put(watch);
		return -EIO;
	}
	request->handle = watch->handle;
	return 0;
}

int akdbg_add_watch(struct file *owner, struct akdbg_watch_request *request)
{
 return akdbg_add_scoped_watch(owner, request, 0);
}

static void akdbg_remove_watch_locked(struct akdbg_watch *watch)
{
	if (cancel_delayed_work_sync(&watch->expiry_work))
		akdbg_watch_put(watch); /* canceled delayed-work reference */
	atomic_set(&watch->removed, 1);
	atomic_set(&watch->armed, 0);
	list_del_rcu(&watch->node);
	synchronize_rcu();
	akdbg_watch_put(watch);
}

int akdbg_clear_watch(struct file *owner, u32 handle)
{
 return akdbg_clear_watch_status(owner, handle, NULL);
}

int akdbg_clear_watch_status(struct file *owner, u32 handle, u32 *matched)
{
	struct akdbg_watch *watch;
	int ret = -ENOENT;

	mutex_lock(&watch_lifecycle_lock);
	mutex_lock(&watches_lock);
	list_for_each_entry(watch, &watches, node) {
		if (watch->handle != handle)
			continue;
		if (watch->owner != owner) {
			ret = -EPERM;
			break;
		}
		if (matched) *matched = akdbg_stop_pending(owner, watch->stop_created) ? watch->stop_created : 0;
		akdbg_remove_watch_locked(watch);
		ret = 0;
		break;
	}
	mutex_unlock(&watches_lock);
	mutex_unlock(&watch_lifecycle_lock);
	return ret;
}

static void akdbg_clear_file_watches_locked(struct file *owner)
{
	struct akdbg_watch *watch, *tmp;

	mutex_lock(&watches_lock);
	list_for_each_entry_safe(watch, tmp, &watches, node) {
		if (!owner || watch->owner == owner)
			akdbg_remove_watch_locked(watch);
	}
	mutex_unlock(&watches_lock);
}

void akdbg_clear_file_watches(struct file *owner)
{
	mutex_lock(&watch_lifecycle_lock);
	akdbg_clear_file_watches_locked(owner);
	mutex_unlock(&watch_lifecycle_lock);
}

void akdbg_clear_file_state(struct file *owner)
{
	mutex_lock(&watch_lifecycle_lock);
	akdbg_clear_file_watches_locked(owner);
	akdbg_clear_file_breakpoints(owner);
	mutex_unlock(&watch_lifecycle_lock);
}

void akdbg_clear_all_watches(void)
{
	mutex_lock(&watch_lifecycle_lock);
	akdbg_clear_file_watches_locked(NULL);
	mutex_unlock(&watch_lifecycle_lock);
}

int akdbg_watches_init(void)
{
	int ret;

	exec_tracepoint = akdbg_tracepoint_lookup("sched_process_exec");
	rename_tracepoint = akdbg_tracepoint_lookup("task_rename");
	mmap_tracepoint = akdbg_tracepoint_lookup("android_vh_check_mmap_file");
	if (!exec_tracepoint || !rename_tracepoint || !mmap_tracepoint)
		return -ENOENT;

	ret = akdbg_tracepoint_register(exec_tracepoint, akdbg_exec_probe, NULL);
	if (ret)
		return ret;
	ret = akdbg_tracepoint_register(rename_tracepoint, akdbg_rename_probe, NULL);
	if (ret)
		goto out_exec;
	ret = akdbg_tracepoint_register(mmap_tracepoint, akdbg_mmap_probe, NULL);
	if (ret)
		goto out_rename;
	pr_info("akdbg: early-attach tracepoints registered\n");
	return 0;

out_rename:
	akdbg_tracepoint_unregister(rename_tracepoint, akdbg_rename_probe, NULL);
out_exec:
	akdbg_tracepoint_unregister(exec_tracepoint, akdbg_exec_probe, NULL);
	return ret;
}

void akdbg_watches_exit(void)
{
	if (mmap_tracepoint)
		akdbg_tracepoint_unregister(mmap_tracepoint, akdbg_mmap_probe, NULL);
	if (rename_tracepoint)
		akdbg_tracepoint_unregister(rename_tracepoint, akdbg_rename_probe, NULL);
	if (exec_tracepoint)
		akdbg_tracepoint_unregister(exec_tracepoint, akdbg_exec_probe, NULL);
	akdbg_clear_all_watches();
}

#if defined(__clang__) && defined(__aarch64__)
#pragma clang attribute pop
#endif

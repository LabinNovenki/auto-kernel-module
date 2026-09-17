// SPDX-License-Identifier: GPL-2.0
/* Custom build services may ignore Kbuild ccflags-y. Keep every function in
 * this translation unit safe for task/perf context without borrowing NEON. */
#if defined(__clang__) && defined(__aarch64__)
#pragma clang attribute push (__attribute__((target("no-neon,no-fp-armv8"))), apply_to = function)
#endif
#include <linux/cred.h>
#include <linux/mm.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include "akdbg_internal.h"

int akdbg_authorize_task(struct task_struct *task)
{
	/* The ioctl entry point and device mode restrict this interface to root. */
	if (!task || !capable(CAP_SYS_PTRACE))
		return -EACCES;
	return 0;
}

static struct task_struct *akdbg_get_task(pid_t pid)
{
	struct task_struct *task;
	rcu_read_lock();
	task = find_task_by_vpid(pid);
	if (task)
		get_task_struct(task);
	rcu_read_unlock();
	return task;
}

int akdbg_read_memory(struct akdbg_read_memory *req)
{
	struct task_struct *task;
	void *buffer;
	int copied, ret;

	if (!req->length || req->length > AKDBG_MAX_READ || !req->user_buffer)
		return -EINVAL;
	task = akdbg_get_task(req->pid);
	if (!task)
		return -ESRCH;
	ret = akdbg_authorize_task(task);
	if (ret)
		goto out_task;
	buffer = kvmalloc(req->length, GFP_KERNEL);
	if (!buffer) {
		ret = -ENOMEM;
		goto out_task;
	}
	copied = access_process_vm(task, (unsigned long)req->address, buffer,
				   req->length, 0);
	if (copied <= 0) {
		ret = copied ? copied : -EFAULT;
		goto out_buffer;
	}
	if (copy_to_user(u64_to_user_ptr(req->user_buffer), buffer, copied)) {
		ret = -EFAULT;
		goto out_buffer;
	}
	req->bytes_read = copied;
	ret = 0;
out_buffer:
	kvfree(buffer);
out_task:
	put_task_struct(task);
	return ret;
}

int akdbg_query_process(struct akdbg_process_info *req)
{
	struct task_struct *task;
	struct mm_struct *mm;
	int ret;

	task = akdbg_get_task(req->pid);
	if (!task)
		return -ESRCH;
	ret = akdbg_authorize_task(task);
	if (ret)
		goto out;
	mm = get_task_mm(task);
	if (!mm) {
		ret = -EINVAL;
		goto out;
	}
	req->pid = task_pid_nr(task);
	req->tgid = task_tgid_nr(task);
	req->uid = from_kuid_munged(current_user_ns(), task_uid(task));
	req->state = (u32)READ_ONCE(task->__state);
	get_task_comm(req->comm, task);
	req->mm_cookie = (u64)task_tgid_nr(task); /* stable, non-address identifier */
	req->pgd_phys = virt_to_phys(mm->pgd);
	req->start_code = mm->start_code;
	req->end_code = mm->end_code;
	req->start_data = mm->start_data;
	req->end_data = mm->end_data;
	req->start_brk = mm->start_brk;
	req->brk = mm->brk;
	req->start_stack = mm->start_stack;
	mmput(mm);
	ret = 0;
out:
	put_task_struct(task);
	return ret;
}

int akdbg_query_address(struct akdbg_address_info *req)
{
	struct task_struct *task;
	struct mm_struct *mm;
	struct vm_area_struct *vma;
	int ret;

	task = akdbg_get_task(req->pid);
	if (!task)
		return -ESRCH;
	ret = akdbg_authorize_task(task);
	if (ret)
		goto out_task;
	mm = get_task_mm(task);
	if (!mm) { ret = -EINVAL; goto out_task; }
	mmap_read_lock(mm);
	vma = find_vma(mm, (unsigned long)req->address);
	if (vma && req->address >= vma->vm_start) {
		req->mapped = 1;
		req->vma_start = vma->vm_start;
		req->vma_end = vma->vm_end;
		req->vm_flags = vma->vm_flags;
	} else {
		req->mapped = 0;
		req->vma_start = req->vma_end = req->vm_flags = 0;
	}
	mmap_read_unlock(mm);
	mmput(mm);
	ret = 0;
out_task:
	put_task_struct(task);
	return ret;
}

#if defined(__clang__) && defined(__aarch64__)
#pragma clang attribute pop
#endif

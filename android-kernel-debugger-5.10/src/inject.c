// SPDX-License-Identifier: GPL-2.0
/* Custom build services may ignore Kbuild ccflags-y. Keep every function in
 * this translation unit safe for task/perf context without borrowing NEON. */
#if defined(__clang__) && defined(__aarch64__)
#pragma clang attribute push (__attribute__((target("no-neon,no-fp-armv8"))), apply_to = function)
#endif
/*
 * akdbg injection primitives
 *
 * All Linux VFS / MM symbols that are not exported by the GKI ABI are
 * resolved at runtime via kallsyms (see symbols.c).  The wrappers are:
 *   akdbg_filp_open / akdbg_filp_close
 *   akdbg_kernel_read / akdbg_kernel_write
 *   akdbg_do_mmap
 *   akdbg_alloc_fd
 *
 * akdbg_inject_fd strategy:
 *   1. akdbg_filp_open(src_path)  — kernel/root creds, bypasses DAC+SELinux
 *   2. shmem_file_setup()          — anonymous in-memory file (no path label)
 *   3. kernel_read/write loop      — copy .so into shmem
 *   4. swap current->files → target->files temporarily
 *   5. akdbg_alloc_fd + fd_install  — install shmem fd into target's fd table
 *
 * The target process then calls __loader_dlopen_from_fd on the fd path
 * "/proc/self/fd/<N>" — no path-based permission check ever occurs.
 */
#include <linux/err.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/list.h>
#include <linux/mman.h>
#include <linux/pid.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include "akdbg_internal.h"

/* ------------------------------------------------------------------ helpers */

static struct task_struct *inject_get_task(pid_t pid)
{
	struct task_struct *task;

	rcu_read_lock();
	task = find_task_by_vpid(pid);
	if (task)
		get_task_struct(task);
	rcu_read_unlock();
	return task;
}

/* ------------------------------------------------------------------ write_memory */

int akdbg_write_memory(struct akdbg_write_memory *req)
{
	struct task_struct *task;
	void *buffer;
	int copied, ret;

	if (!req->length || req->length > AKDBG_MAX_READ || !req->user_buffer)
		return -EINVAL;

	task = inject_get_task(req->pid);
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
	if (copy_from_user(buffer, u64_to_user_ptr(req->user_buffer),
			   req->length)) {
		ret = -EFAULT;
		goto out_buf;
	}
	copied = access_process_vm(task, (unsigned long)req->address,
				   buffer, req->length, FOLL_WRITE);
	if (copied <= 0) {
		ret = copied ? copied : -EFAULT;
		goto out_buf;
	}
	req->bytes_written = (u32)copied;
	ret = 0;

out_buf:
	kvfree(buffer);
out_task:
	put_task_struct(task);
	return ret;
}

/* ------------------------------------------------------------------ mmap_inject */

int akdbg_mmap_inject(struct akdbg_mmap_inject *req)
{
	struct task_struct *task;
	struct mm_struct *mm;
	unsigned long len, addr;
	int ret;

	if (!req->length || req->length > AKDBG_INJECT_MAX_MAP)
		return -EINVAL;

	len = PAGE_ALIGN(req->length);
	if (!len)
		return -EINVAL;

	task = inject_get_task(req->pid);
	if (!task)
		return -ESRCH;
	ret = akdbg_authorize_task(task);
	if (ret)
		goto out_task;

	mm = get_task_mm(task);
	if (!mm) {
		ret = -EINVAL;
		goto out_task;
	}

	/*
	 * vm_mmap() is an exported kernel symbol that operates on current->mm.
	 * We temporarily replace current->mm with the target mm so the mapping
	 * is created in the target process's address space.  Direct assignment
	 * under task_lock avoids any function-pointer call (no KCFI risk).
	 */
	{
		struct mm_struct *old_mm;

		task_lock(current);
		old_mm        = current->mm;
		current->mm   = mm;
		task_unlock(current);

		addr = vm_mmap(NULL, (unsigned long)req->hint_address, len,
			       PROT_READ | PROT_WRITE | PROT_EXEC,
			       MAP_ANONYMOUS | MAP_PRIVATE, 0);

		task_lock(current);
		current->mm = old_mm;
		task_unlock(current);
	}

	pr_info("akdbg: mmap_inject pid=%d addr=0x%lx len=%lu\n",
		req->pid, addr, len);

	if (IS_ERR_VALUE(addr)) {
		ret = (int)(long)addr;
		goto out_mm;
	}

	req->result_address = (u64)addr;
	ret = 0;

out_mm:
	mmput(mm);
out_task:
	put_task_struct(task);
	return ret;
}

/* ------------------------------------------------------------------ inject_fd */

int akdbg_inject_fd(struct akdbg_inject_fd *req)
{
	struct task_struct *task;
	struct file *src_file = NULL;
	struct file *mem_file = NULL;
	loff_t src_pos = 0, dst_pos = 0;
	char *buf = NULL;
	loff_t src_size;
	int new_fd = -1;
	int ret;

	/* Validate NUL-terminated absolute path */
	req->src_path[AKDBG_INJECT_PATH_MAX - 1] = '\0';
	if (req->src_path[0] != '/')
		return -EINVAL;

	task = inject_get_task(req->pid);
	if (!task)
		return -ESRCH;
	ret = akdbg_authorize_task(task);
	if (ret)
		goto out_task;

	/* Step 1: open with kernel/root creds — bypasses target DAC & SELinux */
	src_file = akdbg_filp_open(req->src_path, O_RDONLY | O_LARGEFILE, 0);
	if (IS_ERR(src_file)) {
		ret = PTR_ERR(src_file);
		src_file = NULL;
		goto out_task;
	}
	src_size = i_size_read(file_inode(src_file));

	/* Step 2: anonymous shmem — no SELinux label, no path-based checks */
	mem_file = akdbg_shmem_file_setup("akdbg_inject", src_size, 0);
	if (IS_ERR(mem_file)) {
		ret = PTR_ERR(mem_file);
		mem_file = NULL;
		goto out_src;
	}
	/*
	 * Enable pread/pwrite on this file so linker can use pread64() to
	 * read ELF sections at arbitrary offsets without needing lseek().
	 * Without FMODE_PREAD the kernel returns ESPIPE for pread on shmem.
	 */
	mem_file->f_mode |= FMODE_PREAD | FMODE_PWRITE;

	/*
	 * Grant execute permission on the shmem inode.
	 *
	 * By default shmem_file_setup() creates an inode with mode 0600
	 * (no execute bits).  When the dynamic linker later calls
	 * mmap(fd, PROT_EXEC) the kernel's may_mmap_exec() / shmem_mmap()
	 * path checks i_mode and rejects the mapping, causing SEGV_ACCERR
	 * ("trying to execute non-executable memory") inside linker64.
	 *
	 * Setting S_IXUGO here is exactly what memfd_create(MFD_EXEC) does:
	 * it allows mmap(PROT_EXEC) on the resulting fd unconditionally,
	 * without involving SELinux (shmem has no meaningful file label).
	 */
	file_inode(mem_file)->i_mode |= S_IXUSR | S_IXGRP | S_IXOTH;

	/* Step 3: copy src → shmem in PAGE_SIZE chunks */
	buf = kmalloc(PAGE_SIZE, GFP_KERNEL);
	if (!buf) {
		ret = -ENOMEM;
		goto out_mem;
	}

	while (src_pos < src_size) {
		ssize_t nr = akdbg_kernel_read(src_file, buf, PAGE_SIZE, &src_pos);
		ssize_t nw;

		if (nr == 0)
			break;
		if (nr < 0) {
			ret = (int)nr;
			goto out_buf;
		}
		nw = akdbg_kernel_write(mem_file, buf, (size_t)nr, &dst_pos);
		if (nw < 0) {
			ret = (int)nw;
			goto out_buf;
		}
		if (nw != nr) {
			ret = -EIO;
			goto out_buf;
		}
	}

	/*
	 * Reset the file position to 0.  The linker uses lseek() to navigate
	 * ELF sections; if the position is at EOF the first seek will fail
	 * with ESPIPE or return the wrong offset.
	 */
	vfs_llseek(mem_file, 0, SEEK_SET);

	/*
	 * Step 4: install shmem fd into the target process's fd table.
	 *
	 * Temporarily swap current->files → target->files so that
	 * akdbg_alloc_fd() and fd_install() work on the target.
	 * The task_struct reference (get_task_struct) keeps the task alive
	 * and its files_struct valid for the duration.
	 */
	{
		struct files_struct *saved_files;
		struct files_struct *target_files;

		task_lock(task);
		target_files = task->files;
		if (!target_files) {
			task_unlock(task);
			ret = -ESRCH;
			goto out_buf;
		}
		saved_files    = current->files;
		current->files = target_files;
		task_unlock(task);

		new_fd = akdbg_alloc_fd(0, ~0U, O_RDONLY | O_CLOEXEC);
		if (new_fd >= 0) {
			get_file(mem_file);
			fd_install(new_fd, mem_file);
		}

		task_lock(task);
		current->files = saved_files;
		task_unlock(task);
	}

	if (new_fd < 0) {
		ret = new_fd;
		goto out_buf;
	}

	req->result_fd = new_fd;
	ret = 0;

out_buf:
	kfree(buf);
out_mem:
	fput(mem_file);
out_src:
	akdbg_filp_close(src_file);
out_task:
	put_task_struct(task);
	return ret;
}

#if defined(__clang__) && defined(__aarch64__)
#pragma clang attribute pop
#endif

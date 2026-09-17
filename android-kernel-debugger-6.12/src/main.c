// SPDX-License-Identifier: GPL-2.0
/* Custom build services may ignore Kbuild ccflags-y. Keep every function in
 * this translation unit safe for task/perf context without borrowing NEON. */
#if defined(__clang__) && defined(__aarch64__)
#pragma clang attribute push (__attribute__((target("no-neon,no-fp-armv8"))), apply_to = function)
#endif
#include <linux/capability.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/poll.h>
#include "akdbg_internal.h"

/* Events are global. One independent file owner prevents another bridge from
 * draining this owner's events. dup()/fork() still share the same owner. */
static atomic_t device_open = ATOMIC_INIT(0);

static int akdbg_open(struct inode *inode, struct file *file)
{
	if (!capable(CAP_SYS_PTRACE))
		return -EPERM;
	if (atomic_cmpxchg(&device_open, 0, 1))
		return -EBUSY;
	akdbg_events_discard();
	akdbg_set_capture_options(0);
	return 0;
}

static ssize_t akdbg_read(struct file *file, char __user *buf, size_t count,
			  loff_t *ppos)
{
	if (!capable(CAP_SYS_PTRACE))
		return -EPERM;
	return akdbg_event_read(buf, count, file->f_flags & O_NONBLOCK);
}

static __poll_t akdbg_poll(struct file *file, poll_table *wait)
{
	return akdbg_event_poll(file, wait);
}

static int akdbg_release(struct inode *inode, struct file *file)
{
	akdbg_release_group_snapshot(file);
	akdbg_clear_file_state(file);
	akdbg_events_discard();
	atomic_set(&device_open, 0);
	return 0;
}

static const struct file_operations akdbg_fops = {
	.owner = THIS_MODULE,
	.open = akdbg_open,
	.unlocked_ioctl = akdbg_ioctl,
#ifdef CONFIG_COMPAT
	.compat_ioctl = akdbg_ioctl,
#endif
	.read = akdbg_read,
	.poll = akdbg_poll,
	.release = akdbg_release,
};

static struct miscdevice akdbg_device = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = AKDBG_DEVICE_NAME,
	.fops = &akdbg_fops,
	.mode = 0600,
};

static int __init akdbg_init(void)
{
	int ret;

	ret = akdbg_symbols_init();
	if (ret)
		return ret;
	akdbg_events_init();
	ret = akdbg_breakpoints_init();
	if (ret)
		return ret;
	ret = akdbg_watches_init();
	if (ret) {
		akdbg_breakpoints_exit();
		return ret;
	}
	ret = misc_register(&akdbg_device);
	if (ret) {
		akdbg_watches_exit();
		akdbg_breakpoints_exit();
	}
	return ret;
}

static void __exit akdbg_exit(void)
{
	misc_deregister(&akdbg_device);
	akdbg_release_group_snapshot(NULL);
	akdbg_watches_exit();
	akdbg_clear_all_breakpoints();
	akdbg_breakpoints_exit();
}

module_init(akdbg_init);
module_exit(akdbg_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("AKDBG project");
MODULE_DESCRIPTION("Auditable Android kernel debugging transport");
MODULE_VERSION("11.0");
static unsigned int akdbg_abi_version = AKDBG_ABI_VERSION;
module_param_named(abi_version, akdbg_abi_version, uint, 0444);
MODULE_PARM_DESC(abi_version, "Read-only UAPI version for deployment diagnostics");

#if defined(__clang__) && defined(__aarch64__)
#pragma clang attribute pop
#endif

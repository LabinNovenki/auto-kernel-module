// SPDX-License-Identifier: GPL-2.0
#include <linux/capability.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/poll.h>
#include "akdbg_internal.h"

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

static const struct file_operations akdbg_fops = {
	.owner = THIS_MODULE,
	.unlocked_ioctl = akdbg_ioctl,
#ifdef CONFIG_COMPAT
	.compat_ioctl = akdbg_ioctl,
#endif
	.read = akdbg_read,
	.poll = akdbg_poll,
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
	return misc_register(&akdbg_device);
}

static void __exit akdbg_exit(void)
{
	misc_deregister(&akdbg_device);
	akdbg_clear_all_breakpoints();
}

module_init(akdbg_init);
module_exit(akdbg_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("AKDBG project");
MODULE_DESCRIPTION("Auditable Android kernel debugging transport");

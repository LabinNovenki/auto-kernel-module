// SPDX-License-Identifier: GPL-2.0
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>

#define DRIVER_AUTHOR   "Demo Author"
#define DRIVER_DESC     "A simple Hello World kernel module"
#define DRIVER_VERSION   "1.0"

static int __init hello_init(void)
{
    pr_info("Hello World: Module loaded\n");
    pr_info("Hello World: Driver Version: %s\n", DRIVER_VERSION);
    return 0;
}

static void __exit hello_exit(void)
{
    pr_info("Goodbye: Module unloaded\n");
}

module_init(hello_init);
module_exit(hello_exit);

MODULE_LICENSE("GPL v2");
MODULE_AUTHOR(DRIVER_AUTHOR);
MODULE_DESCRIPTION(DRIVER_DESC);
MODULE_VERSION(DRIVER_VERSION);

#ifndef PCH_H
#define PCH_H

#include <linux/module.h>
#include <linux/types.h>
#include <linux/fs.h>
#include <linux/errno.h>
#include <linux/mm.h>
#include <linux/sched.h>
#include <linux/init.h>
#include <linux/cdev.h>
#include <linux/delay.h>
#include <linux/uaccess.h>
#include <linux/kernel.h>
#include <linux/version.h>
#include <linux/kallsyms.h>
#include <linux/perf_event.h>
#include <linux/hw_breakpoint.h>
#include <linux/ksm.h>
#include <linux/pid.h>
#include <linux/mm_types.h>
#include <linux/sched/mm.h>
#include <linux/hugetlb.h>
#include <linux/huge_mm.h>
#include <linux/slab.h>
#include <linux/device.h>
#include <linux/syscalls.h>
#include <linux/kprobes.h>

#include <asm/io.h>
#include <asm/tlbflush.h>
#include <asm/uaccess.h>
#include <asm/syscall.h>
#include <asm/pgtable.h>

/*
 * ============================================================
 *  日志系统
 * ============================================================
 *
 *  用法:
 *    LOGI(fmt, ...)   - 普通信息 (KERN_INFO)
 *    LOGD(fmt, ...)   - 调试信息 (KERN_DEBUG)
 *    LOGW(fmt, ...)   - 警告信息 (KERN_WARNING)
 *    LOGE(fmt, ...)   - 错误信息 (KERN_ERR)
 *    LOGN(fmt, ...)   - 通知信息 (KERN_NOTICE)，dmesg 默认可见
 *
 *  dmesg 过滤:
 *    dmesg -w | grep LABIN
 *
 *  编译时关闭所有日志:
 *    在 Makefile 中添加 ccflags-y += -DLOG_DISABLED
 */

#define LOG_TAG "LABIN"

#ifdef LOG_DISABLED
  #define LOGI(fmt, ...)  do {} while (0)
  #define LOGD(fmt, ...)  do {} while (0)
  #define LOGW(fmt, ...)  do {} while (0)
  #define LOGE(fmt, ...)  do {} while (0)
  #define LOGN(fmt, ...)  do {} while (0)
#else
  #define LOGI(fmt, ...)  printk(KERN_INFO    "[%s][%s:%d] " fmt, LOG_TAG, __func__, __LINE__, ##__VA_ARGS__)
  #define LOGD(fmt, ...)  printk(KERN_DEBUG   "[%s][%s:%d] " fmt, LOG_TAG, __func__, __LINE__, ##__VA_ARGS__)
  #define LOGW(fmt, ...)  printk(KERN_WARNING "[%s][%s:%d] " fmt, LOG_TAG, __func__, __LINE__, ##__VA_ARGS__)
  #define LOGE(fmt, ...)  printk(KERN_ERR     "[%s][%s:%d] " fmt, LOG_TAG, __func__, __LINE__, ##__VA_ARGS__)
  #define LOGN(fmt, ...)  printk(KERN_NOTICE  "[%s][%s:%d] " fmt, LOG_TAG, __func__, __LINE__, ##__VA_ARGS__)
#endif

#endif //PCH_H

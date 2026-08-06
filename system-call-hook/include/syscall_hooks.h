#ifndef SYSCALL_HOOKS_H
#define SYSCALL_HOOKS_H

#include "pch.h"

/*
 * ============================================================
 *  系统调用 Hook 模块
 * ============================================================
 *
 *  安全分析专用：hook 关键系统调用并打印详细信息
 *
 *  监控的系统调用分类:
 *
 *  [文件操作]
 *    openat / close / read / write / unlinkat / mkdirat
 *    fchmodat / faccessat
 *
 *  [进程控制]
 *    execve / clone / kill / prctl / exit_group
 *
 *  [内存操作]
 *    mmap / mprotect / process_vm_readv / process_vm_writev
 *    memfd_create
 *
 *  [调试/注入]
 *    ptrace
 *
 *  [信号]
 *    rt_sigaction
 *
 *  [设备/系统]
 *    ioctl / reboot / mount
 *
 *  [网络]
 *    socket / connect / bind / sendto / recvfrom
 *
 *  [权限]
 *    setuid / setgid
 *
 *  [文件监控]
 *    inotify_add_watch
 */

/* ============================================================
 *  工具函数
 * ============================================================ */

/*
 * 从用户空间安全地拷贝字符串
 * 返回值: 成功返回内核缓冲区指针 (需要 kfree)，失败返回 NULL
 */
char *copy_user_string(const char __user *ustr, size_t max_len);

/* ============================================================
 *  统一注册/注销接口
 * ============================================================ */

/* 安装所有安全监控 hook */
void syscall_hooks_install(void);

/* 卸载所有安全监控 hook */
void syscall_hooks_uninstall(void);

#endif /* SYSCALL_HOOKS_H */

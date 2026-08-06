#ifndef KPROBE_HOOK_H
#define KPROBE_HOOK_H

#include <linux/kprobes.h>
#include <linux/ptrace.h>

/*
 * ============================================================
 *  Kprobe / Kretprobe Hook 引擎
 * ============================================================
 *
 *  使用 kprobe 机制 hook 内核函数，避免修改 syscall table / rodata
 *  无需修改页表权限，天然兼容 CFI / RO 保护
 *
 *  kprobe_hook_entry:
 *    - 仅捕获函数入口 (pre_handler)
 *
 *  kretprobe_hook_entry:
 *    - 同时捕获函数入口 (entry_handler) 和返回 (ret_handler)
 *    - 可通过 per-instance private data 在 entry/ret 之间传递数据
 *
 *  用法:
 *    1. 定义 hook_entry 数组
 *    2. 调用 kprobe_hooks_install() / kretprobe_hooks_install() 批量注册
 *    3. 卸载时调用 kprobe_hooks_uninstall() / kretprobe_hooks_uninstall()
 */

/* ─── kprobe (仅入口) ──────────────────────────────────────── */

struct kprobe_hook_entry {
	const char *name;             /* 要 hook 的内核符号名 */
	kprobe_pre_handler_t pre;     /* pre_handler 回调 */
	struct kprobe kp;             /* kprobe 实例 (由引擎管理) */
	bool installed;               /* 是否已注册成功 */
};

int kprobe_hooks_install(struct kprobe_hook_entry *entries, size_t count);
void kprobe_hooks_uninstall(struct kprobe_hook_entry *entries, size_t count);

/* ─── kretprobe (入口 + 返回) ──────────────────────────────── */

struct kretprobe_hook_entry {
	const char *name;                      /* 要 hook 的内核符号名 */
	kretprobe_handler_t entry_handler;     /* 入口回调 (可选, 可为 NULL) */
	kretprobe_handler_t ret_handler;       /* 返回回调 */
	size_t data_size;                      /* per-instance private data 大小 */
	int maxactive;                         /* 最大并发实例 (0 = 默认值) */
	struct kretprobe krp;                  /* kretprobe 实例 (由引擎管理) */
	bool installed;                        /* 是否已注册成功 */
};

int kretprobe_hooks_install(struct kretprobe_hook_entry *entries, size_t count);
void kretprobe_hooks_uninstall(struct kretprobe_hook_entry *entries, size_t count);

#endif /* KPROBE_HOOK_H */

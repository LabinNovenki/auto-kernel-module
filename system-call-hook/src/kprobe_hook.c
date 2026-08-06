/*
 * kprobe_hook.c — 基于 kprobe / kretprobe 的内核函数 Hook 引擎
 *
 * 优势:
 *   - 无需修改 syscall table / rodata 页表权限
 *   - 天然兼容 CFI (Control Flow Integrity)
 *   - 不触发 Hypervisor / EL2 保护
 *   - 安全的注册/注销机制 (内核原生支持)
 *
 * kretprobe 扩展:
 *   - 同时捕获函数入口和返回值
 *   - 支持 per-instance private data 在 entry/ret 之间传递上下文
 */

#include "../include/pch.h"
#include "../include/kprobe_hook.h"

/* ============================================================
 *  kprobe 批量安装/卸载
 * ============================================================ */

int kprobe_hooks_install(struct kprobe_hook_entry *entries, size_t count)
{
	size_t i;
	int ret;
	int installed = 0;

	for (i = 0; i < count; i++) {
		memset(&entries[i].kp, 0, sizeof(struct kprobe));
		entries[i].kp.symbol_name = entries[i].name;
		entries[i].kp.pre_handler = entries[i].pre;
		entries[i].installed = false;

		ret = register_kprobe(&entries[i].kp);
		if (ret < 0) {
			LOGE("kprobe: failed to hook %s, ret=%d\n",
			     entries[i].name, ret);
			continue;
		}

		entries[i].installed = true;
		installed++;
		LOGI("kprobe: hooked %s at %pS\n",
		     entries[i].name, entries[i].kp.addr);
	}

	LOGN("kprobe: %d/%zu hooks installed\n", installed, count);
	return installed;
}

void kprobe_hooks_uninstall(struct kprobe_hook_entry *entries, size_t count)
{
	size_t i;
	int removed = 0;

	for (i = 0; i < count; i++) {
		if (!entries[i].installed)
			continue;

		unregister_kprobe(&entries[i].kp);
		entries[i].installed = false;
		removed++;
		LOGI("kprobe: unhooked %s\n", entries[i].name);
	}

	LOGN("kprobe: %d/%zu hooks removed\n", removed, count);
}

/* ============================================================
 *  kretprobe 批量安装/卸载
 * ============================================================ */

int kretprobe_hooks_install(struct kretprobe_hook_entry *entries, size_t count)
{
	size_t i;
	int ret;
	int installed = 0;

	for (i = 0; i < count; i++) {
		memset(&entries[i].krp, 0, sizeof(struct kretprobe));
		entries[i].krp.kp.symbol_name = entries[i].name;
		entries[i].krp.handler        = entries[i].ret_handler;
		entries[i].krp.entry_handler  = entries[i].entry_handler;
		entries[i].krp.data_size      = entries[i].data_size;
		entries[i].krp.maxactive      = entries[i].maxactive > 0
						? entries[i].maxactive : 20;
		entries[i].installed = false;

		ret = register_kretprobe(&entries[i].krp);
		if (ret < 0) {
			LOGE("kretprobe: failed to hook %s, ret=%d\n",
			     entries[i].name, ret);
			continue;
		}

		entries[i].installed = true;
		installed++;
		LOGI("kretprobe: hooked %s at %pS\n",
		     entries[i].name, entries[i].krp.kp.addr);
	}

	LOGN("kretprobe: %d/%zu hooks installed\n", installed, count);
	return installed;
}

void kretprobe_hooks_uninstall(struct kretprobe_hook_entry *entries, size_t count)
{
	size_t i;
	int removed = 0;

	for (i = 0; i < count; i++) {
		if (!entries[i].installed)
			continue;

		unregister_kretprobe(&entries[i].krp);
		entries[i].installed = false;
		removed++;
		LOGI("kretprobe: unhooked %s\n", entries[i].name);
	}

	LOGN("kretprobe: %d/%zu hooks removed\n", removed, count);
}

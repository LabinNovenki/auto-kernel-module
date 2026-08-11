// SPDX-License-Identifier: GPL-2.0
#include <linux/hw_breakpoint.h>
#include <linux/kprobes.h>
#include <linux/module.h>
#include "akdbg_internal.h"

typedef unsigned long (*akdbg_kallsyms_lookup_name_t)(const char *name);
typedef struct perf_event *(*akdbg_register_user_hw_breakpoint_t)(
	struct perf_event_attr *attr, perf_overflow_handler_t handler,
	void *context, struct task_struct *task);
typedef void (*akdbg_unregister_hw_breakpoint_t)(struct perf_event *event);

static akdbg_register_user_hw_breakpoint_t register_task_bp;
static akdbg_unregister_hw_breakpoint_t unregister_task_bp;

static unsigned long akdbg_find_kallsyms_lookup_name(void)
{
	struct kprobe probe = { .symbol_name = "kallsyms_lookup_name" };
	unsigned long address;
	int ret;

	ret = register_kprobe(&probe);
	if (ret)
		return 0;
	address = (unsigned long)probe.addr;
	unregister_kprobe(&probe);
	return address;
}

int akdbg_symbols_init(void)
{
	akdbg_kallsyms_lookup_name_t lookup;

	lookup = (akdbg_kallsyms_lookup_name_t)akdbg_find_kallsyms_lookup_name();
	if (!lookup) {
		pr_err("akdbg: cannot resolve kallsyms_lookup_name\n");
		return -ENOENT;
	}

	register_task_bp = (akdbg_register_user_hw_breakpoint_t)
		lookup("register_user_hw_breakpoint");
	unregister_task_bp = (akdbg_unregister_hw_breakpoint_t)
		lookup("unregister_hw_breakpoint");
	if (!register_task_bp || !unregister_task_bp) {
		pr_err("akdbg: hardware breakpoint symbols unavailable\n");
		register_task_bp = NULL;
		unregister_task_bp = NULL;
		return -ENOENT;
	}

	pr_info("akdbg: resolved task breakpoint API\n");
	return 0;
}

struct perf_event *akdbg_register_task_breakpoint(
	struct perf_event_attr *attr, perf_overflow_handler_t handler,
	void *context, struct task_struct *task)
{
	if (!register_task_bp)
		return ERR_PTR(-ENOSYS);
	return register_task_bp(attr, handler, context, task);
}

void akdbg_unregister_task_breakpoint(struct perf_event *event)
{
	if (unregister_task_bp)
		unregister_task_bp(event);
}

// SPDX-License-Identifier: GPL-2.0
#include <linux/hw_breakpoint.h>
#include <linux/kprobes.h>
#include <linux/module.h>
#include <linux/ptrace.h>
#include <linux/task_work.h>
#include <asm/debug-monitors.h>
#include "akdbg_internal.h"

typedef unsigned long (*akdbg_kallsyms_lookup_name_t)(const char *name);
typedef struct perf_event *(*akdbg_register_user_hw_breakpoint_t)(
	struct perf_event_attr *attr, perf_overflow_handler_t handler,
	void *context, struct task_struct *task);
typedef void (*akdbg_unregister_hw_breakpoint_t)(struct perf_event *event);
typedef void (*akdbg_perf_event_control_t)(struct perf_event *event);
typedef int (*akdbg_task_work_add_t)(struct task_struct *task,
	struct callback_head *work, enum task_work_notify_mode mode);
typedef void (*akdbg_user_step_control_t)(struct task_struct *task);
typedef void (*akdbg_step_hook_control_t)(struct step_hook *hook);
typedef int (*akdbg_tracepoint_probe_control_t)(struct tracepoint *tracepoint,
	void *probe, void *data);

static akdbg_register_user_hw_breakpoint_t register_task_bp;
static akdbg_unregister_hw_breakpoint_t unregister_task_bp;
static akdbg_perf_event_control_t disable_event_local;
static akdbg_perf_event_control_t enable_event;
static akdbg_task_work_add_t add_task_work;
static akdbg_user_step_control_t enable_user_step;
static akdbg_user_step_control_t disable_user_step;
static akdbg_step_hook_control_t register_step_hook;
static akdbg_step_hook_control_t unregister_step_hook;
static akdbg_tracepoint_probe_control_t register_tracepoint_probe;
static akdbg_tracepoint_probe_control_t unregister_tracepoint_probe;
static akdbg_kallsyms_lookup_name_t lookup_symbol;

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
	lookup_symbol = lookup;

	register_task_bp = (akdbg_register_user_hw_breakpoint_t)
		lookup("register_user_hw_breakpoint");
	unregister_task_bp = (akdbg_unregister_hw_breakpoint_t)
		lookup("unregister_hw_breakpoint");
	disable_event_local = (akdbg_perf_event_control_t)
		lookup("perf_event_disable_local");
	enable_event = (akdbg_perf_event_control_t)lookup("perf_event_enable");
	add_task_work = (akdbg_task_work_add_t)lookup("task_work_add");
	enable_user_step = (akdbg_user_step_control_t)
		lookup("user_enable_single_step");
	disable_user_step = (akdbg_user_step_control_t)
		lookup("user_disable_single_step");
	register_step_hook = (akdbg_step_hook_control_t)
		lookup("register_user_step_hook");
	unregister_step_hook = (akdbg_step_hook_control_t)
		lookup("unregister_user_step_hook");
	register_tracepoint_probe = (akdbg_tracepoint_probe_control_t)
		lookup("tracepoint_probe_register");
	unregister_tracepoint_probe = (akdbg_tracepoint_probe_control_t)
		lookup("tracepoint_probe_unregister");
	if (!register_task_bp || !unregister_task_bp || !disable_event_local ||
	    !enable_event || !add_task_work || !enable_user_step ||
	    !disable_user_step || !register_step_hook || !unregister_step_hook ||
	    !register_tracepoint_probe || !unregister_tracepoint_probe) {
		pr_err("akdbg: hardware breakpoint execution-control symbols unavailable\n");
		register_task_bp = NULL;
		unregister_task_bp = NULL;
		disable_event_local = NULL;
		enable_event = NULL;
		add_task_work = NULL;
		enable_user_step = NULL;
		disable_user_step = NULL;
		register_step_hook = NULL;
		unregister_step_hook = NULL;
		register_tracepoint_probe = NULL;
		unregister_tracepoint_probe = NULL;
		lookup_symbol = NULL;
		return -ENOENT;
	}

	pr_info("akdbg: resolved task breakpoint API\n");
	return 0;
}

struct tracepoint *akdbg_tracepoint_lookup(const char *name)
{
	char symbol[96];

	if (!lookup_symbol || !name ||
	    scnprintf(symbol, sizeof(symbol), "__tracepoint_%s", name) >=
							 sizeof(symbol))
		return NULL;
	return (struct tracepoint *)lookup_symbol(symbol);
}

int akdbg_tracepoint_register(struct tracepoint *tracepoint, void *probe,
			      void *data)
{
	if (!register_tracepoint_probe || !tracepoint || !probe)
		return -ENOSYS;
	return register_tracepoint_probe(tracepoint, probe, data);
}

int akdbg_tracepoint_unregister(struct tracepoint *tracepoint, void *probe,
				void *data)
{
	if (!unregister_tracepoint_probe || !tracepoint || !probe)
		return -ENOSYS;
	return unregister_tracepoint_probe(tracepoint, probe, data);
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

void akdbg_perf_event_disable_local(struct perf_event *event)
{
	if (disable_event_local)
		disable_event_local(event);
}

void akdbg_perf_event_enable(struct perf_event *event)
{
	if (enable_event)
		enable_event(event);
}

int akdbg_task_work_add(struct task_struct *task, struct callback_head *work,
			enum task_work_notify_mode mode)
{
	return add_task_work ? add_task_work(task, work, mode) : -ENOSYS;
}

void akdbg_user_enable_single_step(struct task_struct *task)
{
	if (enable_user_step)
		enable_user_step(task);
}

void akdbg_user_disable_single_step(struct task_struct *task)
{
	if (disable_user_step)
		disable_user_step(task);
}

void akdbg_register_user_step_hook(struct step_hook *hook)
{
	if (register_step_hook)
		register_step_hook(hook);
}

void akdbg_unregister_user_step_hook(struct step_hook *hook)
{
	if (unregister_step_hook)
		unregister_step_hook(hook);
}

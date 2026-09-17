// SPDX-License-Identifier: GPL-2.0
/* Custom build services may ignore Kbuild ccflags-y. Keep every function in
 * this translation unit safe for task/perf context without borrowing NEON. */
#if defined(__clang__) && defined(__aarch64__)
#pragma clang attribute push (__attribute__((target("no-neon,no-fp-armv8"))), apply_to = function)
#endif
#include <linux/compiler_types.h>
#include <linux/hw_breakpoint.h>
#include <linux/kprobes.h>
#include <linux/module.h>
#include <linux/ptrace.h>
#include <linux/task_work.h>
#include <asm/debug-monitors.h>
#include "akdbg_internal.h"

/*
 * Android 12 uses the older cross-DSO, jump-table CFI ABI. kallsyms and
 * kprobes may return a function's real text address rather than its CFI
 * jump-table entry, even when the function-pointer prototype is correct.
 * Only the dynamic-call wrappers below use __nocfi for those addresses.
 * Keep their prototypes synchronized with this kernel's declarations;
 * all file-operation, perf, tracepoint, step and task-work callbacks remain
 * CFI-instrumented in their respective translation units.
 */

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
/* get_unused_fd_flags is exported (T) and CFI-safe; alloc_fd is not. */
typedef int (*akdbg_get_unused_fd_t)(unsigned int flags);
typedef struct file *(*akdbg_filp_open_t)(const char *filename, int flags,
					  umode_t mode);
typedef int (*akdbg_filp_close_t)(struct file *filp, fl_owner_t id);
typedef ssize_t (*akdbg_kernel_read_t)(struct file *file, void *buf,
				       size_t count, loff_t *pos);
typedef ssize_t (*akdbg_kernel_write_t)(struct file *file, const void *buf,
					size_t count, loff_t *pos);
typedef struct file *(*akdbg_shmem_file_setup_t)(const char *name,
						  loff_t size,
						  unsigned long flags);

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
static akdbg_get_unused_fd_t do_get_unused_fd;
static akdbg_filp_open_t do_filp_open_sym;
static akdbg_filp_close_t do_filp_close_sym;
static akdbg_kernel_read_t do_kernel_read;
static akdbg_kernel_write_t do_kernel_write;
static akdbg_shmem_file_setup_t do_shmem_file_setup;
static akdbg_kallsyms_lookup_name_t lookup_symbol;
static void (*preserve_user_simd)(void);
static int (*get_hardware_slots)(int type);

/* The poll table comes from the kernel, never from userspace. Its qproc is
 * built with the device compiler's CFI runtime, which can differ from this
 * external module's compiler. Keep this one trusted callback in a non-inlined
 * call boundary, without introducing a dependency on __cfi_slowpath_diag.
 * The module's file_operations callbacks still retain compiler CFI checks. */
void noinline __nocfi akdbg_poll_wait(struct file *file,
				    wait_queue_head_t *queue, poll_table *wait)
{
	/* Equivalent to 5.10 poll_wait(). Calling the inline helper here would
	 * retain its already-inserted CFI instrumentation after LTO inlining. */
	if (wait && wait->_qproc && queue)
		wait->_qproc(file, queue, wait);
}
u32 __nocfi akdbg_hardware_slots(bool watchpoint)
{
 int slots = get_hardware_slots ? get_hardware_slots(watchpoint ? TYPE_DATA : TYPE_INST) : 0;
 return slots > 0 ? slots : 0;
}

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

int __nocfi akdbg_symbols_init(void)
{
	akdbg_kallsyms_lookup_name_t lookup;

	lookup = (akdbg_kallsyms_lookup_name_t)akdbg_find_kallsyms_lookup_name();
	if (!lookup) {
		pr_err("akdbg: cannot resolve kallsyms_lookup_name\n");
		return -ENOENT;
	}
	lookup_symbol = lookup;
	get_hardware_slots = (int (*)(int))lookup("hw_breakpoint_slots");
	preserve_user_simd = (void (*)(void))lookup("fpsimd_preserve_current_state");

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
	/* get_unused_fd_flags is a GKI-exported symbol (T), CFI-safe. */
	do_get_unused_fd = (akdbg_get_unused_fd_t)lookup("get_unused_fd_flags");
	/* filp_open/close and kernel_read/write are also GKI-restricted. */
	do_filp_open_sym  = (akdbg_filp_open_t)lookup("filp_open");
	do_filp_close_sym = (akdbg_filp_close_t)lookup("filp_close");
	do_kernel_read    = (akdbg_kernel_read_t)lookup("kernel_read");
	do_kernel_write   = (akdbg_kernel_write_t)lookup("kernel_write");
	do_shmem_file_setup = (akdbg_shmem_file_setup_t)lookup("shmem_file_setup");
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

bool akdbg_simd_available(void)
{
	return preserve_user_simd != NULL;
}

void __nocfi akdbg_preserve_user_simd(void)
{
	if (preserve_user_simd)
		preserve_user_simd();
}

struct tracepoint *__nocfi akdbg_tracepoint_lookup(const char *name)
{
	char symbol[96];

	if (!lookup_symbol || !name ||
	    scnprintf(symbol, sizeof(symbol), "__tracepoint_%s", name) >=
							 sizeof(symbol))
		return NULL;
	return (struct tracepoint *)lookup_symbol(symbol);
}

int __nocfi akdbg_tracepoint_register(struct tracepoint *tracepoint, void *probe,
			      void *data)
{
	if (!register_tracepoint_probe || !tracepoint || !probe)
		return -ENOSYS;
	return register_tracepoint_probe(tracepoint, probe, data);
}

int __nocfi akdbg_tracepoint_unregister(struct tracepoint *tracepoint, void *probe,
				void *data)
{
	if (!unregister_tracepoint_probe || !tracepoint || !probe)
		return -ENOSYS;
	return unregister_tracepoint_probe(tracepoint, probe, data);
}

struct perf_event *__nocfi akdbg_register_task_breakpoint(
	struct perf_event_attr *attr, perf_overflow_handler_t handler,
	void *context, struct task_struct *task)
{
	if (!register_task_bp)
		return ERR_PTR(-ENOSYS);
	return register_task_bp(attr, handler, context, task);
}

void __nocfi akdbg_unregister_task_breakpoint(struct perf_event *event)
{
	if (unregister_task_bp)
		unregister_task_bp(event);
}

void __nocfi akdbg_perf_event_disable_local(struct perf_event *event)
{
	if (disable_event_local)
		disable_event_local(event);
}

void __nocfi akdbg_perf_event_enable(struct perf_event *event)
{
	if (enable_event)
		enable_event(event);
}

int __nocfi akdbg_task_work_add(struct task_struct *task, struct callback_head *work,
			enum task_work_notify_mode mode)
{
	return add_task_work ? add_task_work(task, work, mode) : -ENOSYS;
}

void __nocfi akdbg_user_enable_single_step(struct task_struct *task)
{
	if (enable_user_step)
		enable_user_step(task);
}

void __nocfi akdbg_user_disable_single_step(struct task_struct *task)
{
	if (disable_user_step)
		disable_user_step(task);
}

void __nocfi akdbg_register_user_step_hook(struct step_hook *hook)
{
	if (register_step_hook)
		register_step_hook(hook);
}

void __nocfi akdbg_unregister_user_step_hook(struct step_hook *hook)
{
	if (unregister_step_hook)
		unregister_step_hook(hook);
}

int __nocfi akdbg_alloc_fd(unsigned int start, unsigned int end, unsigned int flags)
{
	(void)start; (void)end;
	if (!do_get_unused_fd)
		return -ENOSYS;
	return do_get_unused_fd(flags);
}

struct file *__nocfi akdbg_filp_open(const char *path, int flags, umode_t mode)
{
	if (!do_filp_open_sym)
		return ERR_PTR(-ENOSYS);
	return do_filp_open_sym(path, flags, mode);
}

int __nocfi akdbg_filp_close(struct file *filp)
{
	if (!do_filp_close_sym)
		return -ENOSYS;
	return do_filp_close_sym(filp, NULL);
}

ssize_t __nocfi akdbg_kernel_read(struct file *file, void *buf, size_t count,
			   loff_t *pos)
{
	if (!do_kernel_read)
		return -ENOSYS;
	return do_kernel_read(file, buf, count, pos);
}

ssize_t __nocfi akdbg_kernel_write(struct file *file, const void *buf, size_t count,
			    loff_t *pos)
{
	if (!do_kernel_write)
		return -ENOSYS;
	return do_kernel_write(file, buf, count, pos);
}

struct file *__nocfi akdbg_shmem_file_setup(const char *name, loff_t size,
				     unsigned long flags)
{
	if (!do_shmem_file_setup)
		return ERR_PTR(-ENOSYS);
	return do_shmem_file_setup(name, size, flags);
}

#if defined(__clang__) && defined(__aarch64__)
#pragma clang attribute pop
#endif

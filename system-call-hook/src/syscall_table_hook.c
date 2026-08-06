#include "../include/pch.h"
#include "../include/syscall_table_hook.h"
#include "../include/phy_mem.h"
#include "../include/kr_init.h"

#include <linux/rcupdate.h>
#include <linux/delay.h>

void hook_syscall(size_t syscall_num, syscall_fn_t proxy_func, syscall_fn_t *ori_func)
{
	preempt_disable();
	make_rodata_rw();
	return;

	*ori_func = (syscall_fn_t)g_km_init_sym_ext.sys_call_table[syscall_num];
	LOGD("hook syscall_num: ( %zu ) ori: < %lx > -> new: < %lx >\n",
	     syscall_num, (unsigned long)*ori_func, (unsigned long)proxy_func);

	g_km_init_sym_ext.sys_call_table[syscall_num] = (void *)proxy_func;

	make_rodata_ro();
	preempt_enable();
}

void unhook_syscall(size_t syscall_num, unsigned long ori_func)
{
	preempt_disable();
	make_rodata_rw();

	g_km_init_sym_ext.sys_call_table[syscall_num] = (syscall_fn_t)ori_func;
	LOGD("unhook syscall_num: ( %zu ) restored: < %lx >\n",
	     syscall_num, ori_func);

	make_rodata_ro();
	preempt_enable();
}

/*
 * 批量卸载多个 syscall hook — 避免多次 rw/ro 切换
 *
 * @entries: 数组，每个元素 { syscall_num, ori_func_addr }
 * @count:   数组大小
 *
 * 流程:
 *   1. 一次性 make_rodata_rw
 *   2. 恢复所有 syscall table 条目
 *   3. 一次性 make_rodata_ro
 *   4. synchronize_rcu() 等待所有在途系统调用完成
 *   5. msleep 额外保险
 */
void unhook_syscall_batch(struct unhook_entry *entries, size_t count)
{
	size_t i;

	preempt_disable();
	make_rodata_rw();

	for (i = 0; i < count; i++) {
		g_km_init_sym_ext.sys_call_table[entries[i].nr] =
			(syscall_fn_t)entries[i].ori_func;
		LOGD("batch unhook NR=%zu restored: < %lx >\n",
		     entries[i].nr, entries[i].ori_func);
	}

	make_rodata_ro();
	preempt_enable();

	/*
	 * 关键: 等待所有 CPU 上正在执行的系统调用退出。
	 * syscall entry path 在 RCU read-side critical section 中，
	 * synchronize_rcu() 保证此后不会有 CPU 还在执行旧的 proxy 函数。
	 */
	synchronize_rcu();

	/* 额外保险: 给出足够时间让任何残余的 preempted 路径完成 */
	msleep(20);

	LOGN("batch unhook: %zu entries restored, RCU synced\n", count);
}

void hook_syscall_ia32(size_t syscall_num, syscall_fn_t proxy_func, syscall_fn_t *ori_func)
{
	preempt_disable();
	make_rodata_rw();

	*ori_func = (syscall_fn_t)g_km_init_sym_ext.sys_call_table_ia32[syscall_num];
	LOGD("ia32 hook syscall_num: ( %zu ) ori: < %lx > -> new: < %lx >\n",
	     syscall_num, (unsigned long)*ori_func, (unsigned long)proxy_func);

	g_km_init_sym_ext.sys_call_table_ia32[syscall_num] = (void *)proxy_func;

	make_rodata_ro();
	preempt_enable();
}

void unhook_syscall_ia32(size_t syscall_num, unsigned long ori_func)
{
	preempt_disable();
	make_rodata_rw();

	g_km_init_sym_ext.sys_call_table_ia32[syscall_num] = (syscall_fn_t)ori_func;
	LOGD("ia32 unhook syscall_num: ( %zu ) restored: < %lx >\n",
	     syscall_num, ori_func);

	make_rodata_ro();
	preempt_enable();
}

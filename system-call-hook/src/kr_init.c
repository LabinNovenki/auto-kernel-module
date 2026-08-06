#include "../include/pch.h"
#include "../include/kr_init.h"

km_init_sym_ext g_km_init_sym_ext;
pfn_kallsyms_lookup_name g_kallsyms_lookup_name;
static struct kprobe kp = {.symbol_name = "kallsyms_lookup_name"};
unsigned long get_pfn_kallsyms_lookup_name(void)
{
	LOGN("[kprobe] registering kprobe for kallsyms_lookup_name...\n");
	if (register_kprobe(&kp)) {
    LOGE("register kprobe failed\n");
    return 0;
	}
	LOGN("[kprobe] register_kprobe OK, kp.addr=%lx\n", (unsigned long)kp.addr);
	if (!kp.addr) {
		LOGE("null kallsyms_lookup_name\n");
		return 0;
	}
	unregister_kprobe(&kp);
	LOGN("[kprobe] unregister_kprobe done, addr=%lx\n", (unsigned long)kp.addr);

	return (unsigned long)kp.addr;
}

int initialize_syms(void)
{
	pfn_kallsyms_lookup_name kallsyms_lookup_name_;

	LOGN("[syms] getting kallsyms_lookup_name...\n");
	kallsyms_lookup_name_ = (pfn_kallsyms_lookup_name)get_pfn_kallsyms_lookup_name();
	if (!kallsyms_lookup_name_)
	{
		LOGE("[-] kallsyms_lookup_name_get failed\n");
		return 0;
	}
	g_kallsyms_lookup_name = kallsyms_lookup_name_;
	LOGN("[syms] kallsyms_lookup_name_ = %lx\n", (unsigned long)kallsyms_lookup_name_);

	LOGN("[syms] about to call kallsyms_lookup_name_ via function pointer (CFI critical point)...\n");

	LOGN("[syms] looking up init_mm...\n");
	g_km_init_sym_ext.k_init_mm = (struct mm_struct*)kallsyms_lookup_name_("init_mm");
	if (!g_km_init_sym_ext.k_init_mm)
	{
		LOGE("[-] init_mm get failed\n");
		return 0;
	}
	LOGN("[syms] init_mm = %lx\n", (unsigned long)g_km_init_sym_ext.k_init_mm);

	LOGN("[syms] looking up sys_call_table...\n");
	g_km_init_sym_ext.sys_call_table = (syscall_fn_t*)kallsyms_lookup_name_("sys_call_table");
	if (!g_km_init_sym_ext.sys_call_table)
	{
		LOGE("[-] sys_call_table get failed\n");
		return 0;
	}
	LOGN("[syms] sys_call_table = %lx\n", (unsigned long)g_km_init_sym_ext.sys_call_table);

	LOGN("[syms] looking up compat_sys_call_table...\n");
	g_km_init_sym_ext.sys_call_table_ia32 = (syscall_fn_t*)kallsyms_lookup_name_("compat_sys_call_table");
	if (!g_km_init_sym_ext.sys_call_table_ia32)
	{
		LOGE("[-] sys_call_table_ia32 get failed\n");
		return 0;
	}
	LOGN("[syms] compat_sys_call_table = %lx\n", (unsigned long)g_km_init_sym_ext.sys_call_table_ia32);

	g_km_init_sym_ext.start_rodata = (unsigned long)kallsyms_lookup_name_("__start_rodata");
	if (!g_km_init_sym_ext.start_rodata)
	{
		LOGE("[-] start_rodata get failed\n");
		return 0;
	}

	g_km_init_sym_ext.sinittext = (unsigned long)kallsyms_lookup_name_("_sinittext");
	if (!g_km_init_sym_ext.sinittext)
	{
		LOGE("[-] _sinittext get failed\n");
		return 0;
	}

	g_km_init_sym_ext.create_pgd_mapping = (pfn_create_pgd_mapping)kallsyms_lookup_name_("create_pgd_mapping");
	if (!g_km_init_sym_ext.create_pgd_mapping) {
		LOGE("[-] create_pgd_mapping not found\n");
		return 0;
	}


	g_km_init_sym_ext.proc_create = (pfn_proc_create)kallsyms_lookup_name_("proc_create");
	if (!g_km_init_sym_ext.proc_create) {
		LOGE("[-] proc_create not found\n");
		return 0;
	}

	g_km_init_sym_ext.proc_remove = (pfn_proc_remove)kallsyms_lookup_name_("proc_remove");
	if (!g_km_init_sym_ext.proc_remove) {
		LOGE("[-] proc_remove not found\n");
		return 0;
	}

	g_km_init_sym_ext.hook_debug_fault_code = (pfn_hook_debug_fault_code)kallsyms_lookup_name_("hook_debug_fault_code");
	if (!g_km_init_sym_ext.hook_debug_fault_code) {
		LOGE("[-] hook_debug_fault_code not found\n");
		return 0;
	}

	g_km_init_sym_ext.apply_to_page_range = (pfn_apply_to_page_range)kallsyms_lookup_name_("apply_to_page_range");
	if (!g_km_init_sym_ext.apply_to_page_range) {
		LOGE("[-] apply_to_page_range not found\n");
		return 0;
	}

	g_km_init_sym_ext.sync_icache_dcache = (pfn_sync_icache_dcache)kallsyms_lookup_name_("__sync_icache_dcache");
	if (!g_km_init_sym_ext.sync_icache_dcache) {
		LOGE("[-] sync_icache_dcache not found\n");
		return 0;
	}

	g_km_init_sym_ext.module_alloc = (pfn_module_alloc)kallsyms_lookup_name_("module_alloc");
	if (!g_km_init_sym_ext.module_alloc) {
		LOGE("[-] module_alloc not found\n");
		return 0;
	}

	g_km_init_sym_ext.proc_mem_operations = (struct file_operations*)kallsyms_lookup_name_("proc_mem_operations");
	if (!g_km_init_sym_ext.proc_mem_operations) {
		LOGE("[-] proc_mem_operations not found\n");
		return 0;
	}

	g_km_init_sym_ext.proc_pid_maps_op = (struct seq_operations*)kallsyms_lookup_name_("proc_pid_maps_op");
	if (!g_km_init_sym_ext.proc_pid_maps_op) {
		LOGE("[-] proc_pid_maps_op not found\n");
		return 0;
	}

	g_km_init_sym_ext.k_empty_zero_page = kallsyms_lookup_name_("empty_zero_page");
	if (!g_km_init_sym_ext.k_empty_zero_page) {
		LOGE("[-] empty_zero_page not found\n");
		return 0;
	}

	/* filp_open / kernel_write — 日志写文件用，非致命 */
	g_km_init_sym_ext.filp_open = (pfn_filp_open)kallsyms_lookup_name_("filp_open");
	if (!g_km_init_sym_ext.filp_open)
		LOGW("[-] filp_open not found, log-to-file disabled\n");

	g_km_init_sym_ext.kernel_write = (pfn_kernel_write)kallsyms_lookup_name_("kernel_write");
	if (!g_km_init_sym_ext.kernel_write)
		LOGW("[-] kernel_write not found, log-to-file disabled\n");

	g_km_init_sym_ext.kernel_read = (pfn_kernel_read)kallsyms_lookup_name_("kernel_read");
	if (!g_km_init_sym_ext.kernel_read)
		LOGW("[-] kernel_read not found, file read disabled\n");

	/* do_mkdirat / getname_kernel / putname — 内核态创建目录, 非致命 */
	g_km_init_sym_ext.do_mkdirat = (pfn_do_mkdirat)kallsyms_lookup_name_("do_mkdirat");
	if (!g_km_init_sym_ext.do_mkdirat)
		LOGW("[-] do_mkdirat not found, auto mkdir disabled\n");

	g_km_init_sym_ext.getname_kernel = (pfn_getname_kernel)kallsyms_lookup_name_("getname_kernel");
	if (!g_km_init_sym_ext.getname_kernel)
		LOGW("[-] getname_kernel not found, auto mkdir disabled\n");

	g_km_init_sym_ext.putname = (pfn_putname)kallsyms_lookup_name_("putname");
	if (!g_km_init_sym_ext.putname)
		LOGW("[-] putname not found, auto mkdir disabled\n");

	LOGN("[+] all symbols found success\n");
	return 1;
}

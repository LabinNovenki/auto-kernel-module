#ifndef KR_INIT_H
#define KR_INIT_H

typedef void (*pfn_create_pgd_mapping)(struct mm_struct *mm, phys_addr_t phys,
	unsigned long virt, phys_addr_t size,
	pgprot_t prot, bool page_mappings_only);

typedef unsigned long (*pfn_kallsyms_lookup_name)(char* symbol_name);

typedef struct proc_dir_entry* (*pfn_proc_create)(const char* name, umode_t mode,
	struct proc_dir_entry* parent,
	const struct file_operations* proc_fops);

typedef void (*pfn_proc_remove)(struct proc_dir_entry* parent);

typedef void (*pfn_hook_debug_fault_code)(int nr,
	int (*fn)(unsigned long, unsigned int, struct pt_regs*),
	int sig, int code, const char* name);

typedef long (*pfn_apply_to_page_range)(
	struct mm_struct* mm,
	unsigned long addr, unsigned long size,
	pte_fn_t fn, void* data);

typedef void (*pfn_flush_tlb_kernel_range)(unsigned long start, unsigned long end);

typedef void (*pfn_sync_icache_dcache)(pte_t target_pte);

typedef void* (*pfn_module_alloc)(long size);

typedef long (*pfn_test_stub)(void);

typedef struct file *(*pfn_filp_open)(const char *, int, umode_t);
typedef ssize_t (*pfn_kernel_write)(struct file *, const void *, size_t, loff_t *);
typedef ssize_t (*pfn_kernel_read)(struct file *, void *, size_t, loff_t *);
/* long do_mkdirat(int dfd, struct filename *name, umode_t mode) — 内核内部 */
typedef long (*pfn_do_mkdirat)(int, struct filename *, umode_t);
/* struct filename *getname_kernel(const char *) — 内核内部 */
typedef struct filename *(*pfn_getname_kernel)(const char *);
/* void putname(struct filename *) — 内核内部 */
typedef void (*pfn_putname)(struct filename *);

typedef struct _km_init_sym_ext
{
	size_t start_rodata;
	size_t sinittext;
	struct mm_struct* k_init_mm;
	syscall_fn_t* sys_call_table;
	syscall_fn_t* sys_call_table_ia32;
	pfn_create_pgd_mapping create_pgd_mapping;
	pfn_proc_create proc_create;
	pfn_proc_remove proc_remove;
 	pfn_hook_debug_fault_code hook_debug_fault_code;
	pfn_apply_to_page_range apply_to_page_range;
 	pfn_flush_tlb_kernel_range flush_tlb_kernel_range;
	pfn_sync_icache_dcache sync_icache_dcache;
 	pfn_module_alloc module_alloc;
 	struct file_operations* proc_mem_operations;
	struct seq_operations* proc_pid_maps_op;
	unsigned long k_empty_zero_page;
	pfn_filp_open filp_open;
	pfn_kernel_write kernel_write;
	pfn_kernel_read kernel_read;
	pfn_do_mkdirat do_mkdirat;
	pfn_getname_kernel getname_kernel;
	pfn_putname putname;

}km_init_sym_ext, * pkm_init_sym_ext;

int initialize_syms(void);

extern km_init_sym_ext g_km_init_sym_ext;
extern pfn_kallsyms_lookup_name g_kallsyms_lookup_name;
extern uint64_t * xvmemmap;
#endif  //KR_INIT_H

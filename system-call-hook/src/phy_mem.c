#include "../include/pch.h"
#include "../include/phy_mem.h"
#include "../include/kr_init.h"

unsigned long size_inside_page(unsigned long start, unsigned long size)
{
	unsigned long sz;

	sz = PAGE_SIZE - (start & (PAGE_SIZE - 1));

	return min(sz, size);
}

int __valid_phys_addr_range(size_t addr, size_t count)
{
	return addr + count <= __pa(high_memory);
}

unsigned long vaddr2paddr(struct pid* proc_pid_struct, unsigned long vaddr, pte_t* opte)
{
	pgd_t* pgd;
	p4d_t* p4d;
	pud_t* pud;
	pmd_t* pmd;
	pte_t* pte;

	unsigned long paddr = 0;
	unsigned long page_addr = 0;
	unsigned long page_offset = 0;
	struct mm_struct* mm;

	struct task_struct* task = pid_task(proc_pid_struct, PIDTYPE_PID);
	if (task == NULL)
	{
		LOGW("get task failed\n");
		return 0;
	}
		
	mm = get_task_mm(task);
	if (mm == NULL)
	{
		LOGW("get mm failed\n");
		return 0;
	}

	pgd = pgd_offset(mm, vaddr);
	if (pgd_none(*pgd)) {
		LOGD("not mapped in pgd\n");
		return 0;
	}


	p4d = p4d_offset(
		pgd,
		vaddr);
	if (p4d_none(*p4d)) {
		LOGD("not mapped in p4d\n");
		return 0;
	}

	pud = pud_offset(p4d, vaddr);
	if (pud_none(*pud)) {


		LOGD("not mapped in pud %lx\n", vaddr);
		return 0;
	}

	pmd = pmd_offset(pud, vaddr);
	if (pmd_huge(*pmd))
	{
		LOGD("pmd is huge\n");
	}
	if (pmd_none(*pmd)) {
		LOGD("not mapped in pmd\n");
		return 0;
	}
	pte = pte_offset_map(
		pmd,
		vaddr);
	if(opte != NULL)
		*opte = *pte;

	if (pte_none(*pte)) {
		LOGD("not mapped in pte\n");
		return 0;
	}


	page_addr = pte_val(*pte) & PAGE_MASK & 0xffffffffff;

	page_offset = vaddr & ~PAGE_MASK;

	paddr = page_addr | page_offset;

	return paddr;
}

unsigned long kvaddr2paddr(unsigned long vaddr)
{
	pgd_t* pgd;
	p4d_t* p4d;
	pud_t* pud;
	pmd_t* pmd;
	pte_t* pte;

	unsigned long paddr = 0;
	unsigned long page_addr = 0;
	unsigned long page_offset = 0;

	pgd = pgd_offset(g_km_init_sym_ext.k_init_mm, vaddr);
	if (pgd_none(*pgd)) 
	{
		LOGD("not mapped in pgd\n");
		return 0;
	}


	p4d = p4d_offset(
		pgd,
		vaddr);
	if (p4d_none(*p4d)) 
	{
		LOGD("not mapped in p4d\n");
		return 0;
	}

	pud = pud_offset(p4d, vaddr);
	if (pud_none(*pud)) 
	{
		LOGD("not mapped in pud\n");
		return 0;
	}

	pmd = pmd_offset(pud, vaddr);
	if (!pmd_none(*pmd) && (pmd_val(*pmd) & (1 | 0x80)) != 1)
	{
		LOGD("pmd is huge\n");
		page_addr = pmd_val(*pmd) & PAGE_MASK & 0xffffffffff;
		page_offset = vaddr & ~PAGE_MASK;
		paddr = page_addr | page_offset;
		return paddr;
	}

	if (pmd_none(*pmd)) 
	{
		LOGD("not mapped in pmd\n");
		return 0;
	}
	pte = pte_offset_map(
		pmd,
		vaddr);

	if (pte_none(*pte)) 
	{
		LOGD("not mapped in pte\n");
		return 0;
	}
	page_addr = pte_val(*pte) & PAGE_MASK & 0xffffffffff;
	page_offset = vaddr & ~PAGE_MASK;
	paddr = page_addr | page_offset;
	return paddr;
}

void make_rodata_rw(void)
{
	unsigned long start = g_km_init_sym_ext.start_rodata;
	unsigned long end   = g_km_init_sym_ext.sinittext;
	unsigned long size  = end - start;

	if (!start || !end || end <= start) {
		LOGE("make_rodata_rw: bad range start=%lx end=%lx\n", start, end);
		return;
	}
	if (!g_km_init_sym_ext.create_pgd_mapping || !g_km_init_sym_ext.k_init_mm) {
		LOGE("make_rodata_rw: create_pgd_mapping or k_init_mm is NULL\n");
		return;
	}

	LOGD("make_rodata_rw: start=%lx end=%lx size=%lx\n", start, end, size);

	g_km_init_sym_ext.create_pgd_mapping(
		g_km_init_sym_ext.k_init_mm,
		__pa_symbol(start),
		start, size,
		PAGE_KERNEL, true);

	/* flush the TLBs after updating live kernel mappings */
	/* 注意: flush_tlb_kernel_range(start, end) — 第二个参数是 end 地址，不是 size */
	flush_tlb_kernel_range(start, end);
}

void make_rodata_ro(void)
{
	unsigned long start = g_km_init_sym_ext.start_rodata;
	unsigned long end   = g_km_init_sym_ext.sinittext;
	unsigned long size  = end - start;

	if (!start || !end || end <= start) {
		LOGE("make_rodata_ro: bad range start=%lx end=%lx\n", start, end);
		return;
	}
	if (!g_km_init_sym_ext.create_pgd_mapping || !g_km_init_sym_ext.k_init_mm) {
		LOGE("make_rodata_ro: create_pgd_mapping or k_init_mm is NULL\n");
		return;
	}

	g_km_init_sym_ext.create_pgd_mapping(
		g_km_init_sym_ext.k_init_mm,
		__pa_symbol(start),
		start, size,
		PAGE_KERNEL_RO, true);

	/* flush the TLBs after updating live kernel mappings */
	flush_tlb_kernel_range(start, end);
}

bool read_physical_address(phys_addr_t pa, void* buffer, size_t size) {
    void* mapped;

    if (!pfn_valid(__phys_to_pfn(pa))) {
        return false;
    }
    if (!__valid_phys_addr_range(pa, size)) {
        return false;
    }
    mapped = ioremap_cache(pa, size);
    if (!mapped) {
        return false;
    }
    if(copy_to_user(buffer, mapped, size)) {
        iounmap(mapped);
        return false;
    }
    iounmap(mapped);
    return true;
}

bool read_process_memory(
    pid_t pid, 
    uintptr_t addr, 
    void* buffer, 
    size_t size) {
    
    struct pid* pid_struct;
    phys_addr_t pa;

    pid_struct = find_get_pid(pid);
    if (!pid_struct) {
        return false;
    }
	pa = (phys_addr_t)vaddr2paddr(pid_struct, addr, NULL);

    if (!pa) {
        return false;
    }

    return read_physical_address(pa, buffer, size);
}

bool write_physical_address(phys_addr_t pa, void* buffer, size_t size) {
    void* mapped;

    if (!pfn_valid(__phys_to_pfn(pa))) {
        return false;
    }
    if (!__valid_phys_addr_range(pa, size)) {
        return false;
    }
    mapped = ioremap_cache(pa, size);
    if (!mapped) {
        return false;
    }
    if(copy_from_user(mapped, buffer, size)) {
        iounmap(mapped);
        return false;
    }
    iounmap(mapped);
    return true;
}

bool write_process_memory(
    pid_t pid, 
    uintptr_t addr, 
    void* buffer, 
    size_t size) {
    
    struct pid* pid_struct;
    phys_addr_t pa;

    pid_struct = find_get_pid(pid);
    if (!pid_struct) {
        return false;
    }
   
    pa = (phys_addr_t)vaddr2paddr(pid_struct, addr, NULL);
    if (!pa) {
        return false;
    }
    return write_physical_address(pa,buffer,size);
}

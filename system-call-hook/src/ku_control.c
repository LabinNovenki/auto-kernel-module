#include "../include/pch.h"
#include "../include/ku_control.h"
#include "../include/kprobe_hook.h"
#include "../include/syscall_hooks.h"
#include "../include/phy_mem.h"
#include "../include/kr_init.h"
#include "../include/kr_utils.h"
#include <linux/module.h>
#include <linux/vmalloc.h>
#include <linux/uaccess.h>
#include <asm/memory.h>
#include <linux/mm_types.h>
#include <asm/pgtable-prot.h>
#include <asm/pgtable.h>
#include <linux/mm.h>
#include <asm/cacheflush.h>

/* kprobe hook for the control syscall (NR 244) */
static struct kprobe_hook_entry ctrl_kp_entry;
void print_process_page_table_2(struct mm_struct *mm, struct mm_struct *mm2);
uint64_t vtp(struct mm_struct *mm, uint64_t addr, uint64_t * p_pfn, uint64_t * p_phys_addr, uint64_t * p_page_off);
uint64_t vtp_flush(struct mm_struct *mm, uint64_t addr);
__u64 xpage_level = 0;
__u64 xlinear_voffset = 0;

// #define barrier() asm volatile("" ::: "memory"); memory_barrier();
#define bits32(n, high, low) ((uint32_t)((n) << (31u - (high))) >> (31u - (high) + (low)))
#define sign64_extend(n, len) (((uint64_t)((n) << (63u - (len - 1))) >> 63u) ? ((n) | (0xFFFFFFFFFFFFFFFF << (len))) : n)

static int __maybe_unused scan_vmalloc_init(void)
{
    unsigned long start = MODULES_VADDR;
    unsigned long end = MODULES_END;
    unsigned long addr;
	void *p;

	LOGD("VMALLOC_START:%lx VMALLOC_END:%lx\n", start, end);

    for (addr = start; addr < end; addr += 0x1000) { // 按页扫描
        p = (void *)addr;
        // 这里可以检查ELF头、特征字符串等
		if (*(__u32 *)p == 0x464c457f) { // ELF头
			LOGD("Found ELF header at: 0x%lx\n", addr);
		}
    }
    return 0;
}

struct mm_struct* get_mm_by_pid(uint64_t pid)
{
	struct task_struct *task;
	struct mm_struct *mm;
	__u64 *pte_desc; // pte_flag的位置
	struct pid *pid_struct;

    pid_struct = find_get_pid(pid);
    if (unlikely(!pid_struct)) {
		LOGD("[-] pid_struct is null.pid:%llu\n", pid);
        return NULL;
    }

	task = get_pid_task(pid_struct, PIDTYPE_PID);
    LOGD("task = %lx\n", (unsigned long)task);
	if (unlikely(!task)) {
		LOGD("[-] task is null.pid:%llu\n", pid);
        return NULL;
    }

	mm = get_task_mm(task);
    if (unlikely(!mm)) {
		LOGD("[-] mm is null.pid:%llu\n", pid);
        return NULL;
    }

    LOGD("pid = %llu mm = %lx\n", pid, (unsigned long)mm);

	return mm;
}

void print_pte_info(struct mm_struct *mm, unsigned long addr)
{
    pgd_t *pgd;
    pud_t *pud;
    pmd_t *pmd;
	p4d_t *p4d;
    pte_t *pte;

    if (!mm) {
        LOGW("mm_struct is NULL.\n");
        return;
    }

    pgd = pgd_offset(mm, addr);
    if (pgd_none(*pgd) || pgd_bad(*pgd)) {
        LOGD("No pgd entry for addr 0x%lx\n", addr);
        return;
    }
	
	p4d = p4d_offset(pgd, addr);
	if (p4d_none(*p4d) || p4d_bad(*p4d)) {
        LOGD("No p4d entry for addr 0x%lx\n", addr);
        return;
    }

    pud = pud_offset(p4d, addr);
    if (pud_none(*pud) || pud_bad(*pud)) {
        LOGD("No pud entry for addr 0x%lx\n", addr);
        return;
    }

    pmd = pmd_offset(pud, addr);
    if (pmd_none(*pmd) || pmd_bad(*pmd)) {
        LOGD("No pmd entry for addr 0x%lx\n", addr);
        return;
    }

    if (pmd_huge(*pmd)) {
        LOGD("PMD is large page. pmd val: 0x%llx\n", (unsigned long long)pmd_val(*pmd));
        return;
    }

    pte = pte_offset_map(pmd, addr);
    if (!pte) {
        LOGD("No pte entry for addr 0x%lx\n", addr);
        return;
    }

	if(pte_present(*pte))
	{
		unsigned long pfn = pte_pfn(*pte);
        unsigned long phys_addr = (pfn << PAGE_SHIFT);
		uint64_t kva = (uint64_t)phys_to_virt(phys_addr);
		LOGD("PTE for addr=0x%lx : 0x%llx phys_addr=0x%lx kva=0x%llx\n", addr, (unsigned long long)pte_val(*pte), phys_addr, kva);
	}

    pte_unmap(pte);
}

/*
 * kprobe pre_handler for control syscall (NR 244)
 *
 * 当用户态调用 syscall(244, ...) 时，该 kprobe 会在内核处理
 * __arm64_sys_ni_syscall 之前被触发。我们在此检查参数，
 * 如果是我们的控制命令 (0xDEAD0000 | cmd) 就执行操作。
 *
 * 注意: kprobe 是观察者模式，原始函数仍然会执行 (ni_syscall 返回 -ENOSYS)，
 * 用户态通过返回值知道 syscall 不存在，但我们的操作已经在 pre_handler 中完成了。
 */
static int kp_pre_ctrl_syscall(struct kprobe *p, struct pt_regs *kp_regs)
{
	struct pt_regs *regs = (struct pt_regs *)kp_regs->regs[0];
	uint64_t prog_id;
	uint64_t pid1;
	uint64_t pid2;
	uint64_t addr;
	uint64_t kaddr;
	uint64_t vaddr;
	uint64_t phys_addr;
	uint64_t pfn;
	uint64_t page_off;
	uint64_t u64value = 0xffffffff;
	uint64_t out_buf;
	uint64_t size;
	struct page *pages[1];

	struct mm_struct *mm1, *mm2;

	if (!regs)
		return 0;

	prog_id = regs->regs[0];
	LOGD("prog_id %x\n", (unsigned int)prog_id);

	if ((prog_id & 0xFFFF0000) != 0xDEAD0000)
		return 0;

	prog_id &= 0xFFFF;

	switch(prog_id)
	{
		case 104: // 遍历页表，打印pte属性
			pid1 = regs->regs[1];
			pid2 = regs->regs[2];
			mm1 = get_mm_by_pid(pid1);
			if (!mm1)
				return 0;
			mm2 = get_mm_by_pid(pid2);
			if (!mm2)
				return 0;
			print_process_page_table_2(mm1, mm2);
			break;
		case 105: // 打印某个特定地址的页表
			pid1 = regs->regs[1];
			addr = regs->regs[2];
			mm1 = get_mm_by_pid(pid1);
			if (!mm1)
				return 0;
			print_pte_info(mm1, addr);
			break;

		case 106: // flush 缓存
			pid1 = regs->regs[1];
			addr = regs->regs[2];
			mm1 = get_mm_by_pid(pid1);
			if (!mm1)
				return 0;
			kaddr = vtp_flush(mm1, addr);
			LOGD("kaddr:%lx *kaddr:%x\n", (unsigned long)kaddr, *(uint32_t*)kaddr);
			break;
		case 107: // vmap重映射无缓存读
			pid1 = regs->regs[1];
			addr = regs->regs[2];
			out_buf = regs->regs[3];
			size = regs->regs[4];
			mm1 = get_mm_by_pid(pid1);
			if (!mm1)
				return 0;
			kaddr = vtp(mm1, addr, &pfn, &phys_addr, &page_off);
			LOGD("addr:%llx size:%llu\n", addr, size);
			if(addr < 0x10000)
				return 0;
			pages[0] = pfn_to_page(pfn);
			if (!pages[0])
				return 0;

			vaddr = (uint64_t)vmap(pages, 1, VM_MAP, __pgprot(PROT_NORMAL_NC));
			if(!vaddr) {
				LOGE("vmap failed!\n");
				return 0;
			}
			u64value = *(uint64_t*)(vaddr | page_off);
			LOGD("u64value:%llx\n", u64value);


			if (out_buf > 0x10000 && page_off + size < PAGE_SIZE)
			{
				const void * addr_to_copy = (void*)(vaddr | page_off);
				unsigned long ret = copy_to_user((void *)out_buf, addr_to_copy, size);
			}

			LOGD("PROT_NORMAL_NC:%llx VM_MAP:%x vaddr:%llx page_off:%llx size:%llu pgprot_val:%llx\n", (unsigned long long)PROT_NORMAL_NC, VM_MAP, vaddr, page_off, size, (unsigned long long)pgprot_val(__pgprot(PROT_NORMAL_NC)));
			vunmap((void*)vaddr);
			
			break;

		case 108: // vmap重映射有缓存读
			pid1 = regs->regs[1];
			addr = regs->regs[2];
			out_buf = regs->regs[3];
			mm1 = get_mm_by_pid(pid1);
			if (!mm1)
				return 0;
			kaddr = vtp(mm1, addr, &pfn, &phys_addr, &page_off);
			pages[0] = pfn_to_page(pfn);
			vaddr = (uint64_t)vmap(pages, 1, VM_MAP, __pgprot(PROT_NORMAL));
			if(!vaddr) {
				LOGE("vmap failed!\n");
				return 0;
			}
			u64value = *(uint64_t*)(vaddr | page_off);

			if (out_buf > 0x1000)
			{
				const void * addr_to_copy = (void*)(vaddr | page_off);
				unsigned long ret = copy_to_user((void *)out_buf, addr_to_copy, 8);
				LOGD("ret:%lx\n", ret);
			}

			LOGD("PROT_NORMAL:%llx VM_MAP:%x vaddr:%llx page_off:%llx u64value:%llx\n", (unsigned long long)PROT_NORMAL, VM_MAP, vaddr, page_off, u64value);
			vunmap((void*)vaddr);
			
			break;

		default:
			LOGD("[-] Unknown prog id:%llu\n", prog_id);
			return 0;
	}

	return 0;
}

long kv_control(struct pt_regs* regs)
{
	
	long status = 0;
	unsigned long package_addr = regs->user_regs.regs[0];
	unsigned long key = regs->user_regs.regs[1];
	
	ku_control_package safe_data = { 0 };

	if (key != 0x996007)
	{
		LOGW("permission denied\n");
		return -1;
	}

	if (copy_from_user(&safe_data, (void*)package_addr, sizeof(ku_control_package)))
	{
		LOGE("bad args\n");
		return -2;
	}
	if (safe_data.unique != HANDLE_UNIQUE)
	{
		LOGE("bad args\n");
		return -3;
	}

	switch (safe_data.type)
	{
		DO_REQUEST(read, request_read);
		DO_REQUEST(write, request_write);
		DO_REQUEST(query, request_query);
		DO_REQUEST(attach, request_attach);
		DO_REQUEST(detach, request_detach);
	default:
	{
		LOGW("safe_data bad type\n");
		break;
	}
	}

	return status;
}

static struct page * __maybe_unused my_virt_to_page(struct mm_struct *mm, uint64_t va)
{
    const uint64_t linear_voffset = xlinear_voffset;
    const uint64_t pxd_bits = PAGE_SHIFT - 3;
    const uint64_t pxd_ptrs = 1u << pxd_bits;

    uint64_t pxd_desc;
    uint64_t pxd_va;
    uint64_t pxd_pa;
    uint64_t block_lv;
    int64_t lv;
    uint64_t pxd_shift;
    uint64_t pxd_index;
    uint8_t valid_table;
    uint64_t block_bits;
    uint64_t left_bit;
    uint64_t tpa;

    pxd_va = *(uint64_t *)(mm->pgd);
    pxd_pa = pxd_va - linear_voffset;
    block_lv = 0;

    lv = 4 - xpage_level;
    while (lv < 4) {
        pxd_shift = (PAGE_SHIFT - 3) * (4 - lv) + 3;
        pxd_index = (va >> pxd_shift) & (pxd_ptrs - 1);
        pxd_desc = *(uint64_t *)(pxd_va + pxd_index * 8);
        valid_table = (uint8_t)(pxd_desc & 0x3);

        if (valid_table == 0x3) {
            pxd_pa = pxd_desc & (((1ull << (48 - PAGE_SHIFT)) - 1) << PAGE_SHIFT);
        } else if (valid_table == 0x1) {
            block_bits = (3 - lv) * pxd_bits + PAGE_SHIFT;
            pxd_pa = pxd_desc & (((1ull << (48 - block_bits)) - 1) << block_bits);
            block_lv = lv;
        } else {
            return NULL;
        }

        pxd_va = pxd_pa + linear_voffset;
        if (block_lv)
            break;

        lv++;
    }

    left_bit = PAGE_SHIFT;
    if (block_lv)
        left_bit += (3 - block_lv) * pxd_bits;

    tpa = pxd_pa + (va & ((1ull << left_bit) - 1));
    if (!tpa)
        return NULL;

    return (struct page *)(vmemmap + ((tpa >> PAGE_SHIFT) << 6));
}

// 将指定进程的虚拟空间地址转化为内核空间虚拟地址，失败返回0
// 同时传出物理地址和pfn
noinline uint64_t vtp(struct mm_struct *mm, uint64_t addr, uint64_t * p_pfn, uint64_t * p_phys_addr, uint64_t * p_page_off)
{
    struct vm_area_struct* vma;
    pte_t *pte;
    pmd_t *pmd;
    pud_t *pud;
    p4d_t *p4d;
    pgd_t *pgd;
    spinlock_t *ptl;
	uint64_t kva = 0;
    uint32_t vma_num = 0;
    uint32_t nocache_page_num = 0;
    uint32_t total_page_num = 0;
	uint32_t huge_page_num = 0;

	pgd = pgd_offset(mm, addr);
	if (pgd_none(*pgd) || pgd_bad(*pgd))
		return 0;
	p4d = p4d_offset(pgd, addr);
	if (p4d_none(*p4d) || p4d_bad(*p4d))
		return 0;
	pud = pud_offset(p4d, addr);
	if (pud_none(*pud) || pud_bad(*pud))
		return 0;
	pmd = pmd_offset(pud, addr);
	if (pmd_none(*pmd) || pmd_bad(*pmd))
		return 0;
	if (pmd_present(*pmd) && pmd_sect(*pmd)) {
        unsigned long pfn = pmd_pfn(*pmd) + ((addr & (PMD_SIZE - 1)) >> PAGE_SHIFT);
        unsigned long page_offset = addr & (PAGE_SIZE - 1);
        unsigned long phys_addr = (pfn << PAGE_SHIFT) | page_offset;
		*p_pfn = pfn;
		*p_phys_addr = phys_addr;
		*p_page_off = page_offset;
        return (uint64_t)phys_to_virt(phys_addr);
    }

    pte = pte_offset_map(pmd, addr);
    if (pte && pte_present(*pte)) {
        unsigned long pfn = pte_pfn(*pte);
        unsigned long page_offset = addr & (PAGE_SIZE - 1);
        unsigned long phys_addr = (pfn << PAGE_SHIFT) | page_offset;
		*p_pfn = pfn;
		*p_phys_addr = phys_addr;
		*p_page_off = page_offset;
        kva = (uint64_t)phys_to_virt(phys_addr);
        pte_unmap(pte);
        return kva;
    }
    if (pte)
        pte_unmap(pte);

	return 0;
}

void clear_cache(uint64_t addr, uint64_t size)
{
    uintptr_t start = (uintptr_t) addr;
    uintptr_t end = start + size;
	uintptr_t p;

    barrier();
    for (p = start & ~(64 - 1); p < end; p += 64) 
    {
        barrier();
        asm volatile("dc civac, %0" : : "r" (p) : "memory");
        barrier();
        asm volatile("dc civac, %0" : : "r" (p) : "memory");
        barrier();
    }
    barrier();
}

void my_flush_cache(uint64_t addr, uint64_t size)
{
    uintptr_t start = (uintptr_t) addr;
    uintptr_t end = start + size;
	uintptr_t p;

    barrier();
    for (p = start & ~(64 - 1); p < end; p += 64) 
    {
        barrier();
        asm volatile("dc cvau, %0" : : "r" (p) : "memory");
        barrier();
        asm volatile("dc cvau, %0" : : "r" (p) : "memory");
        barrier();
    }
    barrier();
}


// 将指定进程的虚拟空间地址转化为内核空间虚拟地址，失败返回0
noinline uint64_t vtp_flush(struct mm_struct *mm, uint64_t addr)
{
    struct vm_area_struct* vma;
    pte_t *pte;
    pmd_t *pmd;
    pud_t *pud;
    p4d_t *p4d;
    pgd_t *pgd;
    spinlock_t *ptl;
	uint64_t kva = 0;
    uint32_t vma_num = 0;
    uint32_t nocache_page_num = 0;
    uint32_t total_page_num = 0;
	uint32_t huge_page_num = 0;

	pgd = pgd_offset(mm, addr);
	if (pgd_none(*pgd) || pgd_bad(*pgd))
		return 0;
	p4d = p4d_offset(pgd, addr);
	if (p4d_none(*p4d) || p4d_bad(*p4d))
		return 0;
	pud = pud_offset(p4d, addr);
	if (pud_none(*pud) || pud_bad(*pud))
		return 0;
	pmd = pmd_offset(pud, addr);
	if (pmd_none(*pmd) || pmd_bad(*pmd))
		return 0;
	if (pmd_present(*pmd) && pmd_sect(*pmd)) {
        unsigned long pfn = pmd_pfn(*pmd) + ((addr & (PMD_SIZE - 1)) >> PAGE_SHIFT);
        unsigned long page_offset = addr & (PAGE_SIZE - 1);
        unsigned long phys_addr = (pfn << PAGE_SHIFT) | page_offset;
        return (uint64_t)phys_to_virt(phys_addr);
    }

    pte = pte_offset_map(pmd, addr);
    if (pte && pte_present(*pte)) {
        unsigned long pfn = pte_pfn(*pte);
        unsigned long page_offset = addr & (PAGE_SIZE - 1);
        unsigned long phys_addr = (pfn << PAGE_SHIFT) | page_offset;
        kva = (uint64_t)phys_to_virt(phys_addr);

		asm volatile("nop" ::: "memory");

		g_km_init_sym_ext.sync_icache_dcache(*pte);

        pte_unmap(pte);
        return kva;
    }
    if (pte)
        pte_unmap(pte);

	return 0;
}

// 返回某个物理地址在mm进程中对应的物理地址
/* 返回第一个找到的虚拟地址，没有找到返回0 */
uint64_t find_vaddr_by_paddr(struct mm_struct *mm , phys_addr_t phys_addr)
{
    struct vm_area_struct *vma;
    uint64_t vaddr;
    uint64_t pfn;
    uint64_t page_pfn;
    pgd_t *pgd;
    p4d_t *p4d;
    pud_t *pud;
    pmd_t *pmd;
    pte_t *pte;

    pfn = phys_addr >> PAGE_SHIFT;

    VMA_ITERATOR(vmi, mm, 0);
    for_each_vma(vmi, vma) {
        for (vaddr = vma->vm_start; vaddr < vma->vm_end; vaddr += PAGE_SIZE) {
            pgd = pgd_offset(mm, vaddr);
            if (pgd_none(*pgd) || pgd_bad(*pgd))
                continue;
            p4d = p4d_offset(pgd, vaddr);
            if (p4d_none(*p4d) || p4d_bad(*p4d))
                continue;
            pud = pud_offset(p4d, vaddr);
            if (pud_none(*pud) || pud_bad(*pud))
                continue;
            pmd = pmd_offset(pud, vaddr);
            if (pmd_none(*pmd) || pmd_bad(*pmd))
                continue;
            if (pmd_huge(*pmd)) {
                page_pfn = pmd_pfn(*pmd) + ((vaddr & ~PMD_MASK) >> PAGE_SHIFT);
                if (page_pfn == pfn) {
                    mmap_read_unlock(mm);
                    return vaddr;
                }
                continue;
            }
            pte = pte_offset_map(pmd, vaddr);
            if (pte == NULL)
                continue;
            if (pte_present(*pte)) {
                page_pfn = pte_pfn(*pte);
                if (page_pfn == pfn) {
                    pte_unmap(pte);
                    mmap_read_unlock(mm);
                    return vaddr;
                }
            }
            pte_unmap(pte);
        }
    }

    return 0;
}

void print_process_page_table_2(struct mm_struct *mm, struct mm_struct *mm2)
{
    struct vm_area_struct* vma;
    unsigned long addr;
    pte_t *pte;
    pmd_t *pmd;
    pud_t *pud;
    p4d_t *p4d;
    pgd_t *pgd;
    spinlock_t *ptl;
    uint32_t vma_num = 0;
    uint32_t nocache_page_num = 0;
    uint32_t total_page_num = 0;
	uint32_t huge_page_num = 0;

    VMA_ITERATOR(vmi, mm, 0);
    for_each_vma(vmi, vma) {
        for (addr = vma->vm_start; addr < vma->vm_end; addr += PAGE_SIZE) 
		{
            pgd = pgd_offset(mm, addr);
            if (pgd_none(*pgd) || pgd_bad(*pgd))
                continue;
            p4d = p4d_offset(pgd, addr);
            if (p4d_none(*p4d) || p4d_bad(*p4d))
                continue;
            pud = pud_offset(p4d, addr);
            if (pud_none(*pud) || pud_bad(*pud))
                continue;
            pmd = pmd_offset(pud, addr);
            if (pmd_none(*pmd) || pmd_bad(*pmd))
                continue;
            if (pmd_huge(*pmd)) {
                unsigned long pfn = pmd_pfn(*pmd) + ((addr & (PMD_SIZE - 1)) >> PAGE_SHIFT);
                unsigned long phys_addr = (pfn << PAGE_SHIFT);
                unsigned long attr = (pmd_val(*pmd) & PTE_ATTRINDX_MASK) >> 2;
				uint64_t kva = (uint64_t)phys_to_virt(phys_addr);
                total_page_num++;
				huge_page_num++;
                if (attr == MT_NORMAL_NC) {
                    nocache_page_num++;
                    LOGD("nocache 2M page: vaddr=0x%lx, kva = 0x%lx, paddr=0x%lx, pmd=0x%016llx\n",
                            addr, (unsigned long)kva, phys_addr, (unsigned long long)pmd_val(*pmd));
                }
                addr += (PMD_SIZE - PAGE_SIZE);
                continue;
            }
            pte = pte_offset_map(pmd, addr);
            if (!pte)
                continue;
            if (pte_present(*pte)) {
				unsigned long attr = (pte_val(*pte) & PTE_ATTRINDX_MASK) >> 2;
                unsigned long pfn = pte_pfn(*pte);
                unsigned long phys_addr = (pfn << PAGE_SHIFT);
				uint64_t kva = (uint64_t)phys_to_virt(phys_addr);
                total_page_num++;
                if (attr == MT_NORMAL_NC) {
                    nocache_page_num++;
					LOGD("nocache page: vaddr=0x%lx, kva = 0x%lx, paddr=0x%lx, pte=0x%016llx\n",
                            addr, (unsigned long)kva, phys_addr, (unsigned long long)pte_val(*pte));
                    
                }
            }
            pte_unmap(pte);
			
        } 
		vma_num++;
    }
	
    LOGD("WORKER2: vma_num = %d, total_page_num = %d, nocache_page_num = %d huge_page_num = %d\n",
            vma_num, total_page_num, nocache_page_num, huge_page_num);
}

void initialize_control(void)
{
	int ret;

	xpage_level = CONFIG_PGTABLE_LEVELS;
	xlinear_voffset = kimage_voffset;

	LOGN("[ctrl] xpage_level: %lld xlinear_voffset: 0x%llx PAGE_OFFSET:%lx CONFIG_PGTABLE_LEVELS:%x vmemmap:%lx\n", xpage_level, xlinear_voffset, PAGE_OFFSET, CONFIG_PGTABLE_LEVELS, (unsigned long)vmemmap);

	/*
	 * 通过 kprobe hook NR 244 对应的内核函数。
	 * NR 244 在 ARM64 上是未使用的 syscall，指向 sys_ni_syscall。
	 * 我们需要找到 sys_call_table[244] 指向的函数并 kprobe 它。
	 *
	 * 但更简单的方式：直接用 kprobe hook "__arm64_sys_ni_syscall"。
	 * 不过 ni_syscall 会被很多未定义的 syscall 共享，所以我们在
	 * pre_handler 中通过 syscall number (x8 寄存器) 过滤。
	 *
	 * 另一种方式：直接通过 kallsyms 查找 sys_call_table[244] 的值来 hook。
	 * 这里我们使用后者，因为更精确。
	 */
	if (g_km_init_sym_ext.sys_call_table) {
		unsigned long target_func = (unsigned long)g_km_init_sym_ext.sys_call_table[CONTROL_SYSNUM];
		LOGN("[ctrl] sys_call_table[%d] = %lx, will kprobe it\n", CONTROL_SYSNUM, target_func);

		memset(&ctrl_kp_entry, 0, sizeof(ctrl_kp_entry));
		ctrl_kp_entry.kp.addr = (void *)target_func;
		ctrl_kp_entry.kp.pre_handler = kp_pre_ctrl_syscall;
		ctrl_kp_entry.name = "ctrl_syscall_244";
		ctrl_kp_entry.installed = false;

		ret = register_kprobe(&ctrl_kp_entry.kp);
		if (ret < 0) {
			LOGE("[ctrl] failed to kprobe syscall %d at %lx, ret=%d\n",
			     CONTROL_SYSNUM, target_func, ret);
		} else {
			ctrl_kp_entry.installed = true;
			LOGN("[ctrl] kprobe installed for syscall %d at %pS\n",
			     CONTROL_SYSNUM, ctrl_kp_entry.kp.addr);
		}
	} else {
		LOGE("[ctrl] sys_call_table is NULL, cannot hook syscall %d\n", CONTROL_SYSNUM);
	}

	/* 安装安全监控 hooks (kprobe 方式) */
	LOGN("[ctrl] calling syscall_hooks_install...\n");
	syscall_hooks_install();
	LOGN("[ctrl] syscall_hooks_install done\n");
}

void uninitialize_control(void)
{
	/* 先卸载安全监控 hooks */
	syscall_hooks_uninstall();

	/* 卸载控制通道 kprobe */
	if (ctrl_kp_entry.installed) {
		unregister_kprobe(&ctrl_kp_entry.kp);
		ctrl_kp_entry.installed = false;
		LOGN("[ctrl] kprobe for syscall %d unregistered\n", CONTROL_SYSNUM);
	}
}


int handle_read(prequest_read args)
{
	return read_process_memory(args->processid, args->address, (void*)args->buffer, args->size);
}

int handle_write(prequest_write args)
{
	return write_process_memory(args->processid, args->address, (void*)args->buffer, args->size);
}

int handle_query(prequest_query args)
{
	unsigned long physical_address = 0;
	pte_t pte = { 0 };
	struct pid *proc_pid_struct = find_get_pid(args->processid);
	if(proc_pid_struct == NULL)
	{
		LOGW("handle_query pid maybe closed\n");
		return -3;
	}
		
	physical_address = vaddr2paddr(proc_pid_struct, args->address, &pte);
	if(physical_address > 0)
	{
		struct page *page = NULL;
		page_info page_info = { 0 };
		unsigned long pfn = pte_pfn(pte);
		if (!pfn_valid(pfn))
		{
			LOGW("handle_query pfn_valid\n");
			return -4;
		}
			
		page = pfn_to_page(pfn);
		if(page == NULL)
		{
			LOGW("page is null\n");
			return -5;
		}
		if (page == phys_to_page(__pa_symbol(g_km_init_sym_ext.k_empty_zero_page)))
		{
			LOGW("page is zero_page\n");
		}
		page_info.ptevalue = pte_val(pte);
		page_info.ptepfn = pte_pfn(pte);
		page_info.u.hard.pte_dirty = pte_dirty(pte);
		page_info.u.hard.dirty = PageDirty(page);
		LOGD("handle_query page_info: pte:%llx pfn:%llx page:%lx dirty: %d pte_dirty: %d\n", (unsigned long long)page_info.ptevalue, (unsigned long long)pte_pfn(pte), page->flags, page_info.u.hard.dirty, page_info.u.hard.pte_dirty);
		if(copy_to_user((void*)args->page_info, &page_info, sizeof(page_info)))
		{
			LOGE("handle_query copy to user failed\n");
			return -2;
		}
		return 0;
	}

	LOGW("vaddr2paddr failed\n");
	return -1;
}

int handle_attach(prequest_attach args)
{
	unsigned long physical_address = 0;
	pte_t pte = { 0 };
	struct pid *proc_pid_struct = find_get_pid(args->processid);

	if(proc_pid_struct == NULL)
	{
		LOGW("handle_attach pid maybe closed\n");
		return -1;
	}
		
	physical_address = vaddr2paddr(proc_pid_struct, args->address, &pte);
	if(physical_address > 0)
	{
		unsigned long mapped;
		if (!pfn_valid(__phys_to_pfn(physical_address))) {
			LOGW("pfn is valid\n");
			return -2;
		}
		if (!__valid_phys_addr_range(physical_address, PAGE_SIZE)) {
			LOGW("physical addr is valid\n");
			return -3;
		}
		mapped = (unsigned long)ioremap_cache(physical_address, PAGE_SIZE);
		if (!mapped) {
			return -4;
		}
		if(copy_to_user((void*)args->mapped_save, &mapped, sizeof(unsigned long)))
		{
			LOGE("handle_attach copy to user failed\n");
			return -5;
		}		
	}
	return -6;
}


int handle_detach(prequest_detach args)
{
	iounmap((void*)args->mapped_save);
	return -1;
}


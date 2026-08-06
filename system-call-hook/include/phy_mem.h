#ifndef PHY_MEM_H
#define PHY_MEM_H

unsigned long size_inside_page(unsigned long start, unsigned long size);

int __valid_phys_addr_range(size_t addr, size_t count);

unsigned long vaddr2paddr(struct pid* proc_pid_struct, unsigned long vaddr, pte_t* opte);

unsigned long kvaddr2paddr(unsigned long vaddr);

void make_rodata_rw(void);

void make_rodata_ro(void);

bool read_process_memory(
    pid_t pid, 
    uintptr_t addr, 
    void* buffer, 
    size_t size);

bool write_process_memory(
    pid_t pid, 
    uintptr_t addr, 
    void* buffer, 
    size_t size);
    
#endif //PHY_MEM_H

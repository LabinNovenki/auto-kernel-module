#ifndef SYSCALL_TABLE_HOOK
#define SYSCALL_TABLE_HOOK

struct unhook_entry {
	size_t nr;              /* 系统调用号 */
	unsigned long ori_func; /* 原始函数地址 */
};

void hook_syscall(size_t syscall_num, syscall_fn_t proxy_func, syscall_fn_t *ori_func);
void unhook_syscall(size_t syscall_num, unsigned long ori_func);
void unhook_syscall_batch(struct unhook_entry *entries, size_t count);

void hook_syscall_ia32(size_t syscall_num, syscall_fn_t proxy_func, syscall_fn_t *ori_func);
void unhook_syscall_ia32(size_t syscall_num, unsigned long ori_func);

#endif /* SYSCALL_TABLE_HOOK */

__attribute__((noinline, aligned(4), visibility("default")))
void module_checkpoint(void)
{
    __asm__ volatile("nop" ::: "memory");
}

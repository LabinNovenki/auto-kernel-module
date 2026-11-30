#include <errno.h>
#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/types.h>
#include <unistd.h>

static volatile uint64_t counter;

__attribute__((noinline, aligned(4)))
static void breakpoint_target(void)
{
    __asm__ volatile("nop" ::: "memory");
    counter++;
}

int main(void)
{
    signal(SIGHUP, SIG_IGN);
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("pid=%d address=0x%" PRIxPTR " counter=0x%" PRIxPTR "\n",
           getpid(), (uintptr_t)&breakpoint_target, (uintptr_t)&counter);

    for (;;) {
        breakpoint_target();
        usleep(20000);
    }
}

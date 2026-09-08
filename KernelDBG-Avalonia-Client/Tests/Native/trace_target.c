#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <pthread.h>
#include <stdatomic.h>
#include <string.h>

static volatile uint64_t counter;
_Atomic uint64_t shared_counter;
static _Atomic int worker_done;
static unsigned future_count;
void trace_checkpoint(void);

static void *counter_worker(void *arg)
{
    (void)arg;
    if (future_count) {
        // A lifecycle-driven userspace installer has a documented race window.
        // This barrier lets the test measure coverage after installation.
        usleep(100000);
        for (unsigned i = 0; i < future_count; i++) trace_checkpoint();
        return NULL;
    }
    while (!atomic_load(&worker_done)) atomic_fetch_add(&shared_counter, 1);
    return NULL;
}

__attribute__((noinline, aligned(4), visibility("default")))
void trace_checkpoint(void)
{
    __asm__ volatile("nop" ::: "memory");
    counter++;
}

int main(int argc, char **argv)
{
    const unsigned count = argc > 1 ? (unsigned)strtoul(argv[1], NULL, 10) : 5200;
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("pid=%d checkpoint=0x%" PRIxPTR "\n", getpid(), (uintptr_t)&trace_checkpoint);
    pthread_t worker;
    const int threaded = argc > 2;
    if (threaded && strcmp(argv[2], "future") == 0) future_count = count;
    if (threaded && pthread_create(&worker, NULL, counter_worker, NULL) != 0) return 2;
    for (unsigned i = 0; i < count; i++) trace_checkpoint();
    if (threaded) {
        atomic_store(&worker_done, 1);
        pthread_join(worker, NULL);
    }
    printf("completed=%" PRIu64 "\n", counter);
    // Retain the target briefly so the test can verify breakpoint/stop cleanup.
    sleep(3);
    return 0;
}

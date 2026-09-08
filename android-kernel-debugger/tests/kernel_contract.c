/* Device regression tests. Run only with AKDBG_DEVICE_TESTS=1 via test.ps1. */
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>
#include "../include/uapi/akdbg.h"

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAIL line %d: %s (errno=%d)\n", __LINE__, #x, errno); return 1; } } while (0)
#define HEADER(command_) { AKDBG_PROTOCOL_MAGIC, AKDBG_ABI_VERSION, command_ }

__attribute__((noinline, aligned(4))) static void dormant_breakpoint(void) { __asm__ volatile("nop"); }
static void *empty_thread(void *arg) { return arg; }

extern void simd_checkpoint(void);
__attribute__((naked)) static void simd_target(void)
{
    __asm__ volatile(
        "movi v0.16b, #0x5a\n"
        "movi v31.16b, #0xa5\n"
        "mov x9, #0x9f\n"
        "msr fpsr, x9\n"
        "mov x9, #0x400000\n"
        "msr fpcr, x9\n"
        ".global simd_checkpoint\n"
        "simd_checkpoint:\n"
        "nop\n"
        "ret\n");
}

static int simd_test(int fd)
{
    struct akdbg_capture_options options = { .hdr = HEADER(AKDBG_CMD_SET_CAPTURE_OPTIONS) };
    CHECK(ioctl(fd, AKDBG_IOC_SET_CAPTURE_OPTIONS, &options) == 0);
    for (unsigned enabled = 0; enabled < 2; enabled++) {
        options.flags = enabled ? AKDBG_CAPTURE_SIMD : 0;
        CHECK(ioctl(fd, AKDBG_IOC_SET_CAPTURE_OPTIONS, &options) == 0);
        int pipefd[2];
        CHECK(pipe(pipefd) == 0);
        pid_t child = fork();
        CHECK(child >= 0);
        if (child == 0) {
            char c;
            close(fd);
            close(pipefd[1]);
            if (read(pipefd[0], &c, 1) != 1) _exit(2);
            simd_target();
            _exit(0);
        }
        close(pipefd[0]);
        struct akdbg_breakpoint_request bp = { .hdr = HEADER(AKDBG_CMD_SET_BREAKPOINT),
            .tid = child, .type = AKDBG_BP_EXECUTE,
            .address = (unsigned long long)&simd_checkpoint, .length = 4 };
        CHECK(ioctl(fd, AKDBG_IOC_SET_BREAKPOINT, &bp) == 0);
        CHECK(write(pipefd[1], "x", 1) == 1);
        close(pipefd[1]);
        struct pollfd pending = { .fd = fd, .events = POLLIN };
        struct akdbg_event event;
        do {
            CHECK(poll(&pending, 1, 5000) == 1);
            CHECK(read(fd, &event, sizeof(event)) == sizeof(event));
        } while (event.handle != bp.handle || !(event.event_flags & AKDBG_EVENT_STOPPED));
        struct akdbg_stop_simd state = { .hdr = HEADER(AKDBG_CMD_GET_STOP_SIMD), .handle = bp.handle };
        if (enabled) {
            CHECK(event.reg_flags & AKDBG_EVENT_REGS_SIMD);
            CHECK(ioctl(fd, AKDBG_IOC_GET_STOP_SIMD, &state) == 0);
            fprintf(stderr, "SIMD v0=%llx:%llx v1=%llx:%llx v30=%llx:%llx v31=%llx:%llx fpsr=%x fpcr=%x\n",
                state.vregs[0][1], state.vregs[0][0], state.vregs[1][1], state.vregs[1][0],
                state.vregs[30][1], state.vregs[30][0], state.vregs[31][1], state.vregs[31][0], state.fpsr, state.fpcr);
            CHECK(state.vregs[0][0] == 0x5a5a5a5a5a5a5a5aULL);
            CHECK(state.vregs[0][1] == 0x5a5a5a5a5a5a5a5aULL);
            CHECK(state.vregs[31][0] == 0xa5a5a5a5a5a5a5a5ULL);
            CHECK(state.vregs[31][1] == 0xa5a5a5a5a5a5a5a5ULL);
            CHECK(state.fpsr == 0x9f && state.fpcr == 0x400000);
        } else {
            CHECK(!(event.reg_flags & AKDBG_EVENT_REGS_SIMD));
            CHECK(ioctl(fd, AKDBG_IOC_GET_STOP_SIMD, &state) == -1 && errno == ENODATA);
        }
        struct akdbg_breakpoint_clear clear = { .hdr = HEADER(AKDBG_CMD_CLEAR_BREAKPOINT), .handle = bp.handle };
        CHECK(ioctl(fd, AKDBG_IOC_CLEAR_BREAKPOINT, &clear) == 0);
        int status;
        CHECK(waitpid(child, &status, 0) == child);
        CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
        CHECK(ioctl(fd, AKDBG_IOC_GET_STOP_SIMD, &state) == -1 && errno == ENOENT);
    }
    puts("PASS SIMD opt-in, V0/V31/FPSR/FPCR and stop lifetime");
    return 0;
}

static int group_test(int fd)
{
    volatile unsigned long long *counter = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
        MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(counter != MAP_FAILED);
    *counter = 0;
    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        close(fd);
        alarm(5);
        for (;;) { ++*counter; usleep(500); }
    }
    while (*counter < 5) usleep(1000);
    struct akdbg_group_snapshot request = { .hdr = HEADER(AKDBG_CMD_GROUP_SNAPSHOT),
        .pid = child, .action = AKDBG_GROUP_PAUSE, .timeout_ms = 500 };
    CHECK(ioctl(fd, AKDBG_IOC_GROUP_SNAPSHOT, &request) == 0);
    CHECK(request.flags == AKDBG_GROUP_ACTIVE);
    int status;
    CHECK(waitpid(child, &status, WUNTRACED) == child && WIFSTOPPED(status));
    unsigned long long before = *counter;
    usleep(20000);
    CHECK(*counter == before);
    request.flags = 0;
    request.action = AKDBG_GROUP_RESUME;
    CHECK(ioctl(fd, AKDBG_IOC_GROUP_SNAPSHOT, &request) == 0);
    usleep(20000);
    CHECK(*counter > before);
    request.action = AKDBG_GROUP_PAUSE;
    request.timeout_ms = 50;
    CHECK(ioctl(fd, AKDBG_IOC_GROUP_SNAPSHOT, &request) == 0);
    CHECK(waitpid(child, &status, WUNTRACED) == child && WIFSTOPPED(status));
    before = *counter;
    usleep(150000);
    CHECK(*counter > before);
    request.flags = 0;
    request.action = AKDBG_GROUP_QUERY;
    CHECK(ioctl(fd, AKDBG_IOC_GROUP_SNAPSHOT, &request) == 0 && !request.flags);
    request.action = AKDBG_GROUP_PAUSE;
    request.timeout_ms = 1000;
    CHECK(ioctl(fd, AKDBG_IOC_GROUP_SNAPSHOT, &request) == 0);
    CHECK(waitpid(child, &status, WUNTRACED) == child && WIFSTOPPED(status));
    before = *counter;
    close(fd);
    usleep(20000);
    CHECK(*counter > before);
    kill(child, SIGKILL);
    CHECK(waitpid(child, &status, 0) == child);
    munmap((void *)counter, 4096);
    puts("PASS group pause/resume, lease watchdog, owner-close recovery");
    return 0;
}

static int owner_test(int fd)
{
    int status;
    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        close(fd);
        int second = open("/dev/akdbg", O_RDWR | O_NONBLOCK | O_CLOEXEC);
        int error = errno;
        if (second >= 0) close(second);
        _exit(second < 0 && error == EBUSY ? 0 : 1);
    }
    CHECK(waitpid(child, &status, 0) == child);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    puts("PASS independent reader rejected with EBUSY");
    return 0;
}

static int version_test(int fd)
{
    struct akdbg_version version = { .hdr = HEADER(AKDBG_CMD_GET_VERSION) };
    CHECK(ioctl(fd, AKDBG_IOC_VERSION, &version) == 0);
    CHECK(version.kernel_abi == 10);
    CHECK(version.feature_flags & AKDBG_FEATURE_EXCLUSIVE_OWNER);
    CHECK(version.feature_flags & AKDBG_FEATURE_GROUP_SNAPSHOT);
    version.hdr.abi_version = 9;
    CHECK(ioctl(fd, AKDBG_IOC_VERSION, &version) == 0 && version.kernel_abi == 10);
    version.hdr.abi_version = 8;
    CHECK(ioctl(fd, AKDBG_IOC_VERSION, &version) == -1 && errno == EPROTONOSUPPORT);
    struct akdbg_capture_options capture = { .hdr = HEADER(AKDBG_CMD_SET_CAPTURE_OPTIONS) };
    capture.hdr.abi_version = 9;
    CHECK(ioctl(fd, AKDBG_IOC_SET_CAPTURE_OPTIONS, &capture) == -1 && errno == EPROTONOSUPPORT);
    puts("PASS ABI10 capabilities, ABI9 legacy requests, incompatible ABI rejection");
    return 0;
}

static int ring_test(int fd)
{
    struct akdbg_event event;
    struct akdbg_breakpoint_request bp = { .hdr = HEADER(AKDBG_CMD_SET_BREAKPOINT),
        .tid = getpid(), .type = AKDBG_BP_EXECUTE,
        .address = (unsigned long long)&dormant_breakpoint, .length = 4 };
    struct akdbg_stats start = { .hdr = HEADER(AKDBG_CMD_GET_STATS) };
    struct akdbg_stats end = { .hdr = HEADER(AKDBG_CMD_GET_STATS) };
    CHECK(ioctl(fd, AKDBG_IOC_SET_BREAKPOINT, &bp) == 0);
    while (read(fd, &event, sizeof(event)) > 0) { }
    CHECK(ioctl(fd, AKDBG_IOC_GET_STATS, &start) == 0);
    for (int i = 0; i < 128; i++) {
        pthread_t thread;
        CHECK(pthread_create(&thread, NULL, empty_thread, NULL) == 0);
        CHECK(pthread_join(thread, NULL) == 0);
    }
    CHECK(ioctl(fd, AKDBG_IOC_GET_STATS, &end) == 0);
    CHECK(end.dropped_events == start.dropped_events);
    int count = 0;
    while (read(fd, &event, sizeof(event)) == sizeof(event)) count++;
    CHECK(count == 256);
    start = end;
    for (int i = 0; i < 130; i++) {
        pthread_t thread;
        CHECK(pthread_create(&thread, NULL, empty_thread, NULL) == 0);
        CHECK(pthread_join(thread, NULL) == 0);
    }
    CHECK(ioctl(fd, AKDBG_IOC_GET_STATS, &end) == 0);
    CHECK(end.dropped_events - start.dropped_events == 4);
    /* A failed user copy is another lost event and must be accounted for. */
    CHECK(read(fd, (void *)1, sizeof(event)) == -1 && errno == EFAULT);
    CHECK(ioctl(fd, AKDBG_IOC_GET_STATS, &end) == 0);
    CHECK(end.dropped_events - start.dropped_events == 5);
    count = 0;
    while (read(fd, &event, sizeof(event)) == sizeof(event)) count++;
    CHECK(count == 255);
    struct akdbg_breakpoint_clear clear = { .hdr = HEADER(AKDBG_CMD_CLEAR_BREAKPOINT), .handle = bp.handle };
    CHECK(ioctl(fd, AKDBG_IOC_CLEAR_BREAKPOINT, &clear) == 0);
    puts("PASS 256-event capacity, overflow delta, copy failure accounting");
    return 0;
}

int main(int argc, char **argv)
{
    CHECK(argc == 2);
    int fd = open("/dev/akdbg", O_RDWR | O_NONBLOCK | O_CLOEXEC);
    CHECK(fd >= 0);
    int result = strcmp(argv[1], "owner") == 0 ? owner_test(fd) :
        strcmp(argv[1], "version") == 0 ? version_test(fd) :
        strcmp(argv[1], "simd") == 0 ? simd_test(fd) :
        strcmp(argv[1], "group") == 0 ? group_test(fd) : ring_test(fd);
    close(fd);
    if (result == 0) {
        fd = open("/dev/akdbg", O_RDWR | O_NONBLOCK | O_CLOEXEC);
        CHECK(fd >= 0);
        close(fd);
        puts("PASS owner can reopen after release");
    }
    return result;
}

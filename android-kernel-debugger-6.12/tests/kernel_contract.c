/* Device regression tests. Run only with AKDBG_DEVICE_TESTS=1 via test.ps1. */
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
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

static volatile sig_atomic_t memory_timed_out;
static void memory_alarm(int signal_number)
{
    (void)signal_number;
    memory_timed_out = 1;
}

static int memory_transfer(int fd, void *buffer, size_t length, int writing)
{
    char *cursor = buffer;
    while (length && !memory_timed_out) {
        ssize_t done = writing ? write(fd, cursor, length) : read(fd, cursor, length);
        if (done < 0 && errno == EINTR) continue;
        if (done <= 0) return -1;
        cursor += done;
        length -= (size_t)done;
    }
    return length ? -1 : 0;
}

/* These operations only touch a child owned by this test. In particular the
 * child remains alive and its fd table stable throughout both injection calls. */
static int memory_test(int fd)
{
    const uint64_t initial = UINT64_C(0x1122334455667788);
    const uint64_t replacement = UINT64_C(0xaabbccddeeff0011);
    const uint64_t mapped_value = UINT64_C(0x3141592653589793);
    const size_t payload_length = 5007;
    unsigned char payload[5007];
    int commands[2] = { -1, -1 }, replies[2] = { -1, -1 };
    int source = -1, source_exists = 0, result = 1, status = 0;
    int alarm_installed = 0, pipe_installed = 0;
    struct sigaction old_alarm, old_pipe;
    struct sigaction alarm_action = { .sa_handler = memory_alarm };
    struct sigaction pipe_action = { .sa_handler = SIG_IGN };
    char path[] = "/data/local/tmp/akdbg-memory-contract-XXXXXX";
    long page_size = sysconf(_SC_PAGESIZE);
    volatile uint64_t *memory = MAP_FAILED;
    pid_t child = -1, parent = getpid();
    struct {
        uint64_t mapped_address;
        int descriptor;
    } command = { 0, -1 };
    struct {
        uint64_t original_memory;
        uint64_t injected_memory;
        uint64_t executable_address;
        long long file_size, initial_offset, read_bytes, eof_result, pread_result, seek_end;
        int descriptor, stat_result, stat_errno, initial_offset_errno, read_errno;
        int eof_errno, pread_errno, seek_errno, fd_flags, fd_errno, status_flags, status_errno;
        int copied_mismatch, pread_mismatch, executable_mismatch, executable_errno;
        unsigned int file_mode, mismatch_expected, mismatch_actual;
        int descriptor_ok;
        int executable_mapping_ok;
    } reply = { 0 };

#define MEMORY_CHECK(x) do { if (!(x)) { fprintf(stderr, "FAIL memory line %d: %s (errno=%d)\n", __LINE__, #x, errno); goto cleanup; } } while (0)
    memory_timed_out = 0;
    sigemptyset(&alarm_action.sa_mask);
    sigemptyset(&pipe_action.sa_mask);
    MEMORY_CHECK(sigaction(SIGALRM, &alarm_action, &old_alarm) == 0);
    alarm_installed = 1;
    MEMORY_CHECK(sigaction(SIGPIPE, &pipe_action, &old_pipe) == 0);
    pipe_installed = 1;
    alarm(20);
    MEMORY_CHECK(page_size > 0 && page_size <= AKDBG_INJECT_MAX_MAP);
    memory = mmap(NULL, (size_t)page_size, PROT_READ | PROT_WRITE,
                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    MEMORY_CHECK(memory != MAP_FAILED);
    *memory = initial;
    for (size_t i = 0; i < payload_length; ++i)
        payload[i] = (unsigned char)((i * 37 + 19) & 255);
    MEMORY_CHECK(pipe(commands) == 0 && pipe(replies) == 0);
    child = fork();
    MEMORY_CHECK(child >= 0);
    if (child == 0) {
        close(fd);
        close(commands[1]);
        close(replies[0]);
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != parent) _exit(2);
        signal(SIGALRM, SIG_DFL);
        alarm(15);
        char ready = 'r';
        if (memory_transfer(replies[1], &ready, 1, 1) ||
            memory_transfer(commands[0], &command, sizeof(command), 0)) _exit(3);
        reply.original_memory = *memory;
        reply.injected_memory = *(volatile uint64_t *)(uintptr_t)command.mapped_address;
        unsigned char copied[5007] = { 0 }, cross_page[257] = { 0 }, extra;
        struct stat metadata;
        reply.descriptor = command.descriptor;
        reply.copied_mismatch = reply.pread_mismatch = reply.executable_mismatch = -1;
        errno = 0;
        reply.stat_result = fstat(command.descriptor, &metadata);
        reply.stat_errno = errno;
        if (!reply.stat_result) {
            reply.file_size = metadata.st_size;
            reply.file_mode = metadata.st_mode;
        }
        errno = 0;
        reply.fd_flags = fcntl(command.descriptor, F_GETFD);
        reply.fd_errno = errno;
        errno = 0;
        reply.status_flags = fcntl(command.descriptor, F_GETFL);
        reply.status_errno = errno;
        errno = 0;
        reply.initial_offset = lseek(command.descriptor, 0, SEEK_CUR);
        reply.initial_offset_errno = errno;
        while (reply.read_bytes < (long long)payload_length) {
            errno = 0;
            ssize_t count = read(command.descriptor, copied + reply.read_bytes,
                                 payload_length - (size_t)reply.read_bytes);
            if (count < 0 && errno == EINTR) continue;
            if (count <= 0) { reply.read_errno = errno; break; }
            reply.read_bytes += count;
        }
        for (size_t i = 0; i < (size_t)reply.read_bytes; ++i) {
            if (copied[i] != payload[i]) {
                reply.copied_mismatch = (int)i;
                reply.mismatch_expected = payload[i];
                reply.mismatch_actual = copied[i];
                break;
            }
        }
        errno = 0;
        reply.eof_result = read(command.descriptor, &extra, 1);
        reply.eof_errno = errno;
        errno = 0;
        reply.pread_result = pread(command.descriptor, cross_page, sizeof(cross_page), 4090);
        reply.pread_errno = errno;
        if (reply.pread_result > 0) {
            for (size_t i = 0; i < (size_t)reply.pread_result; ++i) {
                if (cross_page[i] != payload[4090 + i]) { reply.pread_mismatch = (int)i; break; }
            }
        }
        errno = 0;
        reply.seek_end = lseek(command.descriptor, 0, SEEK_END);
        reply.seek_errno = errno;
        /* shmem_file_setup may omit FMODE_LSEEK while still supporting read,
         * pread and executable mmap. The injection UAPI promises the copied fd,
         * not lseek support. Check offsets when supported; otherwise require the
         * precise ESPIPE result, while retaining all content/EOF/pread checks. */
        int initial_seek_ok = reply.initial_offset == 0 ||
            (reply.initial_offset == -1 && reply.initial_offset_errno == ESPIPE);
        int end_seek_ok = reply.seek_end == (long long)payload_length ||
            (reply.seek_end == -1 && reply.seek_errno == ESPIPE);
        reply.descriptor_ok = reply.stat_result == 0 && reply.file_size == (long long)payload_length &&
            initial_seek_ok && reply.read_bytes == (long long)payload_length &&
            reply.copied_mismatch < 0 && reply.eof_result == 0 &&
            reply.pread_result == sizeof(cross_page) && reply.pread_mismatch < 0 &&
            end_seek_ok && reply.fd_flags >= 0 &&
            (reply.fd_flags & FD_CLOEXEC);
        errno = 0;
        void *executable = mmap(NULL, payload_length, PROT_READ | PROT_EXEC,
                                MAP_PRIVATE, command.descriptor, 0);
        reply.executable_errno = errno;
        if (executable != MAP_FAILED) {
            reply.executable_address = (uint64_t)(uintptr_t)executable;
            for (size_t i = 0; i < payload_length; ++i) {
                if (((unsigned char *)executable)[i] != payload[i]) { reply.executable_mismatch = (int)i; break; }
            }
        }
        reply.executable_mapping_ok = executable != MAP_FAILED && reply.executable_mismatch < 0;
        if (executable != MAP_FAILED) munmap(executable, payload_length);
        close(command.descriptor);
        munmap((void *)(uintptr_t)command.mapped_address, (size_t)page_size);
        munmap((void *)memory, (size_t)page_size);
        _exit(memory_transfer(replies[1], &reply, sizeof(reply), 1) ? 4 : 0);
    }
    close(commands[0]); commands[0] = -1;
    close(replies[1]); replies[1] = -1;
    char ready;
    MEMORY_CHECK(memory_transfer(replies[0], &ready, 1, 0) == 0 && ready == 'r');

    struct akdbg_process_info process = { .hdr = HEADER(AKDBG_CMD_QUERY_PROCESS), .pid = child };
    MEMORY_CHECK(ioctl(fd, AKDBG_IOC_QUERY_PROCESS, &process) == 0);
    MEMORY_CHECK(process.pid == child && process.tgid == child && process.uid == getuid());
    MEMORY_CHECK(process.start_code < process.end_code && process.start_stack && process.comm[0]);
    struct akdbg_address_info address = { .hdr = HEADER(AKDBG_CMD_QUERY_ADDRESS),
        .pid = child, .address = (uint64_t)(uintptr_t)memory };
    MEMORY_CHECK(ioctl(fd, AKDBG_IOC_QUERY_ADDRESS, &address) == 0 && address.mapped);
    MEMORY_CHECK(address.vma_start <= address.address && address.address < address.vma_end);
    MEMORY_CHECK((address.vm_flags & 3) == 3); /* VM_READ | VM_WRITE */
    uint64_t observed = 0;
    struct akdbg_read_memory read_request = { .hdr = HEADER(AKDBG_CMD_READ_MEMORY),
        .pid = child, .address = (uint64_t)(uintptr_t)memory,
        .user_buffer = (uint64_t)(uintptr_t)&observed, .length = sizeof(observed) };
    MEMORY_CHECK(ioctl(fd, AKDBG_IOC_READ_MEMORY, &read_request) == 0);
    MEMORY_CHECK(read_request.bytes_read == sizeof(observed) && observed == initial);
    struct akdbg_write_memory write_request = { .hdr = HEADER(AKDBG_CMD_WRITE_MEMORY),
        .pid = child, .address = (uint64_t)(uintptr_t)memory,
        .user_buffer = (uint64_t)(uintptr_t)&replacement, .length = sizeof(replacement) };
    MEMORY_CHECK(ioctl(fd, AKDBG_IOC_WRITE_MEMORY, &write_request) == 0);
    MEMORY_CHECK(write_request.bytes_written == sizeof(replacement) && *memory == initial);
    MEMORY_CHECK(ioctl(fd, AKDBG_IOC_READ_MEMORY, &read_request) == 0 && observed == replacement);
    address.address = 0;
    MEMORY_CHECK(ioctl(fd, AKDBG_IOC_QUERY_ADDRESS, &address) == 0 && !address.mapped);
    read_request.address = 0;
    MEMORY_CHECK(ioctl(fd, AKDBG_IOC_READ_MEMORY, &read_request) == -1 && errno == EFAULT);

    struct akdbg_mmap_inject mapping = { .hdr = HEADER(AKDBG_CMD_MMAP_INJECT),
        .pid = child, .length = (unsigned int)page_size };
    MEMORY_CHECK(ioctl(fd, AKDBG_IOC_MMAP_INJECT, &mapping) == 0);
    MEMORY_CHECK(mapping.result_address && !(mapping.result_address % (uint64_t)page_size));
    command.mapped_address = mapping.result_address;
    address.address = mapping.result_address;
    MEMORY_CHECK(ioctl(fd, AKDBG_IOC_QUERY_ADDRESS, &address) == 0 && address.mapped);
    MEMORY_CHECK((address.vm_flags & 7) == 7); /* VM_READ | VM_WRITE | VM_EXEC */
    write_request.address = mapping.result_address;
    write_request.user_buffer = (uint64_t)(uintptr_t)&mapped_value;
    MEMORY_CHECK(ioctl(fd, AKDBG_IOC_WRITE_MEMORY, &write_request) == 0);
    MEMORY_CHECK(write_request.bytes_written == sizeof(mapped_value));

    source = mkstemp(path);
    MEMORY_CHECK(source >= 0);
    source_exists = 1;
    MEMORY_CHECK(memory_transfer(source, payload, payload_length, 1) == 0);
    MEMORY_CHECK(close(source) == 0); source = -1;
    struct akdbg_inject_fd injection = { .hdr = HEADER(AKDBG_CMD_INJECT_FD),
        .pid = child, .result_fd = -1 };
    MEMORY_CHECK(strlen(path) < sizeof(injection.src_path));
    strcpy(injection.src_path, path);
    MEMORY_CHECK(ioctl(fd, AKDBG_IOC_INJECT_FD, &injection) == 0 && injection.result_fd >= 0);
    command.descriptor = injection.result_fd;
    MEMORY_CHECK(unlink(path) == 0); source_exists = 0;
    MEMORY_CHECK(memory_transfer(commands[1], &command, sizeof(command), 1) == 0);
    MEMORY_CHECK(memory_transfer(replies[0], &reply, sizeof(reply), 0) == 0);
    fprintf(stderr, "FD diagnostics fd=%d stat=%d/%d size=%lld mode=%o initial_offset=%lld/%d "
        "read_bytes=%lld/%d mismatch=%d expected=%02x actual=%02x eof=%lld/%d pread=%lld/%d "
        "pread_mismatch=%d seek_end=%lld/%d fd_flags=%x/%d status_flags=%x/%d "
        "exec_address=%llx exec_errno=%d exec_mismatch=%d descriptor_ok=%d executable_ok=%d\n",
        reply.descriptor, reply.stat_result, reply.stat_errno, reply.file_size, reply.file_mode,
        reply.initial_offset, reply.initial_offset_errno, reply.read_bytes, reply.read_errno,
        reply.copied_mismatch, reply.mismatch_expected, reply.mismatch_actual,
        reply.eof_result, reply.eof_errno, reply.pread_result, reply.pread_errno, reply.pread_mismatch,
        reply.seek_end, reply.seek_errno, reply.fd_flags, reply.fd_errno, reply.status_flags, reply.status_errno,
        (unsigned long long)reply.executable_address, reply.executable_errno, reply.executable_mismatch,
        reply.descriptor_ok, reply.executable_mapping_ok);
    errno = 0; /* Subsequent assertions report the child diagnostics above. */
    MEMORY_CHECK(reply.original_memory == replacement && reply.injected_memory == mapped_value);
    MEMORY_CHECK(reply.descriptor_ok && reply.executable_mapping_ok);
    MEMORY_CHECK(waitpid(child, &status, 0) == child);
    child = -1;
    MEMORY_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    puts("PASS process/VMA query, remote read/write/COW, invalid-address EFAULT, mmap injection, fd injection/pread/EOF/CLOEXEC/executable mapping");
    result = 0;
cleanup:
    if (child > 0) {
        kill(child, SIGKILL);
        while (waitpid(child, &status, 0) < 0 && errno == EINTR) { }
    }
    if (source >= 0) close(source);
    if (source_exists) unlink(path);
    for (unsigned int i = 0; i < 2; ++i) {
        if (commands[i] >= 0) close(commands[i]);
        if (replies[i] >= 0) close(replies[i]);
    }
    if (memory != MAP_FAILED) munmap((void *)memory, (size_t)page_size);
    alarm(0);
    if (alarm_installed) sigaction(SIGALRM, &old_alarm, NULL);
    if (pipe_installed) sigaction(SIGPIPE, &old_pipe, NULL);
#undef MEMORY_CHECK
    return result;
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
    CHECK(version.kernel_abi == AKDBG_ABI_VERSION);
    CHECK(version.feature_flags & AKDBG_FEATURE_EXCLUSIVE_OWNER);
    CHECK(version.feature_flags & AKDBG_FEATURE_GROUP_SNAPSHOT);
    version.hdr.abi_version = 9;
    CHECK(ioctl(fd, AKDBG_IOC_VERSION, &version) == 0 && version.kernel_abi == AKDBG_ABI_VERSION);
    version.hdr.abi_version = 8;
    CHECK(ioctl(fd, AKDBG_IOC_VERSION, &version) == -1 && errno == EPROTONOSUPPORT);
    struct akdbg_capture_options capture = { .hdr = HEADER(AKDBG_CMD_SET_CAPTURE_OPTIONS) };
    capture.hdr.abi_version = 9;
    CHECK(ioctl(fd, AKDBG_IOC_SET_CAPTURE_OPTIONS, &capture) == -1 && errno == EPROTONOSUPPORT);
    version.hdr.abi_version = 10;
    CHECK(ioctl(fd, AKDBG_IOC_VERSION, &version) == 0);
    struct akdbg_breakpoint_capacity caps = { .hdr = HEADER(AKDBG_CMD_BREAKPOINT_CAPACITY) };
    CHECK(ioctl(fd, AKDBG_IOC_BREAKPOINT_CAPACITY, &caps) == 0);
    CHECK(caps.execute_slots > 0 && caps.execute_slots <= 16);
    CHECK(caps.watchpoint_slots > 0 && caps.watchpoint_slots <= 16);
    CHECK(caps.perf_handle_budget == 64);
    printf("PASS ABI11 CPU execute=%u watchpoint=%u perf_budget=%u; ABI9/10 compatibility\n",
           caps.execute_slots, caps.watchpoint_slots, caps.perf_handle_budget);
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
        strcmp(argv[1], "memory") == 0 ? memory_test(fd) :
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

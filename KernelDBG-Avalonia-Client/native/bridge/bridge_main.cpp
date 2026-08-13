#include "include/akdbg_uapi.h"
#include "include/bridge_protocol.h"

#include <dirent.h>
#include <endian.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/system_properties.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/uio.h>
#include <sys/utsname.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <limits>
#include <map>
#include <mutex>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

namespace {

using akdbg::Command;
using akdbg::FrameHeader;

std::atomic<bool> g_stop{false};
constexpr int kSocketTimeoutSeconds = 5;
constexpr const char* kBridgeLockPath = "/data/local/tmp/.akdbg-bridge.lock";
constexpr const char* kConnectionStatePath = "/data/local/tmp/kerneldbg_pc_connected";

void signal_handler(int) {
    g_stop.store(true);
}

class ConnectionStateGuard {
public:
    bool activate() {
        unlink(kConnectionStatePath);
        const int fd = open(kConnectionStatePath, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (fd < 0) return false;
        const std::string value = std::to_string(getpid()) + "\n";
        const bool written = write(fd, value.data(), value.size()) == static_cast<ssize_t>(value.size());
        const bool synced = written && fsync(fd) == 0;
        close(fd);
        active_ = synced;
        if (!active_) unlink(kConnectionStatePath);
        return active_;
    }

    ~ConnectionStateGuard() {
        if (active_) unlink(kConnectionStatePath);
    }

private:
    bool active_ = false;
};

class BridgeError final : public std::runtime_error {
public:
    BridgeError(int status, const std::string& message) : std::runtime_error(message), status_(status) {}
    int status() const { return status_; }

private:
    int status_;
};

class Writer {
public:
    void u32(std::uint32_t value) { append(htole32(value)); }
    void i32(std::int32_t value) { append(htole32(static_cast<std::uint32_t>(value))); }
    void u64(std::uint64_t value) { append(htole64(value)); }

    void bytes(const void* data, std::size_t size) {
        ensure(size);
        const auto* begin = static_cast<const std::uint8_t*>(data);
        data_.insert(data_.end(), begin, begin + size);
    }

    void string(const std::string& value) {
        if (value.size() > std::numeric_limits<std::uint32_t>::max()) {
            throw BridgeError(-EOVERFLOW, "string length exceeds the wire format");
        }
        u32(static_cast<std::uint32_t>(value.size()));
        bytes(value.data(), value.size());
    }

    const std::vector<std::uint8_t>& data() const { return data_; }

private:
    template <typename T>
    void append(T value) {
        ensure(sizeof(value));
        const auto* begin = reinterpret_cast<const std::uint8_t*>(&value);
        data_.insert(data_.end(), begin, begin + sizeof(value));
    }

    void ensure(std::size_t size) const {
        if (size > akdbg::kMaxPayload - data_.size()) {
            throw BridgeError(-EOVERFLOW, "bridge payload exceeds the 8 MiB limit");
        }
    }

    std::vector<std::uint8_t> data_;
};

class Reader {
public:
    explicit Reader(const std::vector<std::uint8_t>& data) : data_(data) {}

    std::uint32_t u32() { return le32toh(read<std::uint32_t>()); }
    std::int32_t i32() { return static_cast<std::int32_t>(le32toh(read<std::uint32_t>())); }
    std::uint64_t u64() { return le64toh(read<std::uint64_t>()); }

    std::string string() {
        const std::uint32_t size = u32();
        require(size);
        std::string value(reinterpret_cast<const char*>(data_.data() + offset_), size);
        offset_ += size;
        return value;
    }

    std::vector<std::uint8_t> bytes(std::size_t size) {
        require(size);
        std::vector<std::uint8_t> value(data_.begin() + static_cast<std::ptrdiff_t>(offset_),
                                        data_.begin() + static_cast<std::ptrdiff_t>(offset_ + size));
        offset_ += size;
        return value;
    }

    void done() const {
        if (offset_ != data_.size()) throw std::runtime_error("trailing request payload");
    }

private:
    template <typename T>
    T read() {
        require(sizeof(T));
        T value{};
        std::memcpy(&value, data_.data() + offset_, sizeof(value));
        offset_ += sizeof(value);
        return value;
    }

    void require(std::size_t size) const {
        if (size > data_.size() - offset_) throw std::runtime_error("truncated request payload");
    }

    const std::vector<std::uint8_t>& data_;
    std::size_t offset_ = 0;
};

bool read_all(int fd, void* buffer, std::size_t size) {
    auto* output = static_cast<std::uint8_t*>(buffer);
    std::size_t total = 0;
    while (total < size) {
        const ssize_t result = recv(fd, output + total, size - total, 0);
        if (result == 0) return false;
        if (result < 0) {
            if (errno == EINTR && !g_stop.load()) continue;
            return false;
        }
        total += static_cast<std::size_t>(result);
    }
    return true;
}

bool write_all(int fd, const void* buffer, std::size_t size) {
    const auto* input = static_cast<const std::uint8_t*>(buffer);
    std::size_t total = 0;
    while (total < size) {
        const ssize_t result = send(fd, input + total, size - total, MSG_NOSIGNAL);
        if (result == 0) return false;
        if (result < 0) {
            if (errno == EINTR && !g_stop.load()) continue;
            return false;
        }
        total += static_cast<std::size_t>(result);
    }
    return true;
}

bool set_socket_timeout(int fd, int option, int seconds) {
    timeval timeout{};
    timeout.tv_sec = seconds;
    return setsockopt(fd, SOL_SOCKET, option, &timeout, sizeof(timeout)) == 0;
}

struct IncomingFrame {
    FrameHeader header{};
    std::vector<std::uint8_t> payload;
};

bool receive_frame(int fd, IncomingFrame* frame) {
    FrameHeader wire{};
    if (!read_all(fd, &wire, sizeof(wire))) return false;
    frame->header.magic = le32toh(wire.magic);
    frame->header.version = le16toh(wire.version);
    frame->header.command = le16toh(wire.command);
    frame->header.request_id = le32toh(wire.request_id);
    frame->header.status = static_cast<std::int32_t>(le32toh(static_cast<std::uint32_t>(wire.status)));
    frame->header.payload_size = le32toh(wire.payload_size);
    frame->header.flags = le32toh(wire.flags);
    frame->header.session_id = le64toh(wire.session_id);
    if (frame->header.magic != akdbg::kWireMagic || frame->header.version != akdbg::kWireVersion ||
        frame->header.payload_size > akdbg::kMaxPayload) {
        errno = EPROTO;
        return false;
    }
    frame->payload.resize(frame->header.payload_size);
    return frame->payload.empty() || read_all(fd, frame->payload.data(), frame->payload.size());
}

std::string trim(std::string value) {
    while (!value.empty() && std::isspace(static_cast<unsigned char>(value.front()))) value.erase(value.begin());
    while (!value.empty() && std::isspace(static_cast<unsigned char>(value.back()))) value.pop_back();
    return value;
}

std::string read_file(const std::string& path, std::size_t maximum = 1024U * 1024U) {
    std::ifstream stream(path, std::ios::binary);
    if (!stream) return {};
    std::string result;
    result.resize(maximum);
    stream.read(result.data(), static_cast<std::streamsize>(maximum));
    result.resize(static_cast<std::size_t>(stream.gcount()));
    return result;
}

std::string read_link(const std::string& path) {
    std::vector<char> buffer(4096);
    const ssize_t size = readlink(path.c_str(), buffer.data(), buffer.size() - 1);
    if (size < 0) return {};
    return std::string(buffer.data(), static_cast<std::size_t>(size));
}

bool numeric_name(const char* value) {
    if (!value || !*value) return false;
    for (const char* cursor = value; *cursor; ++cursor) {
        if (!std::isdigit(static_cast<unsigned char>(*cursor))) return false;
    }
    return true;
}

struct ProcessSummary {
    std::int32_t pid = 0;
    std::int32_t tgid = 0;
    std::int32_t ppid = 0;
    std::uint32_t uid = 0;
    std::uint64_t rss_bytes = 0;
    std::uint64_t start_time_ticks = 0;
    std::string state;
    std::string name;
    std::string command_line;
};

std::optional<ProcessSummary> read_process_summary(pid_t pid) {
    const std::string base = "/proc/" + std::to_string(pid);
    const std::string stat_line = read_file(base + "/stat", 256U * 1024U);
    const std::size_t open = stat_line.find('(');
    const std::size_t close = stat_line.rfind(')');
    if (open == std::string::npos || close == std::string::npos || close <= open ||
        close + 2 >= stat_line.size()) {
        return std::nullopt;
    }

    std::istringstream fields(stat_line.substr(close + 2));
    std::vector<std::string> values;
    std::string value;
    while (fields >> value) values.push_back(value);
    if (values.size() <= 21) return std::nullopt;

    ProcessSummary result;
    try {
        result.pid = pid;
        result.tgid = pid;
        result.ppid = static_cast<std::int32_t>(std::stol(values[1]));
        result.start_time_ticks = std::stoull(values[19]);
        const long long rss_pages = std::stoll(values[21]);
        const long page_size = sysconf(_SC_PAGESIZE);
        if (page_size <= 0) return std::nullopt;
        result.rss_bytes = rss_pages > 0
            ? static_cast<std::uint64_t>(rss_pages) * static_cast<std::uint64_t>(page_size)
            : 0;
    } catch (...) {
        return std::nullopt;
    }
    result.state = values[0];
    result.name = stat_line.substr(open + 1, close - open - 1);
    for (char& character : result.name) {
        if (character == '\0' || character == '\n' || character == '\r') character = ' ';
    }
    result.name = trim(result.name);
    result.command_line = read_file(base + "/cmdline", 64U * 1024U);
    for (char& character : result.command_line) {
        if (character == '\0') character = ' ';
    }
    result.command_line = trim(result.command_line);

    const std::string status_contents = read_file(base + "/status", 128U * 1024U);
    if (status_contents.empty()) return std::nullopt;
    std::istringstream status(status_contents);
    std::string status_line;
    bool found_tgid = false;
    bool found_uid = false;
    while (std::getline(status, status_line)) {
        if (status_line.rfind("Tgid:", 0) == 0) {
            try {
                const long parsed = std::stol(trim(status_line.substr(5)));
                if (parsed < 1 || parsed > INT32_MAX) return std::nullopt;
                result.tgid = static_cast<std::int32_t>(parsed);
                found_tgid = true;
            } catch (...) {
                return std::nullopt;
            }
        } else if (status_line.rfind("Uid:", 0) == 0) {
            std::istringstream uid_fields(status_line.substr(4));
            unsigned long parsed = 0;
            if (!(uid_fields >> parsed) || parsed > std::numeric_limits<std::uint32_t>::max()) {
                return std::nullopt;
            }
            result.uid = static_cast<std::uint32_t>(parsed);
            found_uid = true;
        }
    }
    if (!found_tgid || !found_uid) return std::nullopt;
    return result;
}

void write_process_summary(Writer& writer, const ProcessSummary& process) {
    writer.i32(process.pid);
    writer.i32(process.tgid);
    writer.i32(process.ppid);
    writer.u32(process.uid);
    writer.u64(process.rss_bytes);
    writer.u64(process.start_time_ticks);
    writer.string(process.state);
    writer.string(process.name);
    writer.string(process.command_line);
}

std::vector<pid_t> list_task_ids(pid_t pid) {
    std::vector<pid_t> tids;
    const std::string path = "/proc/" + std::to_string(pid) + "/task";
    DIR* directory = opendir(path.c_str());
    if (!directory) return tids;
    while (dirent* entry = readdir(directory)) {
        if (!numeric_name(entry->d_name)) continue;
        const long value = std::strtol(entry->d_name, nullptr, 10);
        if (value < 1 || value > INT32_MAX) continue;
        const auto identity = read_process_summary(static_cast<pid_t>(value));
        if (identity && identity->tgid == pid) tids.push_back(static_cast<pid_t>(value));
    }
    closedir(directory);
    std::sort(tids.begin(), tids.end());
    return tids;
}

struct BreakpointRecord {
    std::uint32_t id = 0;
    std::uint64_t address = 0;
    std::uint32_t type = 0;
    std::uint32_t length = 0;
    bool all_threads = false;
    std::vector<std::pair<pid_t, std::uint32_t>> handles;
};

struct WatchRecord {
    std::uint32_t id = 0;
    std::uint32_t kernel_handle = 0;
    std::uint32_t type = 0;
    std::uint32_t uid = AKDBG_WATCH_UID_ANY;
    std::uint32_t timeout_ms = 60000;
    std::uint32_t flags = 0;
    std::string pattern;
    bool matched = false;
    pid_t matched_pid = -1;
    pid_t matched_tid = -1;
};

class BridgeSession {
public:
    BridgeSession(int client_fd, int device_fd, const akdbg_version& version,
                  const std::vector<std::uint8_t>& token, std::uint64_t session_id)
        : client_fd_(client_fd), device_fd_(device_fd), version_(version), token_(token),
          session_id_(session_id) {}

    ~BridgeSession() { stop(); }

    bool run() {
        if (!set_socket_timeout(client_fd_, SO_RCVTIMEO, kSocketTimeoutSeconds)) return false;
        IncomingFrame frame;
        if (!receive_frame(client_fd_, &frame) ||
            frame.header.command != static_cast<std::uint16_t>(Command::Hello) ||
            frame.header.request_id == 0 || frame.header.flags != 0 || !authenticate(frame.payload)) {
            return false;
        }
        if (!set_socket_timeout(client_fd_, SO_RCVTIMEO, 0)) return true;
        Writer hello;
        hello.u32(akdbg::kWireVersion);
        hello.u32(version_.kernel_abi);
        hello.u32(version_.feature_flags);
        hello.u32(AKDBG_MAX_READ);
        hello.u32(64);
        hello.u32(256);
        struct utsname kernel{};
        hello.string(uname(&kernel) == 0 ? kernel.release : "unknown");
        char model[PROP_VALUE_MAX]{};
        __system_property_get("ro.product.model", model);
        hello.string(model);
        if (!send_response(frame.header, 0, hello)) return true;

        ConnectionStateGuard connection_state;
        if (!connection_state.activate()) {
            std::cerr << "publish connection state failed: " << std::strerror(errno) << '\n';
        }

        event_thread_ = std::thread([this] { event_loop(); });
        while (!g_stop.load() && receive_frame(client_fd_, &frame)) {
            if (frame.header.request_id == 0 || frame.header.flags != 0) break;
            dispatch(frame);
        }
        return true;
    }

private:
    bool authenticate(const std::vector<std::uint8_t>& received) const {
        if (received.size() != token_.size() || token_.size() != akdbg::kAuthTokenSize) return false;
        std::uint8_t difference = 0;
        for (std::size_t index = 0; index < token_.size(); ++index) difference |= token_[index] ^ received[index];
        return difference == 0;
    }

    void dispatch(const IncomingFrame& frame) {
        try {
            Reader reader(frame.payload);
            switch (static_cast<Command>(frame.header.command)) {
                case Command::Ping:
                    reader.done();
                    send_response(frame.header, 0, Writer{});
                    break;
                case Command::ListProcesses:
                    handle_list_processes(frame.header, reader);
                    break;
                case Command::OpenProcess:
                    handle_open_process(frame.header, reader);
                    break;
                case Command::QueryProcess:
                    reader.done();
                    handle_query_process(frame.header);
                    break;
                case Command::ListThreads:
                    reader.done();
                    handle_list_threads(frame.header);
                    break;
                case Command::ListRegions:
                    reader.done();
                    handle_list_regions(frame.header);
                    break;
                case Command::ReadMemory:
                    handle_read_memory(frame.header, reader, 1);
                    break;
                case Command::ReadMemoryEx:
                    handle_read_memory_ex(frame.header, reader);
                    break;
                case Command::QueryAddress:
                    handle_query_address(frame.header, reader);
                    break;
                case Command::SetBreakpoint:
                    handle_set_breakpoint(frame.header, reader);
                    break;
                case Command::ClearBreakpoint:
                    handle_clear_breakpoint(frame.header, reader);
                    break;
                case Command::ListBreakpoints:
                    reader.done();
                    handle_list_breakpoints(frame.header);
                    break;
                case Command::ResumeBreakpoint:
                    handle_resume_breakpoint(frame.header, reader);
                    break;
                case Command::AddWatch:
                    handle_add_watch(frame.header, reader);
                    break;
                case Command::ClearWatch:
                    handle_clear_watch(frame.header, reader);
                    break;
                case Command::ListWatches:
                    reader.done();
                    handle_list_watches(frame.header);
                    break;
                default:
                    send_error(frame.header, -ENOTSUP, "unsupported bridge command");
                    break;
            }
        } catch (const BridgeError& error) {
            send_error(frame.header, error.status(), error.what());
        } catch (const std::exception& error) {
            send_error(frame.header, -EPROTO, error.what());
        }
    }

    void handle_list_processes(const FrameHeader& header, Reader& reader) {
        const bool app_only = reader.u32() != 0;
        reader.done();
        std::vector<ProcessSummary> processes;
        DIR* directory = opendir("/proc");
        if (!directory) {
            send_error(header, -errno, "open /proc");
            return;
        }
        while (dirent* entry = readdir(directory)) {
            if (!numeric_name(entry->d_name)) continue;
            const long value = std::strtol(entry->d_name, nullptr, 10);
            if (value < 1 || value > INT32_MAX) continue;
            auto process = read_process_summary(static_cast<pid_t>(value));
            if (!process) continue;
            if (app_only && (process->uid < 10000 || process->command_line.empty())) continue;
            processes.push_back(std::move(*process));
        }
        closedir(directory);
        std::sort(processes.begin(), processes.end(), [](const ProcessSummary& left, const ProcessSummary& right) {
            if (left.name == right.name) return left.pid < right.pid;
            return left.name < right.name;
        });
        Writer response;
        response.u32(static_cast<std::uint32_t>(processes.size()));
        for (const auto& process : processes) write_process_summary(response, process);
        send_response(header, 0, response);
    }

    void handle_open_process(const FrameHeader& header, Reader& reader) {
        const pid_t pid = reader.i32();
        const std::uint64_t expected_start_time = reader.u64();
        reader.done();
        if (pid < 1) {
            send_error(header, -EINVAL, "invalid process id");
            return;
        }
        const auto summary = read_process_summary(pid);
        if (!summary) {
            send_error(header, -ESRCH, "process not found");
            return;
        }
        if (summary->start_time_ticks != expected_start_time) {
            send_error(header, -ESTALE, "process identity changed before open");
            return;
        }
        const bool changing_target =
            selected_pid_ > 0 &&
            (selected_pid_ != pid || selected_start_time_ != expected_start_time);
        if (changing_target) {
            const int clear_status = clear_all_breakpoints(early_stop_for_pid(pid));
            if (clear_status != 0) {
                send_error(header, clear_status, "clear previous process breakpoints");
                return;
            }
        }
        const auto verified_summary = read_process_summary(pid);
        if (!verified_summary || verified_summary->start_time_ticks != expected_start_time) {
            send_error(header, -ESTALE, "process identity changed while opening");
            return;
        }
        akdbg_process_info info{};
        const int status = query_process(pid, &info);
        if (status != 0) {
            send_error(header, status, "query process");
            return;
        }
        const auto final_summary = read_process_summary(pid);
        if (!final_summary || final_summary->start_time_ticks != expected_start_time) {
            send_error(header, -ESTALE, "process identity changed during kernel query");
            return;
        }
        selected_pid_ = pid;
        selected_start_time_ = expected_start_time;
        Writer response;
        write_process_metadata(response, *final_summary, info);
        if (!selected_summary()) {
            send_error(header, -ESTALE, "process identity changed while serializing metadata");
            return;
        }
        send_response(header, 0, response);
    }

    void handle_query_process(const FrameHeader& header) {
        const auto summary = selected_summary();
        if (!summary) {
            send_error(header, -ESRCH, "selected process exited or PID was reused");
            return;
        }
        akdbg_process_info info{};
        const int status = query_process(selected_pid_, &info);
        if (status != 0) {
            send_error(header, status, "query selected process");
            return;
        }
        const auto final_summary = selected_summary();
        if (!final_summary) {
            send_error(header, -ESTALE, "selected process identity changed during kernel query");
            return;
        }
        Writer response;
        write_process_metadata(response, *final_summary, info);
        if (!selected_summary()) {
            send_error(header, -ESTALE, "selected process identity changed while serializing metadata");
            return;
        }
        send_response(header, 0, response);
    }

    void handle_list_threads(const FrameHeader& header) {
        if (!selected_summary()) {
            send_error(header, -ESRCH, "selected process exited or PID was reused");
            return;
        }
        const auto tids = list_task_ids(selected_pid_);
        struct ThreadRecord {
            pid_t tid;
            std::string state;
            std::string name;
        };
        std::vector<ThreadRecord> threads;
        for (pid_t tid : tids) {
            const auto thread = read_process_summary(tid);
            if (!thread || thread->tgid != selected_pid_) continue;
            threads.push_back({tid, thread->state, thread->name});
        }
        if (!selected_summary()) {
            send_error(header, -ESTALE, "selected process identity changed while listing threads");
            return;
        }
        Writer response;
        response.u32(static_cast<std::uint32_t>(threads.size()));
        for (const auto& thread : threads) {
            response.i32(thread.tid);
            response.string(thread.state);
            response.string(thread.name);
        }
        send_response(header, 0, response);
    }

    void handle_list_regions(const FrameHeader& header) {
        if (!selected_summary()) {
            send_error(header, -ESRCH, "selected process exited or PID was reused");
            return;
        }
        std::ifstream maps("/proc/" + std::to_string(selected_pid_) + "/maps");
        if (!maps) {
            send_error(header, -errno, "open process maps");
            return;
        }
        struct Region {
            std::uint64_t start;
            std::uint64_t end;
            std::uint64_t offset;
            std::uint64_t inode;
            std::string permissions;
            std::string device;
            std::string path;
        };
        std::vector<Region> regions;
        std::string line;
        while (std::getline(maps, line)) {
            std::istringstream stream(line);
            std::string range;
            std::string permissions;
            std::string offset;
            std::string device;
            std::string inode;
            if (!(stream >> range >> permissions >> offset >> device >> inode)) continue;
            const std::size_t separator = range.find('-');
            if (separator == std::string::npos) continue;
            std::string mapped_path;
            std::getline(stream, mapped_path);
            try {
                regions.push_back({
                    std::stoull(range.substr(0, separator), nullptr, 16),
                    std::stoull(range.substr(separator + 1), nullptr, 16),
                    std::stoull(offset, nullptr, 16),
                    std::stoull(inode),
                    permissions,
                    device,
                    trim(mapped_path),
                });
            } catch (...) {}
        }
        if (!selected_summary()) {
            send_error(header, -ESTALE, "selected process identity changed while reading maps");
            return;
        }
        Writer response;
        response.u32(static_cast<std::uint32_t>(regions.size()));
        for (const auto& region : regions) {
            response.u64(region.start);
            response.u64(region.end);
            response.u64(region.offset);
            response.u64(region.inode);
            response.string(region.permissions);
            response.string(region.device);
            response.string(region.path);
        }
        send_response(header, 0, response);
    }

    void handle_read_memory_ex(const FrameHeader& header, Reader& reader) {
        const std::uint64_t address = reader.u64();
        const std::uint32_t length = reader.u32();
        const std::uint32_t method = reader.u32();
        reader.done();
        handle_read_memory_common(header, address, length, method);
    }

    void handle_read_memory(const FrameHeader& header, Reader& reader, std::uint32_t method) {
        const std::uint64_t address = reader.u64();
        const std::uint32_t length = reader.u32();
        reader.done();
        handle_read_memory_common(header, address, length, method);
    }

    void handle_read_memory_common(const FrameHeader& header, std::uint64_t address, std::uint32_t length, std::uint32_t method) {
        if (!selected_summary()) {
            send_error(header, -ESRCH, "selected process exited or PID was reused");
            return;
        }
        if (length == 0 || length > AKDBG_MAX_READ) {
            send_error(header, -EINVAL, "invalid memory read length");
            return;
        }
        if (address > std::numeric_limits<std::uint64_t>::max() - (length - 1U)) {
            send_error(header, -EOVERFLOW, "memory range wraps the 64-bit address space");
            return;
        }
        if (method != 1 && method != 2) {
            send_error(header, -EINVAL, "unsupported memory read method");
            return;
        }
        std::vector<std::uint8_t> data(length);
        std::uint32_t bytes_read = 0;
        if (method == 1) {
            akdbg_read_memory request{};
            initialize_header(request.hdr, AKDBG_CMD_READ_MEMORY);
            request.pid = selected_pid_;
            request.address = address;
            request.user_buffer = reinterpret_cast<std::uintptr_t>(data.data());
            request.length = length;
            if (ioctl(device_fd_, AKDBG_IOC_READ_MEMORY, &request) != 0) {
                send_error(header, -errno, "kernel read process memory");
                return;
            }
            if (request.bytes_read > length || request.bytes_read > data.size()) {
                send_error(header, -EOVERFLOW, "kernel returned an invalid memory length");
                return;
            }
            bytes_read = request.bytes_read;
        } else {
            const auto status = read_memory_process_vm(address, data);
            if (!status) {
                send_error(header, status.error_status, status.message.c_str());
                return;
            }
            bytes_read = status.bytes_read;
        }
        if (!selected_summary()) {
            send_error(header, -ESTALE, "selected process identity changed during memory read");
            return;
        }
        Writer response;
        response.u64(address);
        response.u32(bytes_read);
        response.bytes(data.data(), bytes_read);
        send_response(header, 0, response);
    }

    struct ReadProcessVmStatus {
        bool ok;
        std::uint32_t bytes_read;
        int error_status;
        std::string message;

        explicit operator bool() const { return ok; }
    };

    ReadProcessVmStatus read_memory_process_vm(std::uint64_t address, std::vector<std::uint8_t>& data) const {
        struct iovec local {
            data.data(), data.size()
        };
        struct iovec remote {
            reinterpret_cast<void*>(static_cast<std::uintptr_t>(address)), data.size()
        };
        errno = 0;
        const long result = syscall(SYS_process_vm_readv, selected_pid_, &local, 1, &remote, 1, 0);
        if (result < 0) {
            return {false, 0, -errno, "process_vm_readv process memory"};
        }
        if (static_cast<unsigned long>(result) > data.size()) {
            return {false, 0, -EOVERFLOW, "process_vm_readv returned an invalid memory length"};
        }
        return {true, static_cast<std::uint32_t>(result), 0, {}};
    }

    void handle_query_address(const FrameHeader& header, Reader& reader) {
        const std::uint64_t address = reader.u64();
        reader.done();
        if (!selected_summary()) {
            send_error(header, -ESRCH, "selected process exited or PID was reused");
            return;
        }
        akdbg_address_info request{};
        initialize_header(request.hdr, AKDBG_CMD_QUERY_ADDRESS);
        request.pid = selected_pid_;
        request.address = address;
        if (ioctl(device_fd_, AKDBG_IOC_QUERY_ADDRESS, &request) != 0) {
            send_error(header, -errno, "query process address");
            return;
        }
        if (!selected_summary()) {
            send_error(header, -ESTALE, "selected process identity changed during address query");
            return;
        }
        Writer response;
        response.u64(request.address);
        response.u32(request.mapped);
        response.u64(request.vma_start);
        response.u64(request.vma_end);
        response.u64(request.vm_flags);
        send_response(header, 0, response);
    }

    void handle_set_breakpoint(const FrameHeader& header, Reader& reader) {
        const std::uint64_t address = reader.u64();
        const std::uint32_t type = reader.u32();
        const std::uint32_t length = reader.u32();
        const bool all_threads = reader.u32() != 0;
        reader.done();
        if (!selected_summary()) {
            send_error(header, -ESRCH, "selected process exited or PID was reused");
            return;
        }
        if (address == 0 || (type < AKDBG_BP_EXECUTE || type > AKDBG_BP_READWRITE) ||
            (length != 1 && length != 2 && length != 4 && length != 8)) {
            send_error(header, -EINVAL, "invalid hardware breakpoint parameters");
            return;
        }
        std::vector<pid_t> tids = all_threads ? list_task_ids(selected_pid_) : std::vector<pid_t>{selected_pid_};
        if (tids.empty()) {
            send_error(header, -ESRCH, "process has no available threads");
            return;
        }

        BreakpointRecord record;
        int failure = 0;
        int rollback_failure = 0;
        {
            std::lock_guard<std::mutex> lock(breakpoints_mutex_);
            record.id = next_logical_id_++;
            record.address = address;
            record.type = type;
            record.length = length;
            record.all_threads = all_threads;
            for (pid_t tid : tids) {
                const auto before = read_process_summary(tid);
                if (!before || before->tgid != selected_pid_ || !selected_summary()) {
                    failure = -ESTALE;
                    break;
                }
                akdbg_breakpoint_request request{};
                initialize_header(request.hdr, AKDBG_CMD_SET_BREAKPOINT);
                request.tid = tid;
                request.type = type;
                request.address = address;
                request.length = length;
                if (ioctl(device_fd_, AKDBG_IOC_SET_BREAKPOINT, &request) != 0) {
                    failure = -errno;
                    break;
                }
                record.handles.emplace_back(tid, request.handle);
                handle_to_logical_[request.handle] = record.id;
                const auto after = read_process_summary(tid);
                if (!after || after->tgid != selected_pid_ ||
                    after->start_time_ticks != before->start_time_ticks || !selected_summary()) {
                    failure = -ESTALE;
                    break;
                }
            }
            if (failure != 0) {
                rollback_failure = clear_kernel_handles(record, false);
                if (!record.handles.empty()) breakpoints_[record.id] = record;
            } else {
                breakpoints_[record.id] = record;
            }
        }
        if (failure != 0) {
            if (rollback_failure != 0 || !record.handles.empty()) {
                send_error(header, rollback_failure != 0 ? rollback_failure : -EUCLEAN,
                           "breakpoint rollback incomplete; retained logical breakpoint " +
                               std::to_string(record.id));
            } else {
                send_error(header, failure, "install hardware breakpoint");
            }
            return;
        }
        Writer response;
        write_breakpoint(response, record);
        send_response(header, 0, response);
    }

    void handle_clear_breakpoint(const FrameHeader& header, Reader& reader) {
        const std::uint32_t id = reader.u32();
        reader.done();
        int status = 0;
        bool found = false;
        {
            std::lock_guard<std::mutex> lock(breakpoints_mutex_);
            auto existing = breakpoints_.find(id);
            if (existing != breakpoints_.end()) {
                found = true;
                status = clear_kernel_handles(existing->second, true);
                if (existing->second.handles.empty()) breakpoints_.erase(existing);
            }
        }
        if (!found) {
            send_error(header, -ENOENT, "logical breakpoint not found");
            return;
        }
        if (status != 0) {
            send_error(header, status, "clear hardware breakpoint");
            return;
        }
        send_response(header, 0, Writer{});
    }

    void handle_list_breakpoints(const FrameHeader& header) {
        std::vector<BreakpointRecord> snapshot;
        {
            std::lock_guard<std::mutex> lock(breakpoints_mutex_);
            snapshot.reserve(breakpoints_.size());
            for (const auto& [id, breakpoint] : breakpoints_) {
                (void)id;
                snapshot.push_back(breakpoint);
            }
        }
        Writer response;
        response.u32(static_cast<std::uint32_t>(snapshot.size()));
        for (const auto& breakpoint : snapshot) write_breakpoint(response, breakpoint);
        send_response(header, 0, response);
    }

    void handle_resume_breakpoint(const FrameHeader& header, Reader& reader) {
        const std::uint32_t logical_id = reader.u32();
        const pid_t tid = reader.i32();
        const std::uint32_t action = reader.u32();
        reader.done();
        if (!selected_summary()) {
            send_error(header, -ESRCH, "selected process exited or PID was reused");
            return;
        }
        if (action != AKDBG_RESUME_CONTINUE && action != AKDBG_RESUME_SINGLE_STEP) {
            send_error(header, -EINVAL, "invalid resume action");
            return;
        }

        using ResumeTarget = std::pair<std::pair<std::uint32_t, pid_t>, std::uint32_t>;
        std::vector<ResumeTarget> targets;
        {
            std::lock_guard<std::mutex> lock(breakpoints_mutex_);
            const auto key = std::make_pair(logical_id, tid);
            const auto requested_retained = retained_handles_.find(key);
            if (action == AKDBG_RESUME_CONTINUE &&
                requested_retained != retained_handles_.end()) {
                /*
                 * One process-wide logical breakpoint may have stopped several
                 * TIDs before it was removed. A single Continue releases every
                 * retained stop from that deleted logical breakpoint.
                 */
                for (const auto& [retained_key, retained_handle] : retained_handles_) {
                    if (retained_key.first != logical_id) continue;
                    const auto stopped = stopped_handles_.find(retained_key);
                    if (stopped != stopped_handles_.end() &&
                        stopped->second == retained_handle)
                        targets.emplace_back(retained_key, retained_handle);
                }
            } else {
                const auto stopped = stopped_handles_.find(key);
                if (stopped != stopped_handles_.end())
                    targets.emplace_back(key, stopped->second);
                const auto breakpoint = breakpoints_.find(logical_id);
                if (targets.empty() && breakpoint != breakpoints_.end()) {
                    const auto target = std::find_if(
                        breakpoint->second.handles.begin(), breakpoint->second.handles.end(),
                        [tid](const auto& item) { return item.first == tid; });
                    if (target != breakpoint->second.handles.end())
                        targets.emplace_back(key, target->second);
                }
            }
        }
        if (targets.empty()) {
            send_error(header, -ENOENT, "stopped breakpoint thread handle not found");
            return;
        }

        int first_error = 0;
        for (const auto& [key, handle] : targets) {
            akdbg_breakpoint_resume request{};
            initialize_header(request.hdr, AKDBG_CMD_RESUME_BREAKPOINT);
            request.handle = handle;
            request.action = action;
            int result;
            do {
                result = ioctl(device_fd_, AKDBG_IOC_RESUME_BREAKPOINT, &request);
            } while (result != 0 && errno == EINTR);
            if (result != 0) {
                if (first_error == 0) first_error = -errno;
                continue;
            }
            std::lock_guard<std::mutex> lock(breakpoints_mutex_);
            stopped_handles_.erase(key);
            const auto retained = retained_handles_.find(key);
            if (action == AKDBG_RESUME_CONTINUE &&
                retained != retained_handles_.end() &&
                retained->second == handle) {
                retained_handles_.erase(retained);
                handle_to_logical_.erase(handle);
            }
        }
        if (first_error != 0) {
            send_error(header, first_error, action == AKDBG_RESUME_CONTINUE
                ? "continue stopped breakpoint thread"
                : "single-step stopped breakpoint thread");
            return;
        }
        send_response(header, 0, Writer{});
    }

    void handle_add_watch(const FrameHeader& header, Reader& reader) {
        const std::uint32_t type = reader.u32();
        const std::uint32_t uid = reader.u32();
        const std::uint32_t timeout_ms = reader.u32();
        const std::uint32_t flags = reader.u32();
        const std::string pattern = reader.string();
        reader.done();
        if (type < AKDBG_WATCH_EXEC || type > AKDBG_WATCH_LIBRARY || pattern.empty() ||
            pattern.size() >= AKDBG_WATCH_PATTERN_LEN ||
            (flags & ~AKDBG_WATCH_ALLOW_EXTERNAL_DEBUGGER) != 0 ||
            timeout_ms < AKDBG_WATCH_TIMEOUT_MIN_MS ||
            timeout_ms > AKDBG_WATCH_TIMEOUT_MAX_MS) {
            send_error(header, -EINVAL, "invalid early-attach rule");
            return;
        }

        akdbg_watch_request request{};
        initialize_header(request.hdr, AKDBG_CMD_ADD_WATCH);
        request.type = type;
        request.uid = uid;
        request.timeout_ms = timeout_ms;
        request.flags = flags;
        std::memcpy(request.pattern, pattern.data(), pattern.size());
        if (ioctl(device_fd_, AKDBG_IOC_ADD_WATCH, &request) != 0) {
            send_error(header, -errno, "add early-attach rule");
            return;
        }

        WatchRecord record;
        {
            std::lock_guard<std::mutex> lock(breakpoints_mutex_);
            record.id = next_logical_id_++;
            record.kernel_handle = request.handle;
            record.type = type;
            record.uid = uid;
            record.timeout_ms = timeout_ms;
            record.flags = flags;
            record.pattern = pattern;
            watches_[record.id] = record;
            watch_handle_to_logical_[record.kernel_handle] = record.id;
        }
        Writer response;
        write_watch(response, record);
        send_response(header, 0, response);
    }

    void handle_clear_watch(const FrameHeader& header, Reader& reader) {
        const std::uint32_t id = reader.u32();
        reader.done();
        WatchRecord record;
        {
            std::lock_guard<std::mutex> lock(breakpoints_mutex_);
            const auto existing = watches_.find(id);
            if (existing == watches_.end()) {
                send_error(header, -ENOENT, "early-attach rule not found");
                return;
            }
            record = existing->second;
        }
        akdbg_watch_clear request{};
        initialize_header(request.hdr, AKDBG_CMD_CLEAR_WATCH);
        request.handle = record.kernel_handle;
        if (ioctl(device_fd_, AKDBG_IOC_CLEAR_WATCH, &request) != 0 && errno != ENOENT) {
            send_error(header, -errno, "clear early-attach rule");
            return;
        }
        {
            std::lock_guard<std::mutex> lock(breakpoints_mutex_);
            watches_.erase(id);
            watch_handle_to_logical_.erase(record.kernel_handle);
        }
        send_response(header, 0, Writer{});
    }

    void handle_list_watches(const FrameHeader& header) {
        std::vector<WatchRecord> snapshot;
        {
            std::lock_guard<std::mutex> lock(breakpoints_mutex_);
            snapshot.reserve(watches_.size());
            for (const auto& [id, watch] : watches_) {
                (void)id;
                snapshot.push_back(watch);
            }
        }
        Writer response;
        response.u32(static_cast<std::uint32_t>(snapshot.size()));
        for (const auto& watch : snapshot) write_watch(response, watch);
        send_response(header, 0, response);
    }

    std::optional<ProcessSummary> selected_summary() const {
        if (selected_pid_ < 1) return std::nullopt;
        auto process = read_process_summary(selected_pid_);
        if (!process || process->start_time_ticks != selected_start_time_) return std::nullopt;
        return process;
    }

    int query_process(pid_t pid, akdbg_process_info* info) const {
        initialize_header(info->hdr, AKDBG_CMD_QUERY_PROCESS);
        info->pid = pid;
        if (ioctl(device_fd_, AKDBG_IOC_QUERY_PROCESS, info) != 0) return -errno;
        if (info->pid != pid || info->tgid != pid) return -EPROTO;
        return 0;
    }

    void write_process_metadata(Writer& writer, const ProcessSummary& summary,
                                const akdbg_process_info& info) const {
        write_process_summary(writer, summary);
        writer.u32(static_cast<std::uint32_t>(list_task_ids(summary.pid).size()));
        writer.u64(info.mm_cookie);
        writer.u64(info.pgd_phys);
        writer.u64(info.start_code);
        writer.u64(info.end_code);
        writer.u64(info.start_data);
        writer.u64(info.end_data);
        writer.u64(info.start_brk);
        writer.u64(info.brk);
        writer.u64(info.start_stack);
        const std::string base = "/proc/" + std::to_string(summary.pid);
        writer.string(read_link(base + "/exe"));
        writer.string(trim(read_file(base + "/attr/current", 4096)));
    }

    static void initialize_header(akdbg_header& header, std::uint32_t command) {
        header.magic = AKDBG_PROTOCOL_MAGIC;
        header.abi_version = AKDBG_ABI_VERSION;
        header.command = command;
    }

    static void write_breakpoint(Writer& writer, const BreakpointRecord& breakpoint) {
        writer.u32(breakpoint.id);
        writer.u64(breakpoint.address);
        writer.u32(breakpoint.type);
        writer.u32(breakpoint.length);
        writer.u32(breakpoint.all_threads ? 1 : 0);
        writer.u32(static_cast<std::uint32_t>(breakpoint.handles.size()));
        for (const auto& [tid, handle] : breakpoint.handles) {
            (void)handle;
            writer.i32(tid);
        }
    }

    static void write_watch(Writer& writer, const WatchRecord& watch) {
        writer.u32(watch.id);
        writer.u32(watch.type);
        writer.u32(watch.uid);
        writer.u32(watch.timeout_ms);
        writer.u32(watch.flags);
        writer.u32(watch.matched ? 1 : 0);
        writer.i32(watch.matched_pid);
        writer.i32(watch.matched_tid);
        writer.string(watch.pattern);
    }

    std::uint32_t early_stop_for_pid(pid_t pid) {
        std::lock_guard<std::mutex> lock(breakpoints_mutex_);
        for (const auto& [id, watch] : watches_)
            if (watch.matched && watch.matched_pid == pid)
                return id;
        return 0;
    }

    int clear_kernel_handles(BreakpointRecord& breakpoint, bool keep_stopped) {
        int first_error = 0;
        std::vector<std::pair<pid_t, std::uint32_t>> remaining;
        for (const auto& [tid, handle] : breakpoint.handles) {
            const auto key = std::make_pair(breakpoint.id, tid);
            akdbg_breakpoint_clear request{};
            initialize_header(request.hdr, AKDBG_CMD_CLEAR_BREAKPOINT);
            request.handle = handle;
            request.flags = keep_stopped ? AKDBG_CLEAR_PRESERVE_STOPPED : 0;
            int result = 0;
            do {
                result = ioctl(device_fd_, AKDBG_IOC_CLEAR_BREAKPOINT, &request);
            } while (result != 0 && errno == EINTR);
            const int saved_errno = result == 0 ? 0 : errno;
            if (result == 0 || saved_errno == ENOENT) {
                if (result == 0 &&
                    (request.flags & AKDBG_CLEAR_STOP_RETAINED) != 0) {
                    retained_handles_[key] = handle;
                } else {
                    stopped_handles_.erase(key);
                    retained_handles_.erase(key);
                    handle_to_logical_.erase(handle);
                }
            } else {
                remaining.emplace_back(tid, handle);
                if (first_error == 0) first_error = -saved_errno;
            }
        }
        breakpoint.handles = std::move(remaining);
        return first_error;
    }

    int clear_all_breakpoints(std::uint32_t preserve_logical_id = 0) {
        std::lock_guard<std::mutex> lock(breakpoints_mutex_);
        int first_error = 0;
        for (auto current = breakpoints_.begin(); current != breakpoints_.end();) {
            const int status = clear_kernel_handles(current->second, false);
            if (status != 0 && first_error == 0) first_error = status;
            if (current->second.handles.empty()) {
                current = breakpoints_.erase(current);
            } else {
                ++current;
            }
        }
        for (auto current = retained_handles_.begin(); current != retained_handles_.end();) {
            if (current->first.first == preserve_logical_id) {
                ++current;
                continue;
            }
            akdbg_breakpoint_clear request{};
            initialize_header(request.hdr, AKDBG_CMD_CLEAR_BREAKPOINT);
            request.handle = current->second;
            request.flags = 0;
            int result;
            do {
                result = ioctl(device_fd_, AKDBG_IOC_CLEAR_BREAKPOINT, &request);
            } while (result != 0 && errno == EINTR);
            const int saved_errno = result == 0 ? 0 : errno;
            if (result == 0 || saved_errno == ENOENT) {
                const auto handle = current->second;
                stopped_handles_.erase(current->first);
                handle_to_logical_.erase(handle);
                current = retained_handles_.erase(current);
            } else {
                if (first_error == 0) first_error = -saved_errno;
                ++current;
            }
        }
        return first_error;
    }

    int clear_all_watches() {
        std::vector<WatchRecord> snapshot;
        {
            std::lock_guard<std::mutex> lock(breakpoints_mutex_);
            for (const auto& [id, watch] : watches_) {
                (void)id;
                snapshot.push_back(watch);
            }
        }
        int first_error = 0;
        for (const auto& watch : snapshot) {
            akdbg_watch_clear request{};
            initialize_header(request.hdr, AKDBG_CMD_CLEAR_WATCH);
            request.handle = watch.kernel_handle;
            int result;
            do {
                result = ioctl(device_fd_, AKDBG_IOC_CLEAR_WATCH, &request);
            } while (result != 0 && errno == EINTR);
            if (result != 0 && errno != ENOENT && first_error == 0)
                first_error = -errno;
        }
        std::lock_guard<std::mutex> lock(breakpoints_mutex_);
        watches_.clear();
        watch_handle_to_logical_.clear();
        return first_error;
    }

    void event_loop() {
        while (!stopping_.load() && !g_stop.load()) {
            pollfd descriptor{device_fd_, POLLIN, 0};
            const int ready = poll(&descriptor, 1, 250);
            if (ready < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (ready == 0 || (descriptor.revents & POLLIN) == 0) continue;
            akdbg_event event{};
            const ssize_t size = read(device_fd_, &event, sizeof(event));
            if (size != static_cast<ssize_t>(sizeof(event))) continue;
            if (event.event_flags & AKDBG_EVENT_WATCH_EXPIRED) {
                akdbg_watch_clear clear_request{};
                initialize_header(clear_request.hdr, AKDBG_CMD_CLEAR_WATCH);
                clear_request.handle = event.rule_handle;
                int clear_result;
                do {
                    clear_result = ioctl(device_fd_, AKDBG_IOC_CLEAR_WATCH, &clear_request);
                } while (clear_result != 0 && errno == EINTR);
                if (clear_result != 0 && errno != ENOENT)
                    std::cerr << "failed to retire expired early-attach rule: "
                              << std::strerror(errno) << '\n';
                std::uint32_t logical_id = 0;
                {
                    std::lock_guard<std::mutex> lock(breakpoints_mutex_);
                    const auto watched = watch_handle_to_logical_.find(event.rule_handle);
                    if (watched == watch_handle_to_logical_.end()) continue;
                    logical_id = watched->second;
                    watches_.erase(logical_id);
                    watch_handle_to_logical_.erase(watched);
                }
                Writer payload;
                payload.u32(logical_id);
                payload.u64(event.sequence);
                if (!send_frame(Command::WatchExpired, 0, 0, akdbg::kEventFlag, payload)) break;
                continue;
            }
            std::uint32_t logical_id = 0;
            std::uint64_t process_start_time = 0;
            {
                std::lock_guard<std::mutex> lock(breakpoints_mutex_);
                if (event.event_flags & AKDBG_EVENT_EARLY_STOP) {
                    const auto existing_stop = handle_to_logical_.find(event.handle);
                    if (existing_stop != handle_to_logical_.end()) {
                        logical_id = existing_stop->second;
                    } else {
                        const auto watched = watch_handle_to_logical_.find(event.rule_handle);
                        if (watched == watch_handle_to_logical_.end()) continue;
                        logical_id = watched->second;
                        handle_to_logical_[event.handle] = logical_id;
                    }
                    const auto record = watches_.find(logical_id);
                    if (record != watches_.end()) {
                        record->second.matched = true;
                        record->second.matched_pid = event.pid;
                        record->second.matched_tid = event.tid;
                    }
                } else {
                    const auto mapped = handle_to_logical_.find(event.handle);
                    if (mapped == handle_to_logical_.end()) continue;
                    logical_id = mapped->second;
                }
                const auto key = std::make_pair(logical_id, event.tid);
                if (event.event_flags & AKDBG_EVENT_STOPPED) {
                    stopped_handles_[key] = event.handle;
                    if (event.event_flags & AKDBG_EVENT_EARLY_STOP)
                        retained_handles_[key] = event.handle;
                }
                if (event.event_flags & (AKDBG_EVENT_AUTO_RESUMED |
                                         AKDBG_EVENT_EXTERNAL_DEBUGGER_HANDOFF)) {
                    stopped_handles_.erase(key);
                    retained_handles_.erase(key);
                    handle_to_logical_.erase(event.handle);
                }
            }
            const auto summary = read_process_summary(event.pid);
            if (summary) process_start_time = summary->start_time_ticks;
            Writer payload;
            payload.u32(logical_id);
            payload.u64(event.sequence);
            payload.u64(event.timestamp_ns);
            payload.u64(event.address);
            payload.u64(event.pc);
            payload.u64(event.sp);
            payload.i32(event.pid);
            payload.i32(event.tid);
            payload.u32(event.type);
            payload.u32(event.event_flags);
            payload.u32(event.reg_flags);
            payload.u32(AKDBG_GP_REG_COUNT);
            for (std::uint32_t index = 0; index < AKDBG_GP_REG_COUNT; ++index)
                payload.u64(event.regs[index]);
            payload.u64(event.pstate);
            payload.u32(event.rule_handle);
            payload.u32(event.stop_reason);
            payload.u64(process_start_time);
            if (!send_frame(Command::BreakpointHit, 0, 0, akdbg::kEventFlag, payload)) break;
        }
    }

    bool send_response(const FrameHeader& request, std::int32_t status, const Writer& payload) {
        return send_frame(static_cast<Command>(request.command), request.request_id, status,
                          akdbg::kResponseFlag, payload);
    }

    bool send_error(const FrameHeader& request, std::int32_t status, const std::string& operation) {
        Writer payload;
        std::string message = operation;
        if (status < 0) message += ": " + std::string(std::strerror(-status));
        payload.string(message);
        return send_response(request, status, payload);
    }

    bool send_frame(Command command, std::uint32_t request_id, std::int32_t status,
                    std::uint32_t flags, const Writer& payload) {
        if (payload.data().size() > akdbg::kMaxPayload) return false;
        FrameHeader header{};
        header.magic = htole32(akdbg::kWireMagic);
        header.version = htole16(akdbg::kWireVersion);
        header.command = htole16(static_cast<std::uint16_t>(command));
        header.request_id = htole32(request_id);
        header.status = static_cast<std::int32_t>(htole32(static_cast<std::uint32_t>(status)));
        header.payload_size = htole32(static_cast<std::uint32_t>(payload.data().size()));
        header.flags = htole32(flags);
        header.session_id = htole64(session_id_);
        bool sent = false;
        {
            std::lock_guard<std::mutex> lock(send_mutex_);
            sent = write_all(client_fd_, &header, sizeof(header)) &&
                   (payload.data().empty() ||
                    write_all(client_fd_, payload.data().data(), payload.data().size()));
        }
        if (!sent) {
            stopping_.store(true);
            shutdown(client_fd_, SHUT_RDWR);
        }
        return sent;
    }

    void stop() {
        if (stop_called_.exchange(true)) return;
        stopping_.store(true);
        shutdown(client_fd_, SHUT_RDWR);
        const int clear_status = clear_all_breakpoints();
        if (clear_status != 0) {
            std::cerr << "failed to clear all hardware breakpoints: "
                      << std::strerror(-clear_status) << '\n';
        }
        const int watch_status = clear_all_watches();
        if (watch_status != 0) {
            std::cerr << "failed to clear early-attach rules: "
                      << std::strerror(-watch_status) << '\n';
        }
        if (event_thread_.joinable()) event_thread_.join();
    }

    int client_fd_;
    int device_fd_;
    akdbg_version version_{};
    std::vector<std::uint8_t> token_;
    std::uint64_t session_id_;
    pid_t selected_pid_ = -1;
    std::uint64_t selected_start_time_ = 0;
    std::atomic<bool> stopping_{false};
    std::atomic<bool> stop_called_{false};
    std::thread event_thread_;
    std::mutex send_mutex_;
    std::mutex breakpoints_mutex_;
    std::uint32_t next_logical_id_ = 1;
    std::map<std::uint32_t, BreakpointRecord> breakpoints_;
    std::unordered_map<std::uint32_t, std::uint32_t> handle_to_logical_;
    std::map<std::pair<std::uint32_t, pid_t>, std::uint32_t> stopped_handles_;
    std::map<std::pair<std::uint32_t, pid_t>, std::uint32_t> retained_handles_;
    std::map<std::uint32_t, WatchRecord> watches_;
    std::unordered_map<std::uint32_t, std::uint32_t> watch_handle_to_logical_;
};

bool safe_socket_name(const std::string& value) {
    if (value.rfind("kerneldbg_", 0) != 0 || value.size() != 26) return false;
    return std::all_of(value.begin() + 10, value.end(), [](char character) {
        return std::isdigit(static_cast<unsigned char>(character)) ||
               (character >= 'a' && character <= 'f');
    });
}

bool safe_tmp_path(const std::string& value) {
    if (value.rfind("/data/local/tmp/", 0) != 0 || value.size() > 240) return false;
    return std::all_of(value.begin() + 16, value.end(), [](char character) {
        return std::isalnum(static_cast<unsigned char>(character)) || character == '.' ||
               character == '_' || character == '-';
    });
}

std::optional<std::vector<std::uint8_t>> read_token(const std::string& path) {
    const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return std::nullopt;
    struct stat metadata{};
    if (fstat(fd, &metadata) != 0 || !S_ISREG(metadata.st_mode) || metadata.st_uid != 0 ||
        (metadata.st_mode & 0077) != 0 || metadata.st_size != akdbg::kAuthTokenSize) {
        close(fd);
        unlink(path.c_str());
        return std::nullopt;
    }
    std::vector<std::uint8_t> token(akdbg::kAuthTokenSize);
    std::size_t offset = 0;
    while (offset < token.size()) {
        const ssize_t result = read(fd, token.data() + offset, token.size() - offset);
        if (result < 0 && errno == EINTR) continue;
        if (result <= 0) {
            close(fd);
            unlink(path.c_str());
            return std::nullopt;
        }
        offset += static_cast<std::size_t>(result);
    }
    close(fd);
    unlink(path.c_str());
    return token;
}

int daemonize(const std::string& log_path) {
    const pid_t first = fork();
    if (first < 0) return -1;
    if (first > 0) return 1;
    if (setsid() < 0) _exit(120);
    const pid_t second = fork();
    if (second < 0) _exit(121);
    if (second > 0) _exit(0);
    umask(0077);
    chdir("/");
    const int null_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    const int log_fd =
        open(log_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (null_fd >= 0) {
        dup2(null_fd, STDIN_FILENO);
        close(null_fd);
    }
    if (log_fd >= 0) {
        dup2(log_fd, STDOUT_FILENO);
        dup2(log_fd, STDERR_FILENO);
        close(log_fd);
    }
    return 0;
}

int acquire_bridge_lock() {
    const int lock_fd =
        open(kBridgeLockPath, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (lock_fd < 0) return -1;
    struct stat metadata{};
    if (fstat(lock_fd, &metadata) != 0 || !S_ISREG(metadata.st_mode) ||
        flock(lock_fd, LOCK_EX | LOCK_NB) != 0) {
        const int saved_errno = errno == 0 ? EINVAL : errno;
        close(lock_fd);
        errno = saved_errno;
        return -1;
    }
    fchmod(lock_fd, 0600);
    return lock_fd;
}

bool write_pid_file(const std::string& path) {
    const int fd =
        open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) return false;
    const std::string value = std::to_string(getpid()) + "\n";
    std::size_t offset = 0;
    while (offset < value.size()) {
        const ssize_t written = write(fd, value.data() + offset, value.size() - offset);
        if (written < 0) {
            if (errno == EINTR) continue;
            close(fd);
            unlink(path.c_str());
            return false;
        }
        if (written == 0) {
            close(fd);
            unlink(path.c_str());
            errno = EIO;
            return false;
        }
        offset += static_cast<std::size_t>(written);
    }
    const bool success = fsync(fd) == 0;
    close(fd);
    if (!success) unlink(path.c_str());
    return success;
}

class PidFileGuard {
public:
    explicit PidFileGuard(std::string path) : path_(std::move(path)) {}
    ~PidFileGuard() { unlink(path_.c_str()); }
    PidFileGuard(const PidFileGuard&) = delete;
    PidFileGuard& operator=(const PidFileGuard&) = delete;

private:
    std::string path_;
};

bool allowed_peer(int client_fd) {
    ucred credentials{};
    socklen_t size = sizeof(credentials);
    if (getsockopt(client_fd, SOL_SOCKET, SO_PEERCRED, &credentials, &size) != 0 ||
        size != sizeof(credentials)) {
        return false;
    }
    return credentials.uid == 0 || credentials.uid == 2000;
}

int create_server(const std::string& socket_name) {
    const int server = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (server < 0) return -1;
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    address.sun_path[0] = '\0';
    std::memcpy(address.sun_path + 1, socket_name.data(), socket_name.size());
    const socklen_t size = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + 1 + socket_name.size());
    if (bind(server, reinterpret_cast<sockaddr*>(&address), size) != 0 || listen(server, 1) != 0) {
        close(server);
        return -1;
    }
    return server;
}

}  // namespace

int main(int argc, char** argv) {
    std::string socket_name;
    std::string token_path;
    std::string log_path;
    std::string pid_path;
    for (int index = 1; index + 1 < argc; index += 2) {
        const std::string option = argv[index];
        if (option == "--socket") socket_name = argv[index + 1];
        else if (option == "--token-file") token_path = argv[index + 1];
        else if (option == "--log-file") log_path = argv[index + 1];
        else if (option == "--pid-file") pid_path = argv[index + 1];
        else return 2;
    }
    if (argc != 9 || !safe_socket_name(socket_name) || !safe_tmp_path(token_path) ||
        !safe_tmp_path(log_path) || !safe_tmp_path(pid_path) || token_path == log_path ||
        token_path == pid_path || log_path == pid_path) {
        std::cerr << "invalid bridge arguments\n";
        return 2;
    }
    const int lock_fd = acquire_bridge_lock();
    if (lock_fd < 0) {
        std::cerr << "another AKDBG bridge is active or the lock is unsafe: "
                  << std::strerror(errno) << '\n';
        return 15;
    }
    auto token = read_token(token_path);
    if (!token) {
        std::cerr << "invalid authentication token\n";
        close(lock_fd);
        return 3;
    }
    std::uint64_t session_id = 0;
    std::memcpy(&session_id, token->data(), sizeof(session_id));
    const int daemon_result = daemonize(log_path);
    if (daemon_result != 0) return daemon_result < 0 ? 4 : 0;
    if (!write_pid_file(pid_path)) {
        std::cerr << "write pid file failed: " << std::strerror(errno) << '\n';
        close(lock_fd);
        return 5;
    }
    PidFileGuard pid_file_guard(pid_path);

    struct sigaction ignored_action{};
    ignored_action.sa_handler = SIG_IGN;
    sigemptyset(&ignored_action.sa_mask);
    sigaction(SIGPIPE, &ignored_action, nullptr);
    struct sigaction stop_action{};
    stop_action.sa_handler = signal_handler;
    sigemptyset(&stop_action.sa_mask);
    stop_action.sa_flags = 0;
    sigaction(SIGTERM, &stop_action, nullptr);
    sigaction(SIGINT, &stop_action, nullptr);

    const int device_fd = open("/dev/akdbg", O_RDWR | O_CLOEXEC | O_NONBLOCK);
    if (device_fd < 0) {
        std::cerr << "open /dev/akdbg failed: " << std::strerror(errno) << '\n';
        close(lock_fd);
        return 10;
    }
    akdbg_version version{};
    version.hdr.magic = AKDBG_PROTOCOL_MAGIC;
    version.hdr.abi_version = AKDBG_ABI_VERSION;
    version.hdr.command = AKDBG_CMD_GET_VERSION;
    if (ioctl(device_fd, AKDBG_IOC_VERSION, &version) != 0) {
        std::cerr << "AKDBG_IOC_VERSION failed: " << std::strerror(errno) << '\n';
        close(device_fd);
        close(lock_fd);
        return 11;
    }

    const int server_fd = create_server(socket_name);
    if (server_fd < 0) {
        std::cerr << "bind abstract socket failed: " << std::strerror(errno) << '\n';
        close(device_fd);
        close(lock_fd);
        return 12;
    }
    std::cerr << "AKDBG bridge ready, kernel ABI " << version.kernel_abi << '\n';
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(45);
    bool authenticated_session = false;
    while (!g_stop.load() && std::chrono::steady_clock::now() < deadline) {
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now());
        const int timeout_ms = static_cast<int>(
            std::clamp<std::int64_t>(remaining.count(), 1, std::numeric_limits<int>::max()));
        pollfd descriptor{server_fd, POLLIN, 0};
        const int ready = poll(&descriptor, 1, timeout_ms);
        if (ready < 0) {
            if (errno == EINTR) continue;
            std::cerr << "accept poll failed: " << std::strerror(errno) << '\n';
            break;
        }
        if (ready == 0) break;
        if ((descriptor.revents & POLLIN) == 0) continue;
        const int client_fd = accept4(server_fd, nullptr, nullptr, SOCK_CLOEXEC);
        if (client_fd < 0) {
            if (errno == EINTR) continue;
            std::cerr << "accept failed: " << std::strerror(errno) << '\n';
            continue;
        }
        if (!allowed_peer(client_fd) ||
            !set_socket_timeout(client_fd, SO_SNDTIMEO, kSocketTimeoutSeconds)) {
            shutdown(client_fd, SHUT_RDWR);
            close(client_fd);
            continue;
        }
        {
            BridgeSession session(client_fd, device_fd, version, *token, session_id);
            authenticated_session = session.run();
        }
        close(client_fd);
        if (authenticated_session) break;
    }
    if (!authenticated_session) {
        std::cerr << "client connection timeout\n";
        close(server_fd);
        close(device_fd);
        close(lock_fd);
        return 13;
    }
    close(server_fd);
    close(device_fd);
    close(lock_fd);
    return 0;
}

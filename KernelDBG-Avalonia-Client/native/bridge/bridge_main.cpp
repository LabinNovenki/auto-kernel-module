#include "include/akdbg_uapi.h"
#include "include/bridge_protocol.h"

#include <dirent.h>
#include <elf.h>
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

// ---------------------------------------------------------------------------
// Trampoline + __loader_dlopen_from_fd support
// ---------------------------------------------------------------------------

// Locate __loader_dlopen_from_fd in the target process's linker64.
// Signature: void* __loader_dlopen_from_fd(int fd, const char* filename,
//                                          int flags, const void* caller_addr)
// Falls back to __loader_dlopen(filename, flags, caller_addr) if not found.
struct DlopenInfo {
    std::uint64_t func_va;      // runtime VA in target process
    std::uint64_t linker_base;  // linker64 load base (used as caller_addr)
    bool from_fd;               // true = dlopen_from_fd, false = dlopen
};

static std::string read_elf_file(const std::string& path) {
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return {};
    struct stat st{};
    if (fstat(fd, &st) != 0 || st.st_size <= 0) { close(fd); return {}; }
    const std::size_t sz = static_cast<std::size_t>(st.st_size);
    std::string buf(sz, '\0');
    ssize_t rd = read(fd, buf.data(), sz);
    close(fd);
    if (rd < 0 || static_cast<std::size_t>(rd) != sz) return {};
    return buf;
}

static bool resolve_dlopen_info(pid_t pid, DlopenInfo* out) {
    // Scan /proc/<pid>/maps for linker64 rx segment
    std::string linker_path;
    std::uint64_t map_base = 0;
    {
        std::ifstream maps("/proc/" + std::to_string(pid) + "/maps");
        std::string line;
        while (std::getline(maps, line)) {
            if (line.find("linker64") == std::string::npos) continue;
            if (line.find("r-xp") == std::string::npos &&
                line.find("r--p") == std::string::npos) continue;
            std::istringstream ss(line);
            std::string range, perms, offset_s, dev, ino;
            if (!(ss >> range >> perms >> offset_s >> dev >> ino)) continue;
            const auto dash = range.find('-');
            if (dash == std::string::npos) continue;
            try { map_base = std::stoull(range.substr(0, dash), nullptr, 16); }
            catch (...) { continue; }
            std::string path_tok;
            std::getline(ss, path_tok);
            linker_path = trim(path_tok);
            break;
        }
    }
    if (linker_path.empty() || map_base == 0) return false;

    const std::string elf = read_elf_file(linker_path);
    if (elf.size() < sizeof(Elf64_Ehdr)) return false;
    const auto* ehdr = reinterpret_cast<const Elf64_Ehdr*>(elf.data());
    if (std::memcmp(ehdr->e_ident, ELFMAG, SELFMAG) != 0 ||
        ehdr->e_ident[EI_CLASS] != ELFCLASS64) return false;

    // Compute load_bias from the first PT_LOAD segment (p_vaddr is typically 0
    // for PIE / ET_DYN binaries).  We must NOT use the rx (executable) PT_LOAD
    // here because maps gives us map_base as the address of the first segment
    // (offset=0, vaddr=0), not the rx segment.  Using rx vaddr would subtract
    // too much and land func_va in the wrong location (e.g. .eh_frame).
    std::uint64_t load_bias = map_base; // default: first PT_LOAD has vaddr==0
    for (int i = 0; i < ehdr->e_phnum; ++i) {
        const std::size_t off = ehdr->e_phoff + i * ehdr->e_phentsize;
        if (off + sizeof(Elf64_Phdr) > elf.size()) break;
        const auto* ph = reinterpret_cast<const Elf64_Phdr*>(elf.data() + off);
        if (ph->p_type == PT_LOAD) {
            load_bias = map_base - ph->p_vaddr;
            break; // first PT_LOAD, vaddr is smallest
        }
    }

    // Parse PT_DYNAMIC to find DT_SYMTAB, DT_STRTAB, DT_STRSZ, and symbol count
    // via DT_HASH or DT_GNU_HASH.  We intentionally avoid section headers because
    // stripped Android system binaries (linker64, libdl.so) have e_shnum == 0.
    std::uint64_t dt_symtab  = 0; // file offset of .dynsym
    std::uint64_t dt_strtab  = 0; // file offset of .dynstr
    std::uint64_t dt_strsz   = 0;
    std::uint64_t dt_hash    = 0; // SysV hash offset (gives nchain = sym count)
    std::uint64_t dt_gnuhash = 0; // GNU hash offset  (chain gives upper bound)

    // Helper: convert a runtime VA to a file offset using PT_LOAD segments.
    auto va_to_off = [&](std::uint64_t va) -> std::size_t {
        for (int i = 0; i < ehdr->e_phnum; ++i) {
            const std::size_t poff = ehdr->e_phoff + i * ehdr->e_phentsize;
            if (poff + sizeof(Elf64_Phdr) > elf.size()) break;
            const auto* ph = reinterpret_cast<const Elf64_Phdr*>(elf.data() + poff);
            if (ph->p_type != PT_LOAD) continue;
            const std::uint64_t seg_va  = load_bias != 0 ? ph->p_vaddr : ph->p_vaddr;
            // For a file-relative ELF the virtual address IS the file offset
            // when load_bias == 0.  In the general case use:
            //   file_off = p_offset + (va - p_vaddr)
            if (va < ph->p_vaddr || va >= ph->p_vaddr + ph->p_filesz) continue;
            (void)seg_va;
            return static_cast<std::size_t>(ph->p_offset + (va - ph->p_vaddr));
        }
        return elf.size(); // sentinel: not found
    };

    for (int i = 0; i < ehdr->e_phnum; ++i) {
        const std::size_t poff = ehdr->e_phoff + i * ehdr->e_phentsize;
        if (poff + sizeof(Elf64_Phdr) > elf.size()) break;
        const auto* ph = reinterpret_cast<const Elf64_Phdr*>(elf.data() + poff);
        if (ph->p_type != PT_DYNAMIC) continue;
        const std::size_t dyn_off = static_cast<std::size_t>(ph->p_offset);
        const std::size_t dyn_end = dyn_off + static_cast<std::size_t>(ph->p_filesz);
        if (dyn_end > elf.size()) break;
        for (std::size_t pos = dyn_off; pos + sizeof(Elf64_Dyn) <= dyn_end; pos += sizeof(Elf64_Dyn)) {
            const auto* dyn = reinterpret_cast<const Elf64_Dyn*>(elf.data() + pos);
            if (dyn->d_tag == DT_NULL) break;
            switch (dyn->d_tag) {
                case DT_SYMTAB:   dt_symtab  = dyn->d_un.d_ptr; break;
                case DT_STRTAB:   dt_strtab  = dyn->d_un.d_ptr; break;
                case DT_STRSZ:    dt_strsz   = dyn->d_un.d_val; break;
                case DT_HASH:     dt_hash    = dyn->d_un.d_ptr; break;
                case DT_GNU_HASH: dt_gnuhash = dyn->d_un.d_ptr; break;
                default: break;
            }
        }
        break;
    }
    if (dt_symtab == 0 || dt_strtab == 0 || dt_strsz == 0) return false;

    const std::size_t symtab_off = va_to_off(dt_symtab);
    const std::size_t strtab_off = va_to_off(dt_strtab);
    if (symtab_off >= elf.size() || strtab_off >= elf.size()) return false;

    const char* strtab = elf.data() + strtab_off;
    const std::size_t strsz = static_cast<std::size_t>(dt_strsz);
    if (strtab_off + strsz > elf.size()) return false;

    // Determine symbol count from DT_HASH (nchain field) or DT_GNU_HASH.
    std::size_t sym_count = 0;
    if (dt_hash != 0) {
        const std::size_t hash_off = va_to_off(dt_hash);
        // SysV hash: Elf32_Word nbucket, nchain, bucket[nbucket], chain[nchain]
        if (hash_off + 8 <= elf.size()) {
            std::uint32_t nchain = 0;
            std::memcpy(&nchain, elf.data() + hash_off + 4, 4);
            sym_count = nchain;
        }
    }
    if (sym_count == 0 && dt_gnuhash != 0) {
        // GNU hash doesn't directly encode nchain.  Use a safe upper bound;
        // the loop below exits early whenever symtab_off + i*sizeof goes out of range.
        sym_count = 8192;
    }
    if (sym_count == 0) sym_count = 4096; // fallback

    // Search for __loader_dlopen_from_fd first, then __loader_dlopen / android_dlopen_ext
    std::uint64_t va_from_fd = 0, va_plain = 0, va_dlopen_ext = 0;
    for (std::size_t i = 0; i < sym_count; ++i) {
        const std::size_t off = symtab_off + i * sizeof(Elf64_Sym);
        if (off + sizeof(Elf64_Sym) > elf.size()) break;
        const auto* sym = reinterpret_cast<const Elf64_Sym*>(elf.data() + off);
        if (sym->st_name == 0 || sym->st_name >= strsz || sym->st_value == 0) continue;
        const char* name = strtab + sym->st_name;
        if (std::strcmp(name, "__loader_dlopen_from_fd") == 0)
            va_from_fd = load_bias + sym->st_value;
        else if (std::strcmp(name, "__loader_dlopen") == 0)
            va_plain = load_bias + sym->st_value;
        else if (std::strcmp(name, "android_dlopen_ext") == 0)
            va_dlopen_ext = load_bias + sym->st_value;
    }

    if (va_from_fd != 0) {
        out->func_va     = va_from_fd;
        out->linker_base = map_base;
        out->from_fd     = true;
        return true;
    }
    if (va_plain != 0) {
        out->func_va     = va_plain;
        out->linker_base = map_base;
        out->from_fd     = false;
        return true;
    }
    if (va_dlopen_ext != 0) {
        out->func_va     = va_dlopen_ext;
        out->linker_base = map_base;
        out->from_fd     = false;
        return true;
    }
    return false;
}

// Build a 4 KB ARM64 trampoline page to be mmap-injected into the target.
//
// Layout:
//   0x000  saved_pc      (8 B)  – original thread PC to return to
//   0x008  func_va       (8 B)  – __loader_dlopen_from_fd or __loader_dlopen VA
//   0x010  fd_path_va    (8 B)  – VA of "/proc/self/fd/<N>\0" string in page
//   0x018  filename_va   (8 B)  – same as fd_path_va (arg1 of dlopen_from_fd)
//   0x020  rtld_now      (8 B)  – RTLD_NOW = 2
//   0x028  linker_base   (8 B)  – caller_addr for dlopen
//   0x030  inject_fd     (8 B)  – fd number as uint64
//   0x038  pad[1]        (8 B)
//   0x040  fd_path_str   (24 B) – "/proc/self/fd/NNNN\0"
//   0x100  ARM64 code
//
// Trampoline (dlopen_from_fd variant):
//   Save x0-x4, x18, x29, x30 on stack
//   x0 = fd, x1 = fd_path_va, x2 = RTLD_NOW, x3 = linker_base (caller_addr)
//   blr func_va
//   Restore registers
//   ldr x9, [page_base, #saved_pc_offset]
//   br  x9
static constexpr std::size_t kTrampolinePageSize = 4096;
static constexpr std::uint64_t kOffSavedPc   = 0x000;
static constexpr std::uint64_t kOffFuncVa    = 0x008;
static constexpr std::uint64_t kOffFdPathVa  = 0x010;
static constexpr std::uint64_t kOffFilename  = 0x018;
static constexpr std::uint64_t kOffRtldNow   = 0x020;
static constexpr std::uint64_t kOffLinkerBase= 0x028;
static constexpr std::uint64_t kOffInjectFd  = 0x030;
static constexpr std::uint64_t kOffFdPathStr = 0x040;
static constexpr std::uint64_t kCodeStart    = 0x100;

std::vector<std::uint8_t> build_trampoline_page(
    std::uint64_t page_va,
    std::uint64_t saved_pc,
    const DlopenInfo& dli,
    int inject_fd)
{
    std::vector<std::uint8_t> page(kTrampolinePageSize, 0);

    auto w64 = [&](std::size_t off, std::uint64_t v) {
        std::memcpy(page.data() + off, &v, 8);
    };
    auto w32 = [&](std::size_t off, std::uint32_t v) {
        std::memcpy(page.data() + off, &v, 4);
    };

    // Build "/proc/self/fd/<N>\0" string
    char fd_path[24]{};
    std::snprintf(fd_path, sizeof(fd_path), "/proc/self/fd/%d", inject_fd);

    // Data
    w64(kOffSavedPc,    saved_pc);
    w64(kOffFuncVa,     dli.func_va);
    w64(kOffFdPathVa,   page_va + kOffFdPathStr);
    w64(kOffFilename,   page_va + kOffFdPathStr);
    w64(kOffRtldNow,    2ULL);
    w64(kOffLinkerBase, dli.linker_base);
    w64(kOffInjectFd,   static_cast<std::uint64_t>(inject_fd));
    std::memcpy(page.data() + kOffFdPathStr, fd_path, std::strlen(fd_path) + 1);

    // ARM64 instruction helpers
    auto movz = [](int xd, std::uint64_t imm, int sh) -> std::uint32_t {
        return 0xD2800000U | ((sh/16&3)<<21) | ((imm&0xFFFF)<<5) | (xd&31);
    };
    auto movk = [](int xd, std::uint64_t imm, int sh) -> std::uint32_t {
        return 0xF2800000U | ((sh/16&3)<<21) | ((imm&0xFFFF)<<5) | (xd&31);
    };
    // STP xt1, xt2, [sp, #imm*8]!   (pre-index; imm is signed 7-bit)
    auto stp_pre = [](int t1, int t2, int imm7) -> std::uint32_t {
        return 0xA9800000U | ((imm7&0x7F)<<15) | ((t2&31)<<10) | (31<<5) | (t1&31);
    };
    // LDP xt1, xt2, [sp], #imm*8    (post-index)
    auto ldp_post = [](int t1, int t2, int imm7) -> std::uint32_t {
        return 0xA8C00000U | ((imm7&0x7F)<<15) | ((t2&31)<<10) | (31<<5) | (t1&31);
    };
    // LDR x<d>, [x<b>, #imm12*8]
    auto ldr64 = [](int xd, int xb, int imm12) -> std::uint32_t {
        return 0xF9400000U | ((imm12&0xFFF)<<10) | ((xb&31)<<5) | (xd&31);
    };
    auto blr64 = [](int xn) -> std::uint32_t { return 0xD63F0000U | ((xn&31)<<5); };
    auto br64  = [](int xn) -> std::uint32_t { return 0xD61F0000U | ((xn&31)<<5); };

    // Emit helper: load page_va into x9 via MOVZ/MOVK
    auto emit_load_page = [&](std::size_t& off) {
        w32(off, movz(9, (page_va>>0)&0xFFFF,  0)); off+=4;
        w32(off, movk(9, (page_va>>16)&0xFFFF,16)); off+=4;
        w32(off, movk(9, (page_va>>32)&0xFFFF,32)); off+=4;
        w32(off, movk(9, (page_va>>48)&0xFFFF,48)); off+=4;
    };

    std::size_t off = kCodeStart;

    // Save x0-x3, x18, x29, x30 (4 pairs = 64 bytes)
    w32(off, stp_pre( 0,  1, -2)); off+=4;
    w32(off, stp_pre( 2,  3, -2)); off+=4;
    w32(off, stp_pre(18, 29, -2)); off+=4;
    w32(off, stp_pre(30, 30, -2)); off+=4;   // save x30 (LR) twice for alignment

    // Load page_va → x9
    emit_load_page(off);

    if (dli.from_fd) {
        // __loader_dlopen_from_fd(int fd, const char* filename, int flags, const void* caller)
        // x0 = fd (int, from kOffInjectFd)
        w32(off, ldr64(0, 9, static_cast<int>(kOffInjectFd  /8))); off+=4;
        // x1 = filename (fd_path_va)
        w32(off, ldr64(1, 9, static_cast<int>(kOffFilename  /8))); off+=4;
        // x2 = RTLD_NOW
        w32(off, ldr64(2, 9, static_cast<int>(kOffRtldNow   /8))); off+=4;
        // x3 = caller_addr (linker_base)
        w32(off, ldr64(3, 9, static_cast<int>(kOffLinkerBase/8))); off+=4;
    } else {
        // __loader_dlopen(const char* filename, int flags, const void* caller)
        // x0 = filename (fd_path_va - "/proc/self/fd/<N>")
        w32(off, ldr64(0, 9, static_cast<int>(kOffFdPathVa  /8))); off+=4;
        // x1 = RTLD_NOW
        w32(off, ldr64(1, 9, static_cast<int>(kOffRtldNow   /8))); off+=4;
        // x2 = caller_addr
        w32(off, ldr64(2, 9, static_cast<int>(kOffLinkerBase/8))); off+=4;
    }

    // x10 = func_va, BLR x10
    w32(off, ldr64(10, 9, static_cast<int>(kOffFuncVa/8))); off+=4;
    w32(off, blr64(10)); off+=4;

    // Reload x9 = page_va (dlopen may have clobbered it)
    emit_load_page(off);

    // Restore registers
    w32(off, ldp_post(30, 30,  2)); off+=4;
    w32(off, ldp_post(18, 29,  2)); off+=4;
    w32(off, ldp_post( 2,  3,  2)); off+=4;
    w32(off, ldp_post( 0,  1,  2)); off+=4;

    // Jump back to saved_pc
    w32(off, ldr64(9, 9, static_cast<int>(kOffSavedPc/8))); off+=4;
    w32(off, br64(9)); off+=4;

    return page;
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

struct MapRegion {
    std::uint64_t start = 0;
    std::uint64_t end = 0;
    std::string permissions;
    std::string path;
};

std::vector<MapRegion> read_maps(pid_t pid) {
    std::vector<MapRegion> regions;
    std::ifstream maps("/proc/" + std::to_string(pid) + "/maps");
    if (!maps) return regions;
    std::string line;
    while (std::getline(maps, line)) {
        std::istringstream stream(line);
        std::string range, permissions, offset, device, inode;
        if (!(stream >> range >> permissions >> offset >> device >> inode)) continue;
        const std::size_t separator = range.find('-');
        if (separator == std::string::npos) continue;
        std::string mapped_path;
        std::getline(stream, mapped_path);
        try {
            regions.push_back({
                std::stoull(range.substr(0, separator), nullptr, 16),
                std::stoull(range.substr(separator + 1), nullptr, 16),
                permissions,
                trim(mapped_path),
            });
        } catch (...) {}
    }
    return regions;
}

std::string hex_encode(const std::vector<std::uint8_t>& data) {
    static const char digits[] = "0123456789abcdef";
    std::string result;
    result.reserve(data.size() * 2);
    for (const std::uint8_t byte : data) {
        result.push_back(digits[byte >> 4]);
        result.push_back(digits[byte & 0x0f]);
    }
    return result;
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

// A single memory region captured at a breakpoint stop. Data is retained in
// memory and only serialized on demand so that a long session cannot exhaust
// the bridge by shipping base64 snapshots for every single event.
struct TraceSnapshot {
    std::uint64_t address = 0;
    std::uint64_t vma_start = 0;
    std::uint64_t vma_end = 0;
    std::string permissions;
    std::string path;
    std::uint32_t requested = 0;
    std::uint32_t bytes_read = 0;
    std::int32_t status = 0;
    std::vector<std::uint8_t> data;
};

struct TraceEventRecord {
    std::uint64_t sequence = 0;
    std::uint64_t timestamp_ns = 0;
    pid_t pid = 0;
    pid_t tid = 0;
    std::uint64_t process_start_time = 0;
    std::uint32_t breakpoint_id = 0;
    std::uint64_t address = 0;
    std::uint64_t pc = 0;
    std::uint64_t sp = 0;
    std::uint32_t stop_reason = 0;
    bool sequence_gap = false;
    std::uint64_t regs[AKDBG_GP_REG_COUNT]{};
    std::uint64_t pstate = 0;
    std::uint64_t tpidr_el0 = 0;
    std::vector<TraceSnapshot> snapshots;
};

struct TraceMemoryCapture {
    enum class Kind : std::uint32_t { Absolute = 0, GpRegister = 1, Sp = 2, Pc = 3 };
    Kind kind = Kind::Absolute;
    std::uint64_t address = 0;
    std::uint32_t reg_index = 0;
    std::int64_t offset = 0;
    std::uint32_t before = 0;
    std::uint32_t after = 0;
    std::uint32_t length = 0;
};

struct TraceSessionState {
    bool active = false;
    bool complete = false;
    bool auto_continue = true;
    bool stop_on_process_exit = true;
    std::uint32_t max_events = 1000;
    std::uint32_t max_duration_ms = 30000;
    std::uint64_t first_sequence = 0;
    std::uint64_t last_sequence = 0;
    std::uint64_t expected_sequence = 0;
    std::string reason;
    std::string output_path;
    std::vector<pid_t> tids;
    std::vector<std::uint32_t> breakpoint_ids;
    std::vector<TraceMemoryCapture> memory;
    std::vector<TraceEventRecord> events;
    std::size_t consumed = 0;
    std::chrono::steady_clock::time_point started_at;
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
                case Command::WriteMemory:
                    handle_write_memory(frame.header, reader);
                    break;
                case Command::InjectLibrary:
                    handle_inject_library(frame.header, reader);
                    break;
                case Command::ResumeWithRegs:
                    handle_resume_with_regs(frame.header, reader);
                    break;
                case Command::SetThreadBreakpoint:
                    handle_set_thread_breakpoint(frame.header, reader);
                    break;
                case Command::ResumeStoppedWithRegs:
                    handle_resume_stopped_with_regs(frame.header, reader);
                    break;
                case Command::StartTraceSession:
                    handle_start_trace_session(frame.header, reader);
                    break;
                case Command::TraceSessionStatus:
                    reader.done();
                    handle_trace_session_status(frame.header);
                    break;
                case Command::TraceSessionEvents:
                    handle_trace_session_events(frame.header, reader);
                    break;
                case Command::TraceSessionStop:
                    reader.done();
                    handle_trace_session_stop(frame.header);
                    break;
                case Command::TraceSessionExport:
                    handle_trace_session_export(frame.header, reader);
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
            std::uint64_t start_time_ticks;
            std::string state;
            std::string name;
        };
        std::vector<ThreadRecord> threads;
        for (pid_t tid : tids) {
            const auto thread = read_process_summary(tid);
            if (!thread || thread->tgid != selected_pid_) continue;
            threads.push_back({tid, thread->start_time_ticks, thread->state, thread->name});
        }
        if (!selected_summary()) {
            send_error(header, -ESTALE, "selected process identity changed while listing threads");
            return;
        }
        Writer response;
        response.u32(static_cast<std::uint32_t>(threads.size()));
        for (const auto& thread : threads) {
            response.i32(thread.tid);
            response.u64(thread.start_time_ticks);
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

    void install_breakpoint(const FrameHeader& header, std::uint64_t address,
                            std::uint32_t type, std::uint32_t length,
                            bool all_threads, std::vector<pid_t> tids,
                            std::optional<std::uint64_t> expected_thread_start = std::nullopt) {
        if (!selected_summary()) {
            send_error(header, -ESRCH, "selected process exited or PID was reused");
            return;
        }
        if (address == 0 || (type < AKDBG_BP_EXECUTE || type > AKDBG_BP_READWRITE) ||
            (length != 1 && length != 2 && length != 4 && length != 8)) {
            send_error(header, -EINVAL, "invalid hardware breakpoint parameters");
            return;
        }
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
                if (!before || before->tgid != selected_pid_ || !selected_summary() ||
                    (expected_thread_start && before->start_time_ticks != *expected_thread_start)) {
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
                    after->start_time_ticks != before->start_time_ticks ||
                    (expected_thread_start && after->start_time_ticks != *expected_thread_start) ||
                    !selected_summary()) {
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

    void handle_set_breakpoint(const FrameHeader& header, Reader& reader) {
        const std::uint64_t address = reader.u64();
        const std::uint32_t type = reader.u32();
        const std::uint32_t length = reader.u32();
        const bool all_threads = reader.u32() != 0;
        reader.done();
        install_breakpoint(header, address, type, length, all_threads,
                           all_threads ? list_task_ids(selected_pid_)
                                       : std::vector<pid_t>{selected_pid_});
    }

    void handle_set_thread_breakpoint(const FrameHeader& header, Reader& reader) {
        const std::uint32_t raw_tid = reader.u32();
        if (raw_tid == 0 || raw_tid > static_cast<std::uint32_t>(std::numeric_limits<pid_t>::max())) {
            send_error(header, -EINVAL, "invalid thread id");
            return;
        }
        const pid_t tid = static_cast<pid_t>(raw_tid);
        const std::uint64_t expected_start_time = reader.u64();
        const std::uint64_t address = reader.u64();
        reader.done();
        const auto summary = read_process_summary(tid);
        if (!summary || summary->tgid != selected_pid_) {
            send_error(header, -ESRCH, "thread does not belong to selected process");
            return;
        }
        if (summary->start_time_ticks != expected_start_time) {
            send_error(header, -ESTALE, "thread identity changed before breakpoint install");
            return;
        }
        install_breakpoint(header, address, AKDBG_BP_EXECUTE, 4, false,
                           std::vector<pid_t>{tid}, expected_start_time);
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
            std::lock_guard<std::mutex> lock(breakpoints_mutex_);
            const auto stopped_before = stopped_handles_.find(key);
            if (stopped_before == stopped_handles_.end() ||
                stopped_before->second != handle) {
                if (first_error == 0) first_error = -ENOENT;
                continue;
            }
            stopped_handles_.erase(stopped_before);
            int result;
            do {
                result = ioctl(device_fd_, AKDBG_IOC_RESUME_BREAKPOINT, &request);
            } while (result != 0 && errno == EINTR);
            if (result != 0) {
                stopped_handles_[key] = handle;
                if (first_error == 0) first_error = -errno;
                continue;
            }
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

    // -----------------------------------------------------------------------
    // WriteMemory: write raw bytes into selected process address space.
    // Request:  u64 address, u32 length, bytes[length]
    // Response: u32 bytes_written
    // -----------------------------------------------------------------------
    void handle_write_memory(const FrameHeader& header, Reader& reader) {
        const std::uint64_t address = reader.u64();
        const std::uint32_t length  = reader.u32();
        const std::vector<std::uint8_t> data = reader.bytes(length);
        reader.done();
        if (!selected_summary()) { send_error(header, -ESRCH, "no process selected"); return; }
        if (length == 0 || length > AKDBG_MAX_READ) { send_error(header, -EINVAL, "bad length"); return; }
        akdbg_write_memory req{};
        initialize_header(req.hdr, AKDBG_CMD_WRITE_MEMORY);
        req.pid         = selected_pid_;
        req.address     = address;
        req.user_buffer = reinterpret_cast<std::uintptr_t>(data.data());
        req.length      = length;
        if (ioctl(device_fd_, AKDBG_IOC_WRITE_MEMORY, &req) != 0) {
            send_error(header, -errno, "write_memory ioctl"); return;
        }
        Writer resp; resp.u32(req.bytes_written);
        send_response(header, 0, resp);
    }

    void handle_resume_stopped_with_regs(const FrameHeader& header, Reader& reader) {
        const std::uint32_t logical_id = reader.u32();
        const pid_t tid = reader.i32();
        const std::uint32_t action = reader.u32();
        const std::uint64_t reg_mask = reader.u64();
        const std::uint32_t pc_mask = reader.u32();
        const std::uint32_t pstate_mask = reader.u32();
        akdbg_resume_with_regs request{};
        initialize_header(request.hdr, AKDBG_CMD_RESUME_WITH_REGS);
        request.action = action;
        request.reg_mask = reg_mask;
        request.pc_mask = pc_mask;
        request.pstate_mask = pstate_mask;
        for (int index = 0; index < AKDBG_RESUME_REGS_GP_COUNT; index++)
            request.regs[index] = reader.u64();
        request.pc = reader.u64();
        request.sp = reader.u64();
        request.pstate = reader.u64();
        reader.done();

        const auto key = std::make_pair(logical_id, tid);
        std::lock_guard<std::mutex> lock(breakpoints_mutex_);
        const auto stopped = stopped_handles_.find(key);
        if (stopped == stopped_handles_.end()) {
            send_error(header, -ENOENT, "stopped breakpoint thread handle not found");
            return;
        }
        request.handle = stopped->second;
        stopped_handles_.erase(stopped);
        if (ioctl(device_fd_, AKDBG_IOC_RESUME_WITH_REGS, &request) != 0) {
            stopped_handles_[key] = request.handle;
            send_error(header, -errno, "resume stopped thread with registers");
            return;
        }
        const auto retained = retained_handles_.find(key);
        if (action == AKDBG_RESUME_CONTINUE && retained != retained_handles_.end()) {
            handle_to_logical_.erase(retained->second);
            retained_handles_.erase(retained);
        }
        send_response(header, 0, Writer{});
    }

    // -----------------------------------------------------------------------
    // ResumeWithRegs: resume stopped breakpoint and overwrite registers.
    // Request:  u32 handle, u32 action, u64 reg_mask, u32 pc_mask,
    //           u32 pstate_mask, u64[31] regs, u64 pc, u64 sp, u64 pstate
    // Response: (empty on success)
    // -----------------------------------------------------------------------
    void handle_resume_with_regs(const FrameHeader& header, Reader& reader) {
        const std::uint32_t handle   = reader.u32();
        const std::uint32_t action   = reader.u32();
        const std::uint64_t reg_mask = reader.u64();
        const std::uint32_t pc_mask = reader.u32();
        const std::uint32_t pstate_mask = reader.u32();
        akdbg_resume_with_regs req{};
        initialize_header(req.hdr, AKDBG_CMD_RESUME_WITH_REGS);
        req.handle   = handle;
        req.action   = action;
        req.reg_mask = reg_mask;
        req.pc_mask = pc_mask;
        req.pstate_mask = pstate_mask;
        for (int i = 0; i < AKDBG_RESUME_REGS_GP_COUNT; i++)
            req.regs[i] = reader.u64();
        req.pc = reader.u64();
        req.sp = reader.u64();
        req.pstate = reader.u64();
        reader.done();
        if (ioctl(device_fd_, AKDBG_IOC_RESUME_WITH_REGS, &req) != 0) {
            send_error(header, -errno, "resume_with_regs ioctl"); return;
        }
        send_response(header, 0, Writer{});
    }

    // -----------------------------------------------------------------------
    // InjectLibrary: the full injection pipeline.
    //
    //  1. AKDBG_IOC_INJECT_FD  — kernel opens so_path with root creds,
    //     copies to shmem, installs fd in target process (bypasses DAC+SELinux)
    //  2. AKDBG_IOC_MMAP_INJECT — allocate anonymous RWX page in target
    //  3. Build ARM64 trampoline + write via AKDBG_IOC_WRITE_MEMORY
    //  4. Read target thread's current PC from /proc/<tid>/syscall
    //  5. AKDBG_IOC_SET_BREAKPOINT on that PC to park the thread
    //  6. Wait for BreakpointHit event (up to 30 s)
    //  7. AKDBG_IOC_RESUME_WITH_REGS — overwrite PC → trampoline
    //
    // Note: steps 6-7 require event loop cooperation.  The current bridge
    // architecture handles events asynchronously via event_loop().  Here we
    // perform steps 1-5 synchronously and return the breakpoint handle to the
    // client; the client resumes with AKDBG_IOC_RESUME_WITH_REGS when it
    // receives the BreakpointHit event.  This avoids blocking the dispatch
    // thread.
    //
    // Request:  string so_path
    // Response: u64 trampoline_va, u64 dlopen_va, u32 bp_handle, u32 inject_fd,
    //           u64 linker_base, u8 from_fd_flag
    // -----------------------------------------------------------------------
    void handle_inject_library(const FrameHeader& header, Reader& reader) {
        const std::string so_path = reader.string();
        const std::uint64_t known_pc = reader.u64();  // 0 = auto-detect from /proc/syscall
        reader.done();

        if (!selected_summary()) { send_error(header, -ESRCH, "no process selected"); return; }
        if (so_path.empty() || so_path.size() >= AKDBG_INJECT_PATH_MAX) {
            send_error(header, -EINVAL, "so_path empty or too long"); return;
        }

        // Step 1: install so into target as anonymous fd (kernel opens it)
        akdbg_inject_fd ifd_req{};
        initialize_header(ifd_req.hdr, AKDBG_CMD_INJECT_FD);
        ifd_req.pid = selected_pid_;
        std::strncpy(ifd_req.src_path, so_path.c_str(), AKDBG_INJECT_PATH_MAX - 1);
        if (ioctl(device_fd_, AKDBG_IOC_INJECT_FD, &ifd_req) != 0) {
            send_error(header, -errno, "inject_fd ioctl (kernel can't open so_path)"); return;
        }
        const int inject_fd_num = ifd_req.result_fd;

        // NOTE: inject_fd uses shmem which has SELinux label "tmpfs".
        // On SELinux Enforcing systems the target process (untrusted_app) may
        // be denied stat/read/execute on tmpfs files, causing dlopen to fail
        // with "Permission denied".  If injection fails, switch SELinux to
        // Permissive:  adb shell su -c setenforce 0

        // Step 2: locate __loader_dlopen_from_fd in target's linker64
        DlopenInfo dli{};
        if (!resolve_dlopen_info(selected_pid_, &dli)) {
            send_error(header, -ENOENT, "cannot resolve dlopen in target linker64"); return;
        }

        // Step 3: mmap anonymous RWX page in target
        akdbg_mmap_inject mmap_req{};
        initialize_header(mmap_req.hdr, AKDBG_CMD_MMAP_INJECT);
        mmap_req.pid    = selected_pid_;
        mmap_req.length = static_cast<std::uint32_t>(kTrampolinePageSize);
        if (ioctl(device_fd_, AKDBG_IOC_MMAP_INJECT, &mmap_req) != 0) {
            send_error(header, -errno, "mmap_inject ioctl"); return;
        }
        const std::uint64_t page_va = mmap_req.result_address;

        // Step 4: get target thread PC.
        // If the caller supplied a known_pc (e.g. from a BreakpointHit event while
        // the thread is parked by watch/breakpoint), use it directly — no need to
        // wait for the thread to enter a syscall.
        // Otherwise fall back to reading /proc/<pid>/syscall.
        std::uint64_t thread_pc = known_pc;
        if (thread_pc == 0) {
            const std::string sc = read_file(
                "/proc/" + std::to_string(selected_pid_) + "/syscall", 256);
            if (!sc.empty()) {
                std::istringstream ss(sc);
                std::vector<std::string> tokens;
                std::string tok;
                while (ss >> tok) tokens.push_back(tok);
                // format: syscall_nr arg0..arg5 sp pc
                if (tokens.size() >= 2) {
                    try { thread_pc = std::stoull(tokens.back(), nullptr, 16); }
                    catch (...) {}
                }
            }
        }
        if (thread_pc == 0) {
            send_error(header, -EINVAL,
                "cannot determine thread PC: thread is not blocked in a syscall and "
                "no known_pc was provided. Either wait for the thread to block "
                "(epoll_wait/binder/futex), or use the watch feature to stop it at "
                "startup and pass its PC from the BreakpointHit event."); return;
        }

        // Step 5: build trampoline with saved_pc = thread_pc, write to page
        const auto trampoline = build_trampoline_page(page_va, thread_pc, dli, inject_fd_num);
        akdbg_write_memory wr_req{};
        initialize_header(wr_req.hdr, AKDBG_CMD_WRITE_MEMORY);
        wr_req.pid         = selected_pid_;
        wr_req.address     = page_va;
        wr_req.user_buffer = reinterpret_cast<std::uintptr_t>(trampoline.data());
        wr_req.length      = static_cast<std::uint32_t>(trampoline.size());
        if (ioctl(device_fd_, AKDBG_IOC_WRITE_MEMORY, &wr_req) != 0) {
            send_error(header, -errno, "write trampoline to target"); return;
        }

        // Step 6: set hardware execute breakpoint at thread_pc to park it
        akdbg_breakpoint_request bp_req{};
        initialize_header(bp_req.hdr, AKDBG_CMD_SET_BREAKPOINT);
        bp_req.tid     = selected_pid_;
        bp_req.type    = AKDBG_BP_EXECUTE;
        bp_req.address = thread_pc;
        bp_req.length  = 4;
        if (ioctl(device_fd_, AKDBG_IOC_SET_BREAKPOINT, &bp_req) != 0) {
            send_error(header, -errno, "set_breakpoint for inject"); return;
        }
        const std::uint32_t bp_handle = bp_req.handle;

        // Register the injection breakpoint in the logical breakpoint table so
        // that the event loop can dispatch a BreakpointHit event to the client.
        // Without this, handle_to_logical_ has no entry for bp_handle and the
        // event is silently dropped — leaving the target thread parked forever.
        std::uint32_t inject_logical_id = 0;
        {
            std::lock_guard<std::mutex> lock(breakpoints_mutex_);
            inject_logical_id = next_logical_id_++;
            BreakpointRecord inj_rec;
            inj_rec.id       = inject_logical_id;
            inj_rec.address  = thread_pc;
            inj_rec.type     = AKDBG_BP_EXECUTE;
            inj_rec.length   = 4;
            inj_rec.all_threads = false;
            inj_rec.handles.emplace_back(selected_pid_, bp_handle);
            breakpoints_[inject_logical_id] = inj_rec;
            handle_to_logical_[bp_handle] = inject_logical_id;
        }

        // Respond: client waits for BreakpointHit(logical_id) then calls
        // ResumeWithRegs with pc = trampoline code start.
        Writer resp;
        resp.u64(page_va);
        resp.u64(dli.func_va);
        resp.u32(bp_handle);
        resp.u32(static_cast<std::uint32_t>(inject_fd_num));
        resp.u64(dli.linker_base);
        resp.u32(dli.from_fd ? 1U : 0U);
        resp.u64(page_va + kCodeStart);  // trampoline entry point
        resp.u32(inject_logical_id);     // logical id for BreakpointHit matching
        send_response(header, 0, resp);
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

    std::uint64_t resolve_capture_address(const TraceMemoryCapture& capture,
                                          const std::uint64_t* regs, std::uint64_t pc, std::uint64_t sp) const {
        std::uint64_t base = 0;
        switch (capture.kind) {
            case TraceMemoryCapture::Kind::Absolute: base = capture.address; break;
            case TraceMemoryCapture::Kind::GpRegister: base = regs[capture.reg_index % AKDBG_GP_REG_COUNT]; break;
            case TraceMemoryCapture::Kind::Sp: base = sp; break;
            case TraceMemoryCapture::Kind::Pc: base = pc; break;
        }
        const std::int64_t adjusted = static_cast<std::int64_t>(base) + capture.offset -
                                      static_cast<std::int64_t>(capture.before);
        return adjusted < 0 ? 0 : static_cast<std::uint64_t>(adjusted);
    }

    TraceSnapshot capture_snapshot(std::uint64_t address, std::uint32_t length,
                                   const std::vector<MapRegion>& maps) {
        TraceSnapshot snapshot;
        snapshot.address = address;
        snapshot.requested = length;
        if (length == 0 || length > AKDBG_MAX_READ) {
            snapshot.status = -EINVAL;
            return snapshot;
        }
        const auto region = std::upper_bound(maps.begin(), maps.end(), address,
            [](std::uint64_t value, const MapRegion& item) { return value < item.start; });
        if (region != maps.begin()) {
            const auto& candidate = *std::prev(region);
            if (address >= candidate.start && address < candidate.end) {
                snapshot.vma_start = candidate.start;
                snapshot.vma_end = candidate.end;
                snapshot.permissions = candidate.permissions;
                snapshot.path = candidate.path;
            }
        }
        std::vector<std::uint8_t> data(length);
        akdbg_read_memory request{};
        initialize_header(request.hdr, AKDBG_CMD_READ_MEMORY);
        request.pid = selected_pid_;
        request.address = address;
        request.user_buffer = reinterpret_cast<std::uintptr_t>(data.data());
        request.length = length;
        if (ioctl(device_fd_, AKDBG_IOC_READ_MEMORY, &request) != 0) {
            snapshot.status = -errno;
            return snapshot;
        }
        snapshot.bytes_read = request.bytes_read;
        snapshot.status = request.bytes_read == length ? 0 : -EFAULT;
        data.resize(request.bytes_read);
        snapshot.data = std::move(data);
        return snapshot;
    }

    int resume_trace_thread(std::uint32_t logical_id, pid_t tid, std::uint32_t handle) {
        akdbg_breakpoint_resume request{};
        initialize_header(request.hdr, AKDBG_CMD_RESUME_BREAKPOINT);
        request.handle = handle;
        request.action = AKDBG_RESUME_CONTINUE;
        int result;
        do {
            result = ioctl(device_fd_, AKDBG_IOC_RESUME_BREAKPOINT, &request);
        } while (result != 0 && errno == EINTR);
        if (result != 0) return -errno;
        std::lock_guard<std::mutex> lock(breakpoints_mutex_);
        const auto key = std::make_pair(logical_id, tid);
        stopped_handles_.erase(key);
        const auto retained = retained_handles_.find(key);
        if (retained != retained_handles_.end() && retained->second == handle) {
            retained_handles_.erase(retained);
            handle_to_logical_.erase(handle);
        }
        return 0;
    }

    void append_trace_jsonl(const TraceEventRecord& event) {
        if (trace_.output_path.empty()) return;
        std::ofstream file(trace_.output_path, std::ios::app);
        if (!file) return;
        file << "{\"sequence\":" << event.sequence
             << ",\"timestamp_ns\":" << event.timestamp_ns
             << ",\"pid\":" << event.pid
             << ",\"tid\":" << event.tid
             << ",\"process_start_time_ticks\":" << event.process_start_time
             << ",\"breakpoint_id\":" << event.breakpoint_id
             << ",\"runtime_pc\":" << event.pc
             << ",\"sp\":" << event.sp
             << ",\"sequence_gap\":" << (event.sequence_gap ? "true" : "false")
             << ",\"registers\":{";
        bool first_reg = true;
        for (std::uint32_t index = 0; index < AKDBG_GP_REG_COUNT; ++index) {
            if (!first_reg) file << ',';
            first_reg = false;
            file << "\"x" << index << "\":" << event.regs[index];
        }
        file << ",\"pc\":" << event.pc << ",\"pstate\":" << event.pstate
             << ",\"tpidr_el0\":" << event.tpidr_el0 << "}"
             << ",\"snapshots\":[";
        for (std::size_t index = 0; index < event.snapshots.size(); ++index) {
            if (index != 0) file << ',';
            const auto& snapshot = event.snapshots[index];
            file << "{\"address\":" << snapshot.address
                 << ",\"bytes_read\":" << snapshot.bytes_read
                 << ",\"status\":" << snapshot.status
                 << ",\"permissions\":\"" << snapshot.permissions
                 << "\",\"path\":\"" << snapshot.path
                 << "\",\"data_hex\":\"" << hex_encode(snapshot.data) << "\"}";
        }
        file << "]}\n";
    }

    void finalize_trace(const std::string& reason) {
        std::lock_guard<std::mutex> lock(trace_mutex_);
        if (!trace_.active) return;
        trace_.active = false;
        trace_.complete = true;
        trace_.reason = reason;
    }

    void handle_trace_capture_and_resume(const akdbg_event& event, std::uint32_t logical_id,
                                         std::uint64_t process_start_time) {
        std::lock_guard<std::mutex> lock(trace_mutex_);
        if (!trace_.active || trace_.complete) return;
        const bool tid_ok = trace_.tids.empty() ||
            std::find(trace_.tids.begin(), trace_.tids.end(), event.tid) != trace_.tids.end();
        const bool bp_ok = trace_.breakpoint_ids.empty() ||
            std::find(trace_.breakpoint_ids.begin(), trace_.breakpoint_ids.end(), logical_id) != trace_.breakpoint_ids.end();
        if (!tid_ok || !bp_ok) {
            resume_trace_thread(logical_id, event.tid, event.handle);
            return;
        }
        const std::vector<MapRegion> maps = read_maps(selected_pid_);
        TraceEventRecord record;
        record.sequence = event.sequence;
        record.timestamp_ns = event.timestamp_ns;
        record.pid = event.pid;
        record.tid = event.tid;
        record.process_start_time = process_start_time;
        record.breakpoint_id = logical_id;
        record.address = event.address;
        record.pc = event.pc;
        record.sp = event.sp;
        record.stop_reason = event.stop_reason;
        record.pstate = event.pstate;
        record.tpidr_el0 = event.tpidr_el0;
        std::memcpy(record.regs, event.regs, sizeof(event.regs));
        if (trace_.expected_sequence != 0 && event.sequence != trace_.expected_sequence)
            record.sequence_gap = true;
        trace_.expected_sequence = event.sequence + 1;
        if (trace_.first_sequence == 0) trace_.first_sequence = event.sequence;
        trace_.last_sequence = event.sequence;
        for (const auto& capture : trace_.memory) {
            const std::uint64_t address = resolve_capture_address(capture, record.regs, event.pc, event.sp);
            const std::uint32_t length = capture.length != 0
                ? capture.length : capture.before + capture.after;
            record.snapshots.push_back(capture_snapshot(address, length, maps));
        }
        trace_.events.push_back(std::move(record));
        const auto& retained = trace_.events.back();
        append_trace_jsonl(retained);
        const bool limit_reached = trace_.events.size() >= trace_.max_events;
        const bool duration_reached = std::chrono::steady_clock::now() - trace_.started_at >=
                                      std::chrono::milliseconds(trace_.max_duration_ms);
        if (limit_reached || duration_reached) {
            trace_.active = false;
            trace_.complete = true;
            trace_.reason = limit_reached ? "max_events" : "max_duration";
            if (trace_.auto_continue)
                resume_trace_thread(logical_id, event.tid, event.handle);
            return;
        }
        if (trace_.auto_continue) {
            const int status = resume_trace_thread(logical_id, event.tid, event.handle);
            if (status != 0) {
                trace_.active = false;
                trace_.complete = true;
                trace_.reason = "resume_failed:" + std::string(std::strerror(-status));
            }
        }
    }

    void handle_start_trace_session(const FrameHeader& header, Reader& reader) {
        const std::uint32_t max_events = reader.u32();
        const std::uint32_t max_duration_ms = reader.u32();
        const bool auto_continue = reader.u32() != 0;
        const bool stop_on_process_exit = reader.u32() != 0;
        const std::uint32_t tid_count = reader.u32();
        std::vector<pid_t> tids;
        for (std::uint32_t index = 0; index < tid_count; ++index) tids.push_back(reader.i32());
        const std::uint32_t bp_count = reader.u32();
        std::vector<std::uint32_t> breakpoint_ids;
        for (std::uint32_t index = 0; index < bp_count; ++index) breakpoint_ids.push_back(reader.u32());
        const std::uint32_t memory_count = reader.u32();
        std::vector<TraceMemoryCapture> memory;
        for (std::uint32_t index = 0; index < memory_count; ++index) {
            TraceMemoryCapture capture;
            capture.kind = static_cast<TraceMemoryCapture::Kind>(reader.u32());
            capture.address = reader.u64();
            capture.reg_index = reader.u32();
            capture.offset = static_cast<std::int64_t>(reader.u64());
            capture.before = reader.u32();
            capture.after = reader.u32();
            capture.length = reader.u32();
            if (capture.kind > TraceMemoryCapture::Kind::Pc ||
                capture.reg_index >= AKDBG_GP_REG_COUNT ||
                capture.length > AKDBG_MAX_READ ||
                (capture.before + capture.after) > AKDBG_MAX_READ) {
                send_error(header, -EINVAL, "invalid trace memory capture");
                return;
            }
            memory.push_back(capture);
        }
        const std::string output_path = reader.string();
        reader.done();
        if (max_events == 0 || max_events > 100000 || max_duration_ms == 0 || max_duration_ms > 3600000) {
            send_error(header, -EINVAL, "invalid trace session limits");
            return;
        }
        if (!selected_summary()) {
            send_error(header, -ESRCH, "selected process exited or PID was reused");
            return;
        }
        {
            std::lock_guard<std::mutex> lock(trace_mutex_);
            trace_ = TraceSessionState{};
            trace_.active = true;
            trace_.max_events = max_events;
            trace_.max_duration_ms = max_duration_ms;
            trace_.auto_continue = auto_continue;
            trace_.stop_on_process_exit = stop_on_process_exit;
            trace_.tids = std::move(tids);
            trace_.breakpoint_ids = std::move(breakpoint_ids);
            trace_.memory = std::move(memory);
            trace_.output_path = output_path;
            trace_.started_at = std::chrono::steady_clock::now();
            if (!output_path.empty()) {
                std::ofstream file(output_path, std::ios::trunc);
            }
        }
        Writer response;
        response.u32(1);
        send_response(header, 0, response);
    }

    void handle_trace_session_status(const FrameHeader& header) {
        // Query kernel-side drop counter outside the session lock; ioctl may sleep.
        std::uint64_t dropped_events = 0;
        akdbg_stats stats{};
        initialize_header(stats.hdr, AKDBG_CMD_GET_STATS);
        if (ioctl(device_fd_, AKDBG_IOC_GET_STATS, &stats) == 0)
            dropped_events = stats.dropped_events;
        std::lock_guard<std::mutex> lock(trace_mutex_);
        Writer response;
        response.u32(trace_.active ? 1 : 0);
        response.u32(trace_.complete ? 1 : 0);
        response.u32(static_cast<std::uint32_t>(trace_.events.size()));
        response.u32(trace_.events.empty() ? 0 : (trace_.events.back().sequence_gap ? 1 : 0));
        response.u64(trace_.first_sequence);
        response.u64(trace_.last_sequence);
        response.string(trace_.reason);
        response.u64(dropped_events);
        send_response(header, 0, response);
    }

    void handle_trace_session_events(const FrameHeader& header, Reader& reader) {
        const std::uint32_t mode = reader.u32();
        const std::uint32_t limit = reader.u32();
        reader.done();
        if (limit == 0 || limit > 10000) {
            send_error(header, -EINVAL, "invalid trace event limit");
            return;
        }
        std::lock_guard<std::mutex> lock(trace_mutex_);
        const std::size_t total = trace_.events.size();
        const std::size_t start = mode == 1 ? trace_.consumed : 0;
        const std::size_t end = std::min(start + limit, total);
        Writer response;
        response.u32(static_cast<std::uint32_t>(total));
        response.u32(static_cast<std::uint32_t>(end - start));
        response.u32(static_cast<std::uint32_t>(end));
        for (std::size_t index = start; index < end; ++index) {
            const auto& event = trace_.events[index];
            response.u64(event.sequence);
            response.u64(event.timestamp_ns);
            response.i32(event.pid);
            response.i32(event.tid);
            response.u64(event.process_start_time);
            response.u32(event.breakpoint_id);
            response.u64(event.address);
            response.u64(event.pc);
            response.u64(event.sp);
            response.u32(event.stop_reason);
            response.u32(event.sequence_gap ? 1 : 0);
            response.u32(AKDBG_GP_REG_COUNT);
            for (std::uint32_t reg = 0; reg < AKDBG_GP_REG_COUNT; ++reg)
                response.u64(event.regs[reg]);
            response.u64(event.pstate);
            response.u64(event.tpidr_el0);
            response.u32(static_cast<std::uint32_t>(event.snapshots.size()));
            for (const auto& snapshot : event.snapshots) {
                response.u64(snapshot.address);
                response.u64(snapshot.vma_start);
                response.u64(snapshot.vma_end);
                response.u32(snapshot.requested);
                response.u32(snapshot.bytes_read);
                response.i32(snapshot.status);
                response.string(snapshot.permissions);
                response.string(snapshot.path);
                response.u32(static_cast<std::uint32_t>(snapshot.data.size()));
                response.bytes(snapshot.data.data(), snapshot.data.size());
            }
        }
        if (mode == 1) trace_.consumed = end;
        send_response(header, 0, response);
    }

    void handle_trace_session_stop(const FrameHeader& header) {
        finalize_trace("stopped_by_client");
        send_response(header, 0, Writer{});
    }

    void handle_trace_session_export(const FrameHeader& header, Reader& reader) {
        const std::string output_path = reader.string();
        reader.done();
        if (output_path.empty()) {
            send_error(header, -EINVAL, "export path is required");
            return;
        }
        std::lock_guard<std::mutex> lock(trace_mutex_);
        std::ofstream file(output_path, std::ios::trunc);
        if (!file) {
            send_error(header, -errno, "open export file");
            return;
        }
        file << "{\"format_version\":1,\"architecture\":\"aarch64\",\"events\":[";
        for (std::size_t index = 0; index < trace_.events.size(); ++index) {
            if (index != 0) file << ',';
            const auto& event = trace_.events[index];
            file << "{\"sequence\":" << event.sequence
                 << ",\"pid\":" << event.pid
                 << ",\"tid\":" << event.tid
                 << ",\"breakpoint_id\":" << event.breakpoint_id
                 << ",\"pc\":" << event.pc
                 << ",\"sp\":" << event.sp
                 << ",\"snapshots\":[";
            for (std::size_t s = 0; s < event.snapshots.size(); ++s) {
                if (s != 0) file << ',';
                const auto& snapshot = event.snapshots[s];
                file << "{\"address\":" << snapshot.address
                     << ",\"bytes_read\":" << snapshot.bytes_read
                     << ",\"status\":" << snapshot.status
                     << ",\"permissions\":\"" << snapshot.permissions
                     << "\",\"path\":\"" << snapshot.path
                     << "\",\"data_base64\":\"" << hex_encode(snapshot.data) << "\"}";
            }
            file << "]}";
        }
        file << "]}";
        const bool ok = static_cast<bool>(file);
        if (!ok) send_error(header, -errno, "write export file");
        else {
            Writer response;
            response.u32(static_cast<std::uint32_t>(trace_.events.size()));
            send_response(header, 0, response);
        }
    }

    void event_loop() {
        while (!stopping_.load() && !g_stop.load()) {
            pollfd descriptor{device_fd_, POLLIN, 0};
            const int ready = poll(&descriptor, 1, 250);
            if (ready < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (ready == 0 || (descriptor.revents & POLLIN) == 0) {
                bool finalize_exit = false;
                {
                    std::lock_guard<std::mutex> lock(trace_mutex_);
                    if (trace_.active && trace_.stop_on_process_exit && !selected_summary())
                        finalize_exit = true;
                }
                if (finalize_exit) finalize_trace("process_exit");
                continue;
            }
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
            if (event.event_flags & AKDBG_EVENT_LIFECYCLE) {
                std::uint64_t start_time = 0;
                const auto summary = read_process_summary(event.pid);
                if (summary) start_time = summary->start_time_ticks;
                Writer payload;
                payload.u64(event.sequence);
                payload.u64(event.timestamp_ns);
                payload.i32(event.pid);
                payload.i32(event.tid);
                payload.u32(event.stop_reason);
                payload.u64(start_time);
                if (!send_frame(Command::LifecycleEvent, 0, 0, akdbg::kEventFlag, payload)) break;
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
            if ((event.event_flags & AKDBG_EVENT_STOPPED) &&
                !(event.event_flags & AKDBG_EVENT_EARLY_STOP)) {
                bool trace_owns = false;
                {
                    std::lock_guard<std::mutex> lock(trace_mutex_);
                    trace_owns = trace_.active && !trace_.complete;
                }
                if (trace_owns) {
                    handle_trace_capture_and_resume(event, logical_id, process_start_time);
                    continue;
                }
            }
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
            payload.u64(event.tpidr_el0);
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
    std::mutex trace_mutex_;
    TraceSessionState trace_;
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

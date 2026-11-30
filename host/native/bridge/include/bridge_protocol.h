#ifndef AKDBG_BRIDGE_PROTOCOL_H
#define AKDBG_BRIDGE_PROTOCOL_H

#include <cstddef>
#include <cstdint>

namespace akdbg {

constexpr std::uint32_t kWireMagic = 0x4742444bU;
constexpr std::uint16_t kWireVersion = 11;
constexpr std::size_t kMaxLogicalBreakpoints = 64;
constexpr std::uint32_t kMaxPayload = 8U * 1024U * 1024U;
constexpr std::size_t kAuthTokenSize = 32;
constexpr std::uint32_t kResponseFlag = 1U << 0;
constexpr std::uint32_t kEventFlag = 1U << 1;

enum class Command : std::uint16_t {
    Hello = 1,
    Ping = 2,
    ListProcesses = 10,
    OpenProcess = 11,
    QueryProcess = 12,
    ListThreads = 13,
    ListRegions = 14,
    ReadMemory = 15,
    QueryAddress = 16,
    ReadMemoryEx = 17,
    SetBreakpoint = 20,
    ClearBreakpoint = 21,
    ListBreakpoints = 22,
    ResumeBreakpoint = 23,
    AddWatch = 24,
    ClearWatch = 25,
    ListWatches = 26,
    WriteMemory = 27,
    InjectLibrary = 28,
    ResumeWithRegs = 29,
    SetThreadBreakpoint = 30,
    ResumeStoppedWithRegs = 31,
    StartTraceSession = 40,
    TraceSessionStatus = 41,
    TraceSessionEvents = 42,
    TraceSessionStop = 43,
    TraceSessionExport = 44,
    BreakpointCoverage = 45,
    TraceSessionMaps = 46,
    BreakpointCapacity = 47, UserEntry = 48, AddScopedWatch = 49, ClearWatchStatus = 50,
    BreakpointHit = 0x8001,
    WatchExpired = 0x8002,
    TraceEvent = 0x8003,
    LifecycleEvent = 0x8004,
};

#pragma pack(push, 1)
struct FrameHeader {
    std::uint32_t magic;
    std::uint16_t version;
    std::uint16_t command;
    std::uint32_t request_id;
    std::int32_t status;
    std::uint32_t payload_size;
    std::uint32_t flags;
    std::uint64_t session_id;
};
#pragma pack(pop)

static_assert(sizeof(FrameHeader) == 32);

}  // namespace akdbg

#endif

using KernelDBG.Avalonia.Client.Models;

namespace KernelDBG.Mcp.Server.Runtime;

internal static class BreakpointLimits
{
    internal const int BatchRequestSize = 64;
    internal const int LogicalBreakpoints = 64;
}

public sealed record KernelDbgLaunchProfile(
    string Executable,
    string[]? Arguments = null,
    string? WorkingDirectory = null,
    IReadOnlyDictionary<string, string>? Environment = null,
    uint? Uid = null,
    bool StartupStop = true,
    bool OpenProcess = true,
    bool UseSetsid = true,
    bool UseNohup = true,
    bool CleanupExisting = false,
    string? StdoutPath = null,
    string? StderrPath = null,
    string PauseAt = "exec");

public sealed record KernelDbgBreakpointSpec(
    string Address,
    string Type = "execute",
    uint Length = 4,
    string AddressMode = "runtime_absolute",
    string? Module = null,
    bool AllThreads = true,
    string? StaticImageBase = null,
    string? CaptureProfile = null,
    string? Role = null,
    string? ThreadScope = null,
    int? Tid = null,
    string? ThreadStartTimeTicks = null,
    string? ModuleMatch = null,
    string? ModuleDevice = null,
    string? ModuleInode = null,
    string? RegionAlias = null);

public sealed record KernelDbgMemorySnapshotSpec(
    string? Address = null,
    string? Base = null,
    long Offset = 0,
    int Before = 0,
    int After = 0,
    int? Length = null,
    long[]? PointerOffsets = null);

public sealed record KernelDbgTraceCapture(
    bool Registers = true,
    bool MapsOnStart = true,
    KernelDbgMemorySnapshotSpec[]? Memory = null,
    string[]? RegisterNames = null,
    string? Profile = null,
    bool CaptureSimd = false,
    string Consistency = "thread_only",
    uint ConsistencyTimeoutMs = 200);

public sealed record KernelDbgTraceSessionOptions(
    int MaxEvents = 1000,
    int MaxDurationMs = 30000,
    bool AutoContinue = true,
    int[]? Tids = null,
    uint[]? BreakpointIds = null,
    KernelDbgTraceCapture? Capture = null,
    string? SessionId = null,
    string? DeviceOutputPath = null,
    string RetentionPolicy = "memory",
    ulong MemoryQuotaBytes = 256 * 1024 * 1024,
    int RecentEventLimit = 256);

public sealed record KernelDbgBatchRunOptions(
    KernelDbgLaunchProfile LaunchProfile,
    KernelDbgBreakpointSpec[]? Breakpoints = null,
    KernelDbgTraceCapture? Capture = null,
    int Runs = 1,
    int DelayBetweenRunsMs = 500,
    int MaxEventsPerRun = 1000,
    int MaxDurationPerRunMs = 30000,
    int StartupTimeoutSeconds = 30,
    string? Module = null,
    string? OutputDirectory = null,
    string[]? StatisticsRegisters = null,
    string TargetPolicy = "retain");

public sealed record KernelDbgTraceCleanupResult(bool Complete, string[] RemainingStops,
    uint[] RemainingBreakpoints, uint[] RemainingWatches, string[] Errors);

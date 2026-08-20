using KernelDBG.Avalonia.Client.Models;

namespace KernelDBG.Mcp.Server.Runtime;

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
    string? StderrPath = null);

public sealed record KernelDbgBreakpointSpec(
    string Address,
    string Type = "execute",
    uint Length = 4,
    string AddressMode = "runtime_absolute",
    string? Module = null,
    bool AllThreads = true);

public sealed record KernelDbgMemorySnapshotSpec(
    string? Address = null,
    string? Base = null,
    long Offset = 0,
    int Before = 0,
    int After = 0,
    int? Length = null);

public sealed record KernelDbgTraceCapture(
    bool Registers = true,
    bool MapsOnStart = true,
    KernelDbgMemorySnapshotSpec[]? Memory = null);

public sealed record KernelDbgTraceSessionOptions(
    int MaxEvents = 1000,
    int MaxDurationMs = 30000,
    bool AutoContinue = true,
    int[]? Tids = null,
    uint[]? BreakpointIds = null,
    KernelDbgTraceCapture? Capture = null,
    string? SessionId = null,
    string? DeviceOutputPath = null);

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
    string? OutputDirectory = null);

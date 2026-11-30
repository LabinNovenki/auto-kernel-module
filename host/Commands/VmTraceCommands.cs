using System.ComponentModel;
using KernelDBG.Cli.Runtime;

namespace KernelDBG.Cli.Commands;

public static class VmTraceCommands
{
    [CliCommand, Description("Attach by PID or unique process name, register a PID-identity-scoped module watch before inspecting maps, and optionally install deferred breakpoints. Returns load_stopped or already_loaded; already_loaded does not imply a pause. A load stop remains stopped until explicit continue.")]
    public static async Task<string> attach_wait_module(KernelDbgAgentHost host, string module,
        int? pid = null, string? process_name = null, KernelDbgBreakpointSpec[]? breakpoints = null,
        int timeout_seconds = 90, bool resume_startup_stop = false, CancellationToken cancellationToken = default)
        => DebugJson.Serialize(await host.AttachWaitModuleAsync(pid, process_name, module, breakpoints,
            TimeSpan.FromSeconds(Math.Clamp(timeout_seconds, 1, 300)), cancellationToken, resume_startup_stop));

    [CliCommand, Description("Launch a root native target from a structured profile. Paths are restricted to /data/local/tmp and /data/adb; argv, environment and working_directory are validated separately.")]
    public static async Task<string> launch_profile_run(KernelDbgAgentHost host, KernelDbgLaunchProfile launch_profile, int timeout_seconds = 90, CancellationToken cancellationToken = default)
        => DebugJson.Serialize(await host.LaunchProfileAsync(launch_profile, TimeSpan.FromSeconds(Math.Clamp(timeout_seconds, 1, 300)), cancellationToken));

    [CliCommand, Description("Install multiple hardware breakpoints with runtime_absolute or module_relative/static address normalization. Per-item failures are returned without discarding successful installs.")]
    public static async Task<string> breakpoint_batch_set(KernelDbgAgentHost host, KernelDbgBreakpointSpec[] breakpoints, CancellationToken cancellationToken = default)
        => DebugJson.Serialize(await host.SetBreakpointBatchAsync(breakpoints, cancellationToken));

    [CliCommand, Description("Report each logical breakpoint's exact/current/future thread scope, covered TID/start-time identities and per-TID installation failures.")]
    public static async Task<string> breakpoint_coverage(KernelDbgAgentHost host, CancellationToken cancellationToken = default)
        => DebugJson.Serialize(await host.VmBreakpointCoverageAsync(cancellationToken));

    [CliCommand, Description("Create a bridge-hosted continuous trace session. The bridge captures registers and optional register-based memory snapshots, then automatically continues without client polling. One session runs at a time.")]
    public static async Task<string> trace_session_create(KernelDbgAgentHost host, KernelDbgTraceSessionOptions options, CancellationToken cancellationToken = default)
        => DebugJson.Serialize(await host.StartVmTraceAsync(options, cancellationToken));

    [CliCommand, Description("Return continuous trace status, including event count and sequence-gap detection.")]
    public static async Task<string> trace_session_status(KernelDbgAgentHost host, CancellationToken cancellationToken = default)
        => DebugJson.Serialize(await host.VmTraceStatusAsync(cancellationToken));

    [CliCommand, Description("Read a repeatable retained event page using cursor (default 0). Returns next_cursor, has_more, total and page range. consume explicitly marks observation without deleting exportable data. Snapshot bytes are omitted unless include_snapshots=true. unconsumed_only is a deprecated no-op compatibility parameter.")]
    public static async Task<string> trace_session_events(KernelDbgAgentHost host, bool unconsumed_only = false, int limit = 100,
        int cursor = 0, bool consume = false, bool include_snapshots = false, string[]? fields = null, CancellationToken cancellationToken = default)
        => DebugJson.Serialize(await host.VmTraceEventsAsync(cursor, consume, Math.Clamp(limit, 1, 10000), include_snapshots, fields, cancellationToken));

    [CliCommand, Description("Stop automatic collection. Existing events and snapshots remain available for export.")]
    public static async Task<string> trace_session_stop(KernelDbgAgentHost host, CancellationToken cancellationToken = default)
        => DebugJson.Serialize(await host.StopVmTraceAsync(cancellationToken));

    [CliCommand, Description("Atomically export every retained event of a stopped trace from cursor 0 as kerneldbg.trace Schema v2. Includes run identity, module maps, capture profile, PSTATE/NZCV, registers and integrity. Prior event reads never affect export.")]
    public static async Task<string> trace_session_export(KernelDbgAgentHost host, [LocalPath, Description("macOS output path.")] string output_path, bool include_snapshots = true, CancellationToken cancellationToken = default)
        => DebugJson.Serialize(await host.ExportVmTraceAsync(output_path, include_snapshots, cancellationToken));

    [CliCommand, Description("Run a transaction per launch: retain startup stop, open process, resolve maps, install breakpoints, create trace, continue, export, and always clean up owned resources. Writes unique batch/run artifacts and returns integrity and configurable register statistics. Requires startup_stop=true.")]
    public static async Task<string> batch_trace_run(KernelDbgAgentHost host, KernelDbgBatchRunOptions options, CancellationToken cancellationToken = default)
        => DebugJson.Serialize(await host.RunBatchTraceAsync(options, cancellationToken));

    [CliCommand, Description("Return buffered process/thread lifecycle events (thread create/exit, process exit) observed for instrumented targets.")]
    public static string lifecycle_events(KernelDbgAgentHost host)
        => DebugJson.Serialize(host.GetLifecycleEvents());
}

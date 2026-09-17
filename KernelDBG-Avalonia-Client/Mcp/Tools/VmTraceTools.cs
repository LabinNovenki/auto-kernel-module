using System.ComponentModel;
using KernelDBG.Mcp.Server.Runtime;
using ModelContextProtocol.Server;

namespace KernelDBG.Mcp.Server.Tools;

[McpServerToolType]
public static class VmTraceTools
{
    [McpServerTool, Description("Attach by PID or unique process name, register a PID-identity-scoped module watch before inspecting maps, and optionally install deferred breakpoints. Returns load_stopped or already_loaded; already_loaded does not imply a pause. A load stop remains stopped until explicit continue.")]
    public static async Task<string> kerneldbg_attach_wait_module(KernelDbgAgentHost host, string module,
        int? pid = null, string? process_name = null, KernelDbgBreakpointSpec[]? breakpoints = null,
        int timeout_seconds = 90, bool resume_startup_stop = false, CancellationToken cancellationToken = default)
        => McpJson.Serialize(await host.AttachWaitModuleAsync(pid, process_name, module, breakpoints,
            TimeSpan.FromSeconds(Math.Clamp(timeout_seconds, 1, 300)), cancellationToken, resume_startup_stop));

    [McpServerTool, Description("Launch a root native target from a structured profile. Paths are restricted to /data/local/tmp and /data/adb; argv, environment and working_directory are validated separately.")]
    public static async Task<string> kerneldbg_launch_profile_run(KernelDbgAgentHost host, KernelDbgLaunchProfile launch_profile, int timeout_seconds = 90, CancellationToken cancellationToken = default)
        => McpJson.Serialize(await host.LaunchProfileAsync(launch_profile, TimeSpan.FromSeconds(Math.Clamp(timeout_seconds, 1, 300)), cancellationToken));

    [McpServerTool, Description("Install multiple hardware breakpoints with runtime_absolute or module_relative/static address normalization. Per-item failures are returned without discarding successful installs.")]
    public static async Task<string> kerneldbg_breakpoint_batch_set(KernelDbgAgentHost host, KernelDbgBreakpointSpec[] breakpoints, CancellationToken cancellationToken = default)
        => McpJson.Serialize(await host.SetBreakpointBatchAsync(breakpoints, cancellationToken));

    [McpServerTool, Description("Report each logical breakpoint's exact/current/future thread scope, covered TID/start-time identities and per-TID installation failures.")]
    public static async Task<string> kerneldbg_breakpoint_coverage(KernelDbgAgentHost host, CancellationToken cancellationToken = default)
        => McpJson.Serialize(await host.VmBreakpointCoverageAsync(cancellationToken));

    [McpServerTool, Description("Create a bridge-hosted continuous trace session. The bridge captures registers and optional register-based memory snapshots, then automatically continues without client polling. One session runs at a time.")]
    public static async Task<string> kerneldbg_trace_session_create(KernelDbgAgentHost host, KernelDbgTraceSessionOptions options, CancellationToken cancellationToken = default)
        => McpJson.Serialize(await host.StartVmTraceAsync(options, cancellationToken));

    [McpServerTool, Description("Return continuous trace status, including event count and sequence-gap detection.")]
    public static async Task<string> kerneldbg_trace_session_status(KernelDbgAgentHost host, CancellationToken cancellationToken = default)
        => McpJson.Serialize(await host.VmTraceStatusAsync(cancellationToken));

    [McpServerTool, Description("Read a repeatable retained event page using cursor (default 0). Returns next_cursor, has_more, total and page range. consume explicitly marks observation without deleting exportable data. Snapshot bytes are omitted unless include_snapshots=true. unconsumed_only is a deprecated no-op compatibility parameter.")]
    public static async Task<string> kerneldbg_trace_session_events(KernelDbgAgentHost host, bool unconsumed_only = false, int limit = 100,
        int cursor = 0, bool consume = false, bool include_snapshots = false, string[]? fields = null, CancellationToken cancellationToken = default)
        => McpJson.Serialize(await host.VmTraceEventsAsync(cursor, consume, Math.Clamp(limit, 1, 10000), include_snapshots, fields, cancellationToken));

    [McpServerTool, Description("Stop automatic collection. Existing events and snapshots remain available for export.")]
    public static async Task<string> kerneldbg_trace_session_stop(KernelDbgAgentHost host, CancellationToken cancellationToken = default)
        => McpJson.Serialize(await host.StopVmTraceAsync(cancellationToken));

    [McpServerTool, Description("Atomically export every retained event of a stopped trace from cursor 0 as kerneldbg.trace Schema v2. Includes run identity, module maps, capture profile, PSTATE/NZCV, registers and integrity. Prior event reads never affect export.")]
    public static async Task<string> kerneldbg_trace_session_export(KernelDbgAgentHost host, [Description("Absolute Windows output path.")] string output_path, bool include_snapshots = true, CancellationToken cancellationToken = default)
        => McpJson.Serialize(await host.ExportVmTraceAsync(output_path, include_snapshots, cancellationToken));

    [McpServerTool, Description("Run a transaction per launch: retain startup stop, open process, resolve maps, install breakpoints, create trace, continue, export, and always clean up owned resources. Writes unique batch/run artifacts and returns integrity and configurable register statistics. Requires startup_stop=true.")]
    public static async Task<string> kerneldbg_batch_trace_run(KernelDbgAgentHost host, KernelDbgBatchRunOptions options, CancellationToken cancellationToken = default)
        => McpJson.Serialize(await host.RunBatchTraceAsync(options, cancellationToken));

    [McpServerTool, Description("Return buffered process/thread lifecycle events (thread create/exit, process exit) observed for instrumented targets.")]
    public static string kerneldbg_lifecycle_events(KernelDbgAgentHost host)
        => McpJson.Serialize(host.GetLifecycleEvents());
}

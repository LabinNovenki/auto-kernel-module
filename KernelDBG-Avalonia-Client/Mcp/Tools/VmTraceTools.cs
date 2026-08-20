using System.ComponentModel;
using KernelDBG.Mcp.Server.Runtime;
using ModelContextProtocol.Server;

namespace KernelDBG.Mcp.Server.Tools;

[McpServerToolType]
public static class VmTraceTools
{
    [McpServerTool, Description("Launch a root native target from a structured profile. Paths are restricted to /data/local/tmp and /data/adb; argv, environment and working_directory are validated separately.")]
    public static async Task<string> kerneldbg_launch_profile_run(KernelDbgAgentHost host, KernelDbgLaunchProfile launch_profile, int timeout_seconds = 90, CancellationToken cancellationToken = default)
        => McpJson.Serialize(await host.LaunchProfileAsync(launch_profile, TimeSpan.FromSeconds(Math.Clamp(timeout_seconds, 1, 300)), cancellationToken));

    [McpServerTool, Description("Install multiple hardware breakpoints with runtime_absolute or module_relative/static address normalization. Per-item failures are returned without discarding successful installs.")]
    public static async Task<string> kerneldbg_breakpoint_batch_set(KernelDbgAgentHost host, KernelDbgBreakpointSpec[] breakpoints, CancellationToken cancellationToken = default)
        => McpJson.Serialize(await host.SetBreakpointBatchAsync(breakpoints, cancellationToken));

    [McpServerTool, Description("Create a bridge-hosted continuous trace session. The bridge captures registers and optional register-based memory snapshots, then automatically continues without client polling. One session runs at a time.")]
    public static async Task<string> kerneldbg_trace_session_create(KernelDbgAgentHost host, KernelDbgTraceSessionOptions options, CancellationToken cancellationToken = default)
        => McpJson.Serialize(await host.StartVmTraceAsync(options, cancellationToken));

    [McpServerTool, Description("Return continuous trace status, including event count and sequence-gap detection.")]
    public static async Task<string> kerneldbg_trace_session_status(KernelDbgAgentHost host, CancellationToken cancellationToken = default)
        => McpJson.Serialize(await host.VmTraceStatusAsync(cancellationToken));

    [McpServerTool, Description("Return retained trace events. unconsumed_only=true returns events once; false returns all retained events.")]
    public static async Task<string> kerneldbg_trace_session_events(KernelDbgAgentHost host, bool unconsumed_only = true, int limit = 1000, CancellationToken cancellationToken = default)
        => McpJson.Serialize(await host.VmTraceEventsAsync(unconsumed_only, Math.Clamp(limit, 1, 10000), cancellationToken));

    [McpServerTool, Description("Stop automatic collection. Existing events and snapshots remain available for export.")]
    public static async Task<string> kerneldbg_trace_session_stop(KernelDbgAgentHost host, CancellationToken cancellationToken = default)
        => McpJson.Serialize(await host.StopVmTraceAsync(cancellationToken));

    [McpServerTool, Description("Export the current continuous trace as Unicorn-oriented JSON containing register snapshots and captured memory in base64.")]
    public static async Task<string> kerneldbg_trace_session_export(KernelDbgAgentHost host, [Description("Absolute Windows output path.")] string output_path, bool include_snapshots = true, CancellationToken cancellationToken = default)
        => McpJson.Serialize(await host.ExportVmTraceAsync(output_path, include_snapshots, cancellationToken));

    [McpServerTool, Description("Run the same launch+breakpoint+trace pipeline N times, re-reading the module base each run to handle ASLR, and summarize per-run module base, event count, sequence gap, dropped events and distinct X5 handlers. Optionally writes run-*/snapshot.json and events.jsonl under output_directory.")]
    public static async Task<string> kerneldbg_batch_trace_run(KernelDbgAgentHost host, KernelDbgBatchRunOptions options, CancellationToken cancellationToken = default)
        => McpJson.Serialize(await host.RunBatchTraceAsync(options, cancellationToken));

    [McpServerTool, Description("Return buffered process/thread lifecycle events (thread create/exit, process exit) observed for instrumented targets.")]
    public static string kerneldbg_lifecycle_events(KernelDbgAgentHost host)
        => McpJson.Serialize(host.GetLifecycleEvents());
}

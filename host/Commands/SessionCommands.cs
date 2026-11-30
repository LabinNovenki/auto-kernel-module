using System.ComponentModel;
using KernelDBG.Cli.Runtime;

namespace KernelDBG.Cli.Commands;

public static class SessionCommands
{
    [CliCommand, Description("Initialize the KernelDBG ADB runtime. Optional before device-connect when supplying a custom bridge.")]
    public static async Task<string> initialize(
        KernelDbgAgentHost host,
        [LocalPath, Description("Optional local path to akdbg-bridge. Leave null for the packaged bridge.")] string? bridge_binary = null,
        CancellationToken cancellationToken = default)
        => DebugJson.Serialize(await host.InitializeAsync(bridge_binary, cancellationToken));

    [CliCommand, Description("Return compact KernelDBG session state. Connection metadata is omitted by default because device-connect already returns it; set include_connection=true only when needed.")]
    public static string status(
        KernelDbgAgentHost host,
        bool include_connection = false,
        [Description("Optional register names for stopped thread snapshots.")] string[]? registers = null)
        => DebugJson.Serialize(host.StatusObject(include_connection, registers));

    [CliCommand(local: true), Description("List Android devices visible through ADB, including offline and unauthorized devices.")]
    public static async Task<string> device_list(CancellationToken cancellationToken = default)
        => DebugJson.Serialize(await KernelDbgAgentHost.ListAdbDevicesAsync(cancellationToken));

    [CliCommand, Description("Deploy the packaged root bridge and connect to one authorized Android device. Replaces any existing connection.")]
    public static async Task<string> device_connect(
        KernelDbgAgentHost host,
        [Description("Exact ADB serial returned by device-list.")] string serial,
        CancellationToken cancellationToken = default)
        => DebugJson.Serialize(await host.ConnectAsync(serial, cancellationToken));

    [CliCommand, Description("Disconnect the device, stop the bridge and release KernelDBG session state. Active Trace is cancelled first.")]
    public static async Task<string> device_disconnect(KernelDbgAgentHost host, CancellationToken cancellationToken = default)
        => DebugJson.Serialize(await host.DisconnectAsync(cancellationToken));

    [CliCommand, Description("List processes. Use app_only=false for native/system targets. start_time_ticks is the stable process identity for process-open.")]
    public static async Task<string> process_list(
        KernelDbgAgentHost host,
        [Description("Only return app UID processes when true.")] bool app_only = true,
        [Description("Optional case-insensitive filter over PID, UID, name and command line.")] string? query = null,
        CancellationToken cancellationToken = default)
    {
        var values = await host.ListProcessesAsync(app_only, query, cancellationToken);
        return DebugJson.Serialize(values.Select(value => new
        {
            value.Pid, value.Tgid, value.ParentPid, value.Uid,
            rss_bytes = value.RssBytes.ToString(),
            start_time_ticks = value.StartTimeTicks.ToString(),
            value.State, value.Name, value.CommandLine,
        }));
    }

    [CliCommand, Description("Open one process for all subsequent process-scoped commands. If start_time_ticks is omitted, the session resolves the current identity by PID.")]
    public static async Task<string> process_open(
        KernelDbgAgentHost host,
        [Description("Target PID.")] int pid,
        [Description("Optional decimal /proc start-time identity from process-list.")] string? start_time_ticks = null,
        CancellationToken cancellationToken = default)
    {
        ulong? identity = null;
        if (!string.IsNullOrWhiteSpace(start_time_ticks)) identity = DebugJson.Address(start_time_ticks, nameof(start_time_ticks));
        var process = await host.OpenProcessAsync(pid, identity, cancellationToken);
        return DebugJson.Serialize(new
        {
            process.Pid, process.Tgid, process.ParentPid, process.Uid,
            rss_bytes = process.RssBytes.ToString(),
            start_time_ticks = process.StartTimeTicks.ToString(),
            process.State, process.Name, process.CommandLine, process.ThreadCount,
            mm_cookie = process.MmCookie.ToString(),
            pgd_physical = DebugJson.Hex(process.PgdPhysical),
            start_code = DebugJson.Hex(process.StartCode), end_code = DebugJson.Hex(process.EndCode),
            start_data = DebugJson.Hex(process.StartData), end_data = DebugJson.Hex(process.EndData),
            start_brk = DebugJson.Hex(process.StartBrk), brk = DebugJson.Hex(process.Brk),
            start_stack = DebugJson.Hex(process.StartStack),
            process.Executable, process.SecurityContext,
        });
    }

    [CliCommand, Description("Refresh metadata for the currently open process and fail if its identity changed.")]
    public static async Task<string> process_query(KernelDbgAgentHost host, CancellationToken cancellationToken = default)
        => DebugJson.Serialize(await host.QueryProcessAsync(cancellationToken));

    [CliCommand, Description("List current threads of the open process. start_time_ticks prevents TID-reuse mistakes when setting a thread-specific breakpoint or Trace.")]
    public static async Task<string> thread_list(KernelDbgAgentHost host, CancellationToken cancellationToken = default)
    {
        var threads = await host.ListThreadsAsync(cancellationToken);
        return DebugJson.Serialize(threads.Select(value => new
        {
            value.Tid,
            start_time_ticks = value.StartTimeTicks.ToString(),
            value.State,
            value.Name,
        }));
    }
}

using System.ComponentModel;
using KernelDBG.Mcp.Server.Runtime;
using ModelContextProtocol.Server;

namespace KernelDBG.Mcp.Server.Tools;

[McpServerToolType]
public static class SessionTools
{
    [McpServerTool, Description("Initialize the KernelDBG ADB runtime. Call this first. The default bridge path is taken from the MCP installation directory.")]
    public static async Task<string> kerneldbg_initialize(
        KernelDbgAgentHost host,
        [Description("Optional absolute path to akdbg-bridge. Leave null for the packaged bridge.")] string? bridge_binary = null,
        CancellationToken cancellationToken = default)
        => McpJson.Serialize(await host.InitializeAsync(bridge_binary, cancellationToken));

    [McpServerTool, Description("Return compact KernelDBG MCP state. Connection metadata is omitted by default because device_connect already returns it; set include_connection=true only when needed.")]
    public static string kerneldbg_status(
        KernelDbgAgentHost host,
        bool include_connection = false,
        [Description("Optional register names for stopped thread snapshots.")] string[]? registers = null)
        => McpJson.Serialize(host.StatusObject(include_connection, registers));

    [McpServerTool, Description("List Android devices visible through ADB, including offline and unauthorized devices.")]
    public static async Task<string> kerneldbg_device_list(KernelDbgAgentHost host, CancellationToken cancellationToken = default)
        => McpJson.Serialize(await host.ListDevicesAsync(cancellationToken));

    [McpServerTool, Description("Deploy the packaged root bridge and connect to one authorized Android device. Replaces any existing connection.")]
    public static async Task<string> kerneldbg_device_connect(
        KernelDbgAgentHost host,
        [Description("Exact ADB serial returned by kerneldbg_device_list.")] string serial,
        CancellationToken cancellationToken = default)
        => McpJson.Serialize(await host.ConnectAsync(serial, cancellationToken));

    [McpServerTool, Description("Disconnect the device, stop the bridge and release KernelDBG session state. Active Trace is cancelled first.")]
    public static async Task<string> kerneldbg_device_disconnect(KernelDbgAgentHost host, CancellationToken cancellationToken = default)
        => McpJson.Serialize(await host.DisconnectAsync(cancellationToken));

    [McpServerTool, Description("List processes. Use app_only=false for native/system targets. start_time_ticks is the stable process identity for process_open.")]
    public static async Task<string> kerneldbg_process_list(
        KernelDbgAgentHost host,
        [Description("Only return app UID processes when true.")] bool app_only = true,
        [Description("Optional case-insensitive filter over PID, UID, name and command line.")] string? query = null,
        CancellationToken cancellationToken = default)
    {
        var values = await host.ListProcessesAsync(app_only, query, cancellationToken);
        return McpJson.Serialize(values.Select(value => new
        {
            value.Pid, value.Tgid, value.ParentPid, value.Uid,
            rss_bytes = value.RssBytes.ToString(),
            start_time_ticks = value.StartTimeTicks.ToString(),
            value.State, value.Name, value.CommandLine,
        }));
    }

    [McpServerTool, Description("Open one process for all subsequent process-scoped tools. If start_time_ticks is omitted, the server resolves the current identity by PID.")]
    public static async Task<string> kerneldbg_process_open(
        KernelDbgAgentHost host,
        [Description("Target PID.")] int pid,
        [Description("Optional decimal /proc start-time identity from process_list.")] string? start_time_ticks = null,
        CancellationToken cancellationToken = default)
    {
        ulong? identity = null;
        if (!string.IsNullOrWhiteSpace(start_time_ticks)) identity = McpJson.Address(start_time_ticks, nameof(start_time_ticks));
        var process = await host.OpenProcessAsync(pid, identity, cancellationToken);
        return McpJson.Serialize(new
        {
            process.Pid, process.Tgid, process.ParentPid, process.Uid,
            rss_bytes = process.RssBytes.ToString(),
            start_time_ticks = process.StartTimeTicks.ToString(),
            process.State, process.Name, process.CommandLine, process.ThreadCount,
            mm_cookie = process.MmCookie.ToString(),
            pgd_physical = McpJson.Hex(process.PgdPhysical),
            start_code = McpJson.Hex(process.StartCode), end_code = McpJson.Hex(process.EndCode),
            start_data = McpJson.Hex(process.StartData), end_data = McpJson.Hex(process.EndData),
            start_brk = McpJson.Hex(process.StartBrk), brk = McpJson.Hex(process.Brk),
            start_stack = McpJson.Hex(process.StartStack),
            process.Executable, process.SecurityContext,
        });
    }

    [McpServerTool, Description("Refresh metadata for the currently open process and fail if its identity changed.")]
    public static async Task<string> kerneldbg_process_query(KernelDbgAgentHost host, CancellationToken cancellationToken = default)
        => McpJson.Serialize(await host.QueryProcessAsync(cancellationToken));

    [McpServerTool, Description("List current threads of the open process. start_time_ticks prevents TID-reuse mistakes when setting a thread-specific breakpoint or Trace.")]
    public static async Task<string> kerneldbg_thread_list(KernelDbgAgentHost host, CancellationToken cancellationToken = default)
    {
        var threads = await host.ListThreadsAsync(cancellationToken);
        return McpJson.Serialize(threads.Select(value => new
        {
            value.Tid,
            start_time_ticks = value.StartTimeTicks.ToString(),
            value.State,
            value.Name,
        }));
    }
}

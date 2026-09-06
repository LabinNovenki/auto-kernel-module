using System.ComponentModel;
using KernelDBG.Avalonia.Client.Models;
using KernelDBG.Mcp.Server.Runtime;
using ModelContextProtocol.Server;

namespace KernelDBG.Mcp.Server.Tools;

[McpServerToolType]
public static class DebugTools
{
    [McpServerTool, Description("Install a task-bound ARM64 hardware breakpoint/watchpoint and return its breakpoint_id. Use tid for an exact thread; all_threads expands to current threads only.")]
    public static async Task<string> kerneldbg_breakpoint_set(
        KernelDbgAgentHost host,
        [Description("Decimal or 0x-prefixed target address.")] string address,
        [Description("execute, write or read_write.")] string type = "execute",
        [Description("Hardware length: 1, 2, 4 or 8 bytes. Execute is normally 4.")] uint length = 4,
        bool all_threads = false,
        [Description("Optional exact TID. TID-specific mode currently supports execute/4 only.")] int? tid = null,
        [Description("Optional decimal thread start-time identity from thread_list.")] string? thread_start_time_ticks = null,
        CancellationToken cancellationToken = default)
    {
        ulong? identity = null;
        if (!string.IsNullOrWhiteSpace(thread_start_time_ticks))
            identity = McpJson.Address(thread_start_time_ticks, nameof(thread_start_time_ticks));
        var result = await host.SetBreakpointAsync(McpJson.Address(address, nameof(address)), ParseBreakpointType(type),
            length, all_threads, tid, identity, cancellationToken);
        return McpJson.Serialize(ProjectBreakpoint(result));
    }

    [McpServerTool, Description("List hardware breakpoint rules and their canonical breakpoint_id values for this MCP session.")]
    public static async Task<string> kerneldbg_breakpoint_list(KernelDbgAgentHost host, CancellationToken cancellationToken = default)
        => McpJson.Serialize((await host.ListBreakpointsAsync(cancellationToken)).Select(ProjectBreakpoint));

    [McpServerTool, Description("Remove a breakpoint rule by breakpoint_id. If a thread is already stopped, its separate stop_id remains resumable until continue/step.")]
    public static async Task<string> kerneldbg_breakpoint_clear(
        KernelDbgAgentHost host,
        [Description("The breakpoint_id returned by kerneldbg_breakpoint_set/list; this is not a stop_id.")] uint breakpoint_id,
        CancellationToken cancellationToken = default)
    {
        await host.ClearBreakpointAsync(breakpoint_id, cancellationToken);
        return McpJson.Serialize(new { breakpoint_id, cleared = true });
    }

    [McpServerTool, Description("Wait for a current or future STOPPED event. Omit breakpoint_id to match any stop; provide it only for an exact active breakpoint rule. A match includes stop_id, PC/SP, stop reason and the captured registers. Timeout or another breakpoint stopping returns immediately as a structured response with buffered_stops. Standard sequence: startup_launch_and_wait -> breakpoint_set -> execution_continue(stop_id) -> execution_wait_stop().")]
    public static async Task<string> kerneldbg_execution_wait_stop(
        KernelDbgAgentHost host,
        [Description("Optional breakpoint rule filter. Omitted means any STOPPED event; explicit means exact match. Never pass a stop_id here.")] uint? breakpoint_id = null,
        int? tid = null,
        [Description("Optional register field filter (x0..x30, pstate). Omit it to return the complete captured snapshot. PC and SP are always top-level fields.")] string[]? registers = null,
        [Description("Timeout in seconds, 1..600.")] int timeout_seconds = 30,
        CancellationToken cancellationToken = default)
    {
        timeout_seconds = Math.Clamp(timeout_seconds, 1, 600);
        var result = await host.WaitForExecutionStopAsync(
            breakpoint_id, tid, TimeSpan.FromSeconds(timeout_seconds), cancellationToken);
        return McpJson.Serialize(KernelDbgAgentHost.ProjectExecutionWait(result, registers));
    }

    [McpServerTool, Description("Return all threads currently known to be stopped by KernelDBG without consuming events. registers optionally filters snapshots.")]
    public static string kerneldbg_execution_stops(KernelDbgAgentHost host, string[]? registers = null)
        => McpJson.Serialize(host.GetStops(registers));

    [McpServerTool, Description("Non-blocking resume of one current STOPPED event. stop_id identifies the concrete stop snapshot and is never a breakpoint ID. It may be omitted only when tid (or the whole session) has exactly one current stop. After continuing, call execution_wait_stop() without an ID for any next stop, or pass breakpoint_id for an exact rule.")]
    public static async Task<string> kerneldbg_execution_continue(
        KernelDbgAgentHost host,
        [Description("Opaque stop_id returned by wait_stop/startup_wait/execution_stops, for example stop:123. Do not pass breakpoint_id.")] string? stop_id = null,
        [Description("Optional TID cross-check, or the resolver when stop_id is omitted.")] int? tid = null,
        CancellationToken cancellationToken = default)
    {
        var stopped = await host.ContinueStopAsync(stop_id, tid, cancellationToken);
        return McpJson.Serialize(new
        {
            stop_id = KernelDbgAgentHost.StopId(stopped),
            breakpoint_id = stopped.IsEarlyStop ? (uint?)null : stopped.LogicalId,
            stopped.Tid,
            state = "running",
            wait_required = false,
            next = "Call kerneldbg_execution_wait_stop() for any expected stop, or pass breakpoint_id for an exact breakpoint rule.",
        });
    }

    [McpServerTool, Description("Start one non-blocking real ARM64 instruction step from a concrete stop_id. Omit stop_id only when the selected TID/session has exactly one current stop.")]
    public static async Task<string> kerneldbg_execution_step(
        KernelDbgAgentHost host,
        string? stop_id = null,
        int? tid = null,
        CancellationToken cancellationToken = default)
    {
        var stopped = await host.StepStopAsync(stop_id, tid, cancellationToken);
        return McpJson.Serialize(new
        {
            stop_id = KernelDbgAgentHost.StopId(stopped),
            breakpoint_id = stopped.IsEarlyStop ? (uint?)null : stopped.LogicalId,
            stopped.Tid,
            state = "single_stepping",
            next = "kerneldbg_execution_wait_stop()",
        });
    }

    [McpServerTool, Description("Execute 1..1000 real ARM64 instructions and return the final stop in one call. Optionally stop early when PC reaches until_address.")]
    public static async Task<string> kerneldbg_execution_step_n(
        KernelDbgAgentHost host,
        int count = 1,
        string? stop_id = null,
        int? tid = null,
        [Description("Optional decimal or 0x PC that ends the batch early.")] string? until_address = null,
        [Description("Optional register names included in final stop snapshot.")] string[]? registers = null,
        CancellationToken cancellationToken = default)
    {
        ulong? until = string.IsNullOrWhiteSpace(until_address) ? null : McpJson.Address(until_address, nameof(until_address));
        var hit = await host.StepManyAsync(stop_id, tid, count, until, cancellationToken);
        return McpJson.Serialize(new { steps_requested = count, stopped_early = until is not null && hit.Pc == until, hit = KernelDbgAgentHost.ProjectHit(hit, registers) });
    }

    [McpServerTool, Description("Resume a stopped TID after changing registers. Use register_delta ({x0: \"0x...\", pc: \"0x...\"}) to change only fields from the stopped snapshot; legacy full registers/pc/sp/pstate remains supported. Requires confirm_register_write=true.")]
    public static async Task<string> kerneldbg_execution_resume_registers(
        KernelDbgAgentHost host,
        [Description("continue or single_step.")] string action,
        string? stop_id = null,
        int? tid = null,
        [Description("Legacy: exactly 31 decimal or 0x values for X0..X30.")] string[]? registers = null,
        string? pc = null,
        string? sp = null,
        string? pstate = null,
        [Description("Preferred delta map. Keys: x0..x30, pc, sp, pstate or nzcv.")] IReadOnlyDictionary<string, string>? register_delta = null,
        bool confirm_register_write = false,
        CancellationToken cancellationToken = default)
    {
        if (registers is not null && registers.Length != 31) throw new ArgumentException("registers must contain exactly X0..X30", nameof(registers));
        var values = registers?.Select((value, index) => McpJson.Address(value, $"registers[{index}]")).ToArray();
        var delta = register_delta?.ToDictionary(pair => pair.Key, pair => McpJson.Address(pair.Value, $"register_delta.{pair.Key}"), StringComparer.OrdinalIgnoreCase);
        var parsedAction = action.Trim().ToLowerInvariant() switch
        {
            "continue" => BreakpointResumeAction.Continue,
            "single_step" or "step" => BreakpointResumeAction.SingleStep,
            _ => throw new ArgumentException("action must be continue or single_step", nameof(action)),
        };
        var stopped = await host.ResumeWithRegistersAsync(stop_id, tid, parsedAction, values,
            string.IsNullOrWhiteSpace(pc) ? null : McpJson.Address(pc, nameof(pc)),
            string.IsNullOrWhiteSpace(sp) ? null : McpJson.Address(sp, nameof(sp)),
            string.IsNullOrWhiteSpace(pstate) ? null : McpJson.Address(pstate, nameof(pstate)),
            delta, confirm_register_write, cancellationToken);
        return McpJson.Serialize(new
        {
            stop_id = KernelDbgAgentHost.StopId(stopped),
            breakpoint_id = stopped.IsEarlyStop ? (uint?)null : stopped.LogicalId,
            stopped.Tid,
            action = parsedAction.ToString(),
            delta = delta?.Keys.Order(),
        });
    }

    [McpServerTool, Description("Add a one-shot startup watch. Types: exec basename, process_name, or executable library mapping. On match the target TID stops before returning to user mode.")]
    public static async Task<string> kerneldbg_startup_watch_add(
        KernelDbgAgentHost host,
        [Description("exec, process_name or library.")] string type,
        [Description("Exact basename/process name pattern.")] string pattern,
        [Description("Optional Android/Linux UID. Null matches any UID.")] uint? uid = null,
        [Description("Waiting-for-match timeout, 1..300 seconds.")] uint timeout_seconds = 60,
        bool allow_external_debugger_handoff = false,
        CancellationToken cancellationToken = default)
    {
        timeout_seconds = Math.Clamp(timeout_seconds, 1, 300);
        var watch = await host.AddWatchAsync(ParseWatchType(type), uid, timeout_seconds, pattern,
            allow_external_debugger_handoff, cancellationToken);
        return McpJson.Serialize(ProjectWatch(watch));
    }

    [McpServerTool, Description("List startup watches registered by this bridge session.")]
    public static async Task<string> kerneldbg_startup_watch_list(KernelDbgAgentHost host, CancellationToken cancellationToken = default)
        => McpJson.Serialize((await host.ListWatchesAsync(cancellationToken)).Select(ProjectWatch));

    [McpServerTool, Description("Remove one startup watch by logical ID.")]
    public static async Task<string> kerneldbg_startup_watch_clear(
        KernelDbgAgentHost host,
        uint logical_id,
        CancellationToken cancellationToken = default)
    {
        await host.ClearWatchAsync(logical_id, cancellationToken);
        return McpJson.Serialize(new { logical_id, cleared = true });
    }

    [McpServerTool, Description("Wait for one startup watch to stop a target. Optionally open the matched process automatically. The result includes executable identity and can return selected registers.")]
    public static async Task<string> kerneldbg_startup_wait(
        KernelDbgAgentHost host,
        uint logical_id,
        bool open_process = true,
        [Description("Optional register names: x0..x30 and pstate.")] string[]? registers = null,
        int timeout_seconds = 90,
        CancellationToken cancellationToken = default)
        => McpJson.Serialize(await host.WaitForStartupStopAsync(logical_id, open_process,
            TimeSpan.FromSeconds(Math.Clamp(timeout_seconds, 1, 600)), registers, cancellationToken));

    [McpServerTool, Description("Atomically add an exec startup watch, launch a root native executable from /data/local/tmp, wait for its retained startup stop, and open the matched process. This avoids caller-side launch/wait races.")]
    public static async Task<string> kerneldbg_startup_launch_and_wait(
        KernelDbgAgentHost host,
        [Description("Absolute target path under /data/local/tmp.")] string executable,
        [Description("Optional arguments; each may contain only letters, digits, spaces and ._/:+=,-.")] string[]? arguments = null,
        [Description("Optional Android/Linux UID filter for the startup watch.")] uint? uid = null,
        [Description("Timeout in seconds, 1..300.")] int timeout_seconds = 90,
        [Description("Optional register names included in the retained startup stop.")] string[]? registers = null,
        CancellationToken cancellationToken = default)
        => McpJson.Serialize(await host.LaunchAndWaitForStartupAsync(executable, arguments ?? [], uid,
            TimeSpan.FromSeconds(Math.Clamp(timeout_seconds, 1, 300)), registers, cancellationToken));

    private static BreakpointType ParseBreakpointType(string value) => value.Trim().ToLowerInvariant() switch
    {
        "execute" or "x" => BreakpointType.Execute,
        "write" or "w" => BreakpointType.Write,
        "read_write" or "readwrite" or "rw" => BreakpointType.ReadWrite,
        _ => throw new ArgumentException("type must be execute, write or read_write", nameof(value)),
    };

    private static EarlyAttachWatchType ParseWatchType(string value) => value.Trim().ToLowerInvariant() switch
    {
        "exec" or "program" => EarlyAttachWatchType.NativeExec,
        "process_name" or "process" => EarlyAttachWatchType.ProcessName,
        "library" or "module" => EarlyAttachWatchType.Library,
        _ => throw new ArgumentException("type must be exec, process_name or library", nameof(value)),
    };

    private static object ProjectBreakpoint(BreakpointRecord value) => new
    {
        breakpoint_id = value.Id,
        logical_id = value.Id, // Legacy response alias; new calls must use breakpoint_id.
        address = McpJson.Hex(value.Address),
        type = value.Type.ToString(),
        value.Length,
        all_threads = value.AllThreads,
        thread_ids = value.ThreadIds,
    };

    private static object ProjectWatch(EarlyAttachRule value) => new
    {
        logical_id = value.Id,
        type = value.Type.ToString(),
        value.Uid,
        timeout_ms = value.TimeoutMs,
        allow_external_debugger_handoff = value.AllowExternalDebuggerHandoff,
        value.Matched,
        matched_pid = value.MatchedPid,
        matched_tid = value.MatchedTid,
        value.Pattern,
    };
}

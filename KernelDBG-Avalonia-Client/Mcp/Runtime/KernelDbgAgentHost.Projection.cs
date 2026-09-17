using KernelDBG.Avalonia.Client.Models;

namespace KernelDBG.Mcp.Server.Runtime;

public sealed partial class KernelDbgAgentHost
{
    private static object ProjectConnection(ConnectionInfo connection) => new
    {
        device = connection.Device,
        bridge = new
        {
            protocol_version = connection.Bridge.ProtocolVersion,
            kernel_abi = connection.Bridge.KernelAbi,
            feature_flags = $"0x{connection.Bridge.FeatureFlags:x8}",
            max_read = connection.Bridge.MaxRead,
            perf_handle_budget = connection.Bridge.PerfHandleBudget,
            hardware_slots_known = connection.Bridge.ExecuteHardwareSlots is not null && connection.Bridge.WatchpointHardwareSlots is not null,
            execute_hardware_slots = connection.Bridge.ExecuteHardwareSlots,
            watchpoint_hardware_slots = connection.Bridge.WatchpointHardwareSlots,
            hardware_slots_scope = "per_cpu; perf enforces per_thread allocation; separate execute/watchpoint pools",
            batch_request_limit = BreakpointLimits.BatchRequestSize,
            logical_breakpoint_limit = BreakpointLimits.LogicalBreakpoints,
            event_capacity = connection.Bridge.EventCapacity,
            simd_capture = (connection.Bridge.FeatureFlags & (1u << 9)) != 0,
            exclusive_event_owner = (connection.Bridge.FeatureFlags & (1u << 10)) != 0,
            thread_group_snapshot = (connection.Bridge.FeatureFlags & (1u << 11)) != 0,
            connection.Bridge.KernelRelease,
            connection.Bridge.DeviceModel,
        },
        connection.LocalPort,
    };

    private static bool IsTerminalProcessState(string state) =>
        state.Equals("Z", StringComparison.OrdinalIgnoreCase) ||
        state.Equals("X", StringComparison.OrdinalIgnoreCase) ||
        state.StartsWith("zombie", StringComparison.OrdinalIgnoreCase) ||
        state.StartsWith("dead", StringComparison.OrdinalIgnoreCase);

    private static object ProjectProcess(ProcessSummary process) => new
    {
        process.Pid, process.Tgid, process.ParentPid, process.Uid,
        rss_bytes = process.RssBytes.ToString(),
        start_time_ticks = process.StartTimeTicks.ToString(),
        process.State, alive = !IsTerminalProcessState(process.State), process.Name, process.CommandLine,
        executable = process is ProcessMetadata metadata ? metadata.Executable : null,
    };

    internal static string StopId(BreakpointHit hit) => $"stop:{hit.Sequence}";

    internal static Dictionary<string, object?> ProjectHit(
        BreakpointHit hit, IEnumerable<string>? registerNames = null, bool fullSnapshot = false)
    {
        Dictionary<string, string>? registers = null;
        Dictionary<string, string>? extendedRegisters = null;
        if (fullSnapshot || registerNames is not null)
        {
            var requested = registerNames?.ToHashSet(StringComparer.OrdinalIgnoreCase);
            registers = hit.GeneralRegisterRows
                .Where(row => requested is null || requested.Contains(row.Name))
                .ToDictionary(row => row.Name.ToLowerInvariant(), row => row.Value, StringComparer.OrdinalIgnoreCase);
            extendedRegisters = hit.ExtendedRegisterRows
                .Where(row => requested is null || requested.Contains(row.Name))
                .ToDictionary(row => row.Name.ToLowerInvariant(), row => row.Value, StringComparer.OrdinalIgnoreCase);
        }

        var sourceKind = hit.IsEarlyStop ? "startup_watch" : "breakpoint";
        var stopReason = hit.IsExternalDebuggerHandoff ? "external_debugger_handoff"
            : hit.IsAutoResumed ? "auto_resumed"
            : hit.IsEarlyStop ? hit.StopReason switch
            {
                EarlyStopReason.NativeExec => "startup_exec",
                EarlyStopReason.ProcessName => "startup_process_name",
                EarlyStopReason.Library => "startup_library",
                _ => "startup_watch",
            }
            : hit.IsSingleStep ? "single_step"
            : "hardware_breakpoint";

        var projected = new Dictionary<string, object?>
        {
            ["stop_id"] = hit.IsStopped ? StopId(hit) : null,
            ["source_kind"] = sourceKind,
            ["source_id"] = hit.LogicalId,
            ["breakpoint_id"] = hit.IsEarlyStop ? null : hit.LogicalId,
            ["watch_id"] = hit.IsEarlyStop ? hit.LogicalId : null,
            ["logical_id"] = hit.LogicalId, // Legacy response alias; never use it as an execution-control parameter.
            ["sequence"] = hit.Sequence.ToString(),
            ["timestamp_ns"] = hit.TimestampNs.ToString(),
            ["address"] = McpJson.Hex(hit.Address),
            ["pc"] = McpJson.Hex(hit.Pc),
            ["sp"] = McpJson.Hex(hit.Sp),
            ["pid"] = hit.Pid,
            ["tid"] = hit.Tid,
            ["type"] = hit.Type.ToString(),
            ["flags"] = hit.EventFlags.ToString(),
            ["sequence_gap"] = hit.SequenceGap,
            ["rule_handle"] = hit.RuleHandle,
            ["stop_reason"] = stopReason,
            ["process_start_time_ticks"] = hit.ProcessStartTimeTicks.ToString(),
        };
        if (registers is not null) projected["registers"] = registers;
        if (extendedRegisters is { Count: > 0 }) projected["extended_registers"] = extendedRegisters;
        return projected;
    }

    internal static Dictionary<string, object?> ProjectStopSnapshot(
        BreakpointHit hit, IEnumerable<string>? registerNames = null)
        => ProjectHit(hit, registerNames, fullSnapshot: true);

    internal static object ProjectExecutionWait(
        ExecutionStopWaitResult result, IEnumerable<string>? registerNames = null)
    {
        var buffered = result.BufferedStops
            .Select(hit => ProjectStopSnapshot(hit, registerNames)).ToArray();
        var stop = result.Stop is null ? null : ProjectStopSnapshot(result.Stop, registerNames);
        var response = new Dictionary<string, object?>
        {
            ["outcome"] = result.Outcome,
            ["matched"] = result.Matched,
            ["requested_breakpoint_id"] = result.RequestedBreakpointId,
            ["requested_tid"] = result.RequestedTid,
            ["stop"] = stop,
            ["buffered_stops"] = buffered,
        };
        if (stop is not null)
            foreach (var (name, value) in stop)
                response.TryAdd(name, value); // Preserve the former successful top-level stop fields.
        return response;
    }

    private static object ProjectSearchResult(MemorySearchResult result) => new
    {
        address = McpJson.Hex(result.Address),
        value_hex = Convert.ToHexString(result.Value).ToLowerInvariant(),
        previous_hex = result.Previous is null ? null : Convert.ToHexString(result.Previous).ToLowerInvariant(),
        result.Permissions,
        path = result.RegionPath,
    };
}

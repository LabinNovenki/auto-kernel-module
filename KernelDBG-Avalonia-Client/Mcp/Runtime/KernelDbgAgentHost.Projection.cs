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
            max_breakpoints = connection.Bridge.MaxBreakpoints,
            event_capacity = connection.Bridge.EventCapacity,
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

    internal static object ProjectHit(BreakpointHit hit, IEnumerable<string>? registerNames = null)
    {
        Dictionary<string, string>? registers = null;
        if (registerNames is not null)
        {
            var requested = registerNames.ToHashSet(StringComparer.OrdinalIgnoreCase);
            registers = hit.GeneralRegisterRows
                .Where(row => requested.Contains(row.Name))
                .ToDictionary(row => row.Name.ToLowerInvariant(), row => row.Value, StringComparer.OrdinalIgnoreCase);
        }
        return new
        {
            logical_id = hit.LogicalId,
            sequence = hit.Sequence.ToString(),
            timestamp_ns = hit.TimestampNs.ToString(),
            address = McpJson.Hex(hit.Address), pc = McpJson.Hex(hit.Pc), sp = McpJson.Hex(hit.Sp),
            hit.Pid, hit.Tid, type = hit.Type.ToString(), flags = hit.EventFlags.ToString(),
            hit.SequenceGap, hit.RuleHandle, stop_reason = hit.StopReason.ToString(),
            process_start_time_ticks = hit.ProcessStartTimeTicks.ToString(),
            registers,
        };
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

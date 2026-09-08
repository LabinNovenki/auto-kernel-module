using System.Buffers.Binary;
using KernelDBG.Avalonia.Client.Models;

namespace KernelDBG.Mcp.Server.Runtime;

/// <summary>Offline helpers use captured bytes only and never read a running target.</summary>
public static class TraceAnalysis
{
    public static object RegisterStatistics(IReadOnlyList<TraceEvent> events, IEnumerable<string>? names = null)
    {
        var requested = (names ?? []).Select(name => name.ToLowerInvariant()).Distinct().ToArray();
        return requested.ToDictionary(name => name, name =>
        {
            if (!name.StartsWith('x') || !int.TryParse(name[1..], out var index) || index is < 0 or > 30)
                throw new ArgumentException($"Statistics register '{name}' must be x0..x30");
            var values = events.Where(evt => HasRegister(evt, index)).Select(evt => evt.Registers[index]).ToArray();
            return (object)new { samples = values.Length, distinct_count = values.Distinct().Count(),
                values = values.GroupBy(value => value).OrderByDescending(group => group.Count()).Take(128)
                    .Select(group => new { value = McpJson.Hex(group.Key), count = group.Count() }).ToArray(),
                truncated = values.Distinct().Take(129).Count() > 128 };
        });
    }

    public static object[] CorrelateExternalCalls(IReadOnlyList<TraceEvent> events,
        IReadOnlyDictionary<uint, string> roles, IReadOnlyList<MemoryRegion> modules,
        IReadOnlyDictionary<ulong, IReadOnlyList<MemoryRegion>>? mapsHistory = null)
    {
        var recent = new Dictionary<(int Pid, ulong ProcessStart, int Tid, ulong ThreadStart), TraceEvent>();
        var result = new List<object>();
        foreach (var evt in events.OrderBy(evt => evt.Sequence))
        {
            if (!roles.TryGetValue(evt.BreakpointId, out var role)) continue;
            var identity = (evt.Pid, evt.ProcessStartTime, evt.Tid, evt.ThreadStartTimeTicks);
            if (role is "dispatcher" or "handler") { recent[identity] = evt; continue; }
            if (role != "external-call") continue;
            var eventMaps = mapsHistory is null ? modules : mapsHistory.GetValueOrDefault(evt.MapsRevision) ?? [];
            recent.TryGetValue(identity, out var episode);
            result.Add(new
            {
                sequence = evt.Sequence.ToString(), pid = evt.Pid, tid = evt.Tid,
                thread_start_time_ticks = evt.ThreadStartTimeTicks.ToString(), thread_identity_complete = evt.ThreadStartTimeTicks != 0,
                pc = McpJson.Hex(evt.Pc), sp = McpJson.Hex(evt.Sp),
                lr = HasRegister(evt, 30) ? McpJson.Hex(evt.Registers[30]) : null,
                fp = HasRegister(evt, 29) ? McpJson.Hex(evt.Registers[29]) : null,
                arguments = evt.Registers.Take(9).Select((value, index) => (value, index)).Where(pair => HasRegister(evt, pair.index))
                    .ToDictionary(pair => $"x{pair.index}", pair => McpJson.Hex(pair.value)),
                module = DescribeAddress(evt.Pc, eventMaps), maps_revision = evt.MapsRevision.ToString(),
                episode_sequence = episode?.Sequence.ToString(),
                sequence_delta = episode is null ? null : (evt.Sequence - episode.Sequence).ToString(),
                timestamp_delta_ns = episode is null || evt.TimestampNs < episode.TimestampNs ? null : (evt.TimestampNs - episode.TimestampNs).ToString(),
                call_stack = UnwindSafely(evt, eventMaps, out _),
            });
        }
        return result.ToArray();
    }

    public static object[] Unwind(TraceEvent evt, IReadOnlyList<MemoryRegion> modules, int maximumFrames = 64)
    {
        if (maximumFrames is < 1 or > 256) throw new ArgumentOutOfRangeException(nameof(maximumFrames));
        var frames = new List<object>();
        var visited = new HashSet<ulong>();
        void Add(ulong address, string source, string confidence)
        {
            var normalized = NormalizeExecutableAddress(address, modules);
            if (normalized is null || !visited.Add(normalized.Value) || frames.Count >= maximumFrames) return;
            frames.Add(new { address = McpJson.Hex(normalized.Value), raw_address = McpJson.Hex(address), source, confidence,
                module = DescribeAddress(normalized.Value, modules) });
        }
        Add(evt.Pc, "pc", "high");
        var fp = HasRegister(evt, 29) ? evt.Registers[29] & 0x00ffffffffffffff : 0;
        var seenFp = new HashSet<ulong>();
        for (var index = 0; index < maximumFrames && fp != 0 && (fp & 7) == 0 && seenFp.Add(fp); index++)
        {
            if (!TryRead64(evt.Snapshots, fp, out var next) || fp > ulong.MaxValue - 8 || !TryRead64(evt.Snapshots, fp + 8, out var lr)) break;
            Add(lr, "exact_fp", "high");
            next &= 0x00ffffffffffffff;
            if (next <= fp || next - fp > 1024 * 1024) break;
            fp = next;
        }
        if (HasRegister(evt, 30)) Add(evt.Registers[30], "lr_candidate", "medium");
        for (ulong offset = 0; offset < 4096 && frames.Count < maximumFrames && evt.Sp <= ulong.MaxValue - offset; offset += 8)
            if (TryRead64(evt.Snapshots, evt.Sp + offset, out var candidate)) Add(candidate, "stack_scan", "low");
        return frames.ToArray();
    }

    public static object[] UnwindSafely(TraceEvent evt, IReadOnlyList<MemoryRegion> modules, out string? error)
    {
        try { error = null; return Unwind(evt, modules); }
        catch (Exception failure) { error = failure.Message; return []; }
    }

    public static ulong? NormalizeExecutableAddress(ulong address, IReadOnlyList<MemoryRegion> modules)
    {
        foreach (var candidate in new[] { address, address & 0x00ffffffffffffff, address & 0x0000ffffffffffff }.Distinct())
            if (modules.Any(region => region.Executable && candidate >= region.Start && candidate < region.End)) return candidate;
        return null;
    }

    private static bool HasRegister(TraceEvent evt, int index) => evt.Registers.Count > index && (evt.RegisterMask & (1u << index)) != 0;

    public static ulong ModuleLoadBias(MemoryRegion region, IReadOnlyList<MemoryRegion> modules)
    {
        if (string.IsNullOrWhiteSpace(region.Path)) return region.Start;
        return modules.Where(candidate => candidate.Path == region.Path && candidate.Device == region.Device && candidate.Inode == region.Inode && candidate.Offset <= candidate.Start)
            .Select(candidate => candidate.Start - candidate.Offset).DefaultIfEmpty(region.Start).Min();
    }

    public static object? DescribeAddress(ulong address, IReadOnlyList<MemoryRegion> modules)
    {
        var region = modules.FirstOrDefault(region => address >= region.Start && address < region.End);
        if (region is null) return null;
        var bias = ModuleLoadBias(region, modules);
        return new { path = region.Path, load_bias = McpJson.Hex(bias), relative_address = McpJson.Hex(address - bias) };
    }

    private static bool TryRead64(IReadOnlyList<TraceSnapshot> snapshots, ulong address, out ulong value)
    {
        foreach (var snapshot in snapshots)
        {
            if (address < snapshot.Address) continue;
            var offset = address - snapshot.Address;
            if (offset > int.MaxValue || offset + 8 > (ulong)Math.Min(snapshot.Data.Length, snapshot.BytesRead)) continue;
            value = BinaryPrimitives.ReadUInt64LittleEndian(snapshot.Data.AsSpan((int)offset, 8));
            return true;
        }
        value = 0; return false;
    }
}

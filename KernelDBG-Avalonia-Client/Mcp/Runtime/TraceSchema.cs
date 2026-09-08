using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using KernelDBG.Avalonia.Client.Models;

namespace KernelDBG.Mcp.Server.Runtime;

public sealed record TraceRunContext(string RunId, string? DeviceSerial, int Pid,
    ulong ProcessStartTimeTicks, uint KernelAbi, uint WireVersion, object? InputIdentity = null);

/// <summary>The sole Windows trace writer contract. The reader upgrades legacy exports without inventing missing state.</summary>
public static class TraceSchema
{
    public const int FormatVersion = 2;

    public static object Build(IReadOnlyList<TraceEvent> events, TraceSessionStatus status,
        TraceRunContext? run = null, IReadOnlyList<MemoryRegion>? modules = null,
        KernelDbgTraceCapture? capture = null, bool includeSnapshots = true,
        string? clientWriteError = null, IReadOnlyDictionary<uint, string>? roles = null,
        IReadOnlyDictionary<ulong, IReadOnlyList<MemoryRegion>>? mapsHistory = null)
    {
        var history = mapsHistory ?? (modules is null ? new Dictionary<ulong, IReadOnlyList<MemoryRegion>>() :
            new Dictionary<ulong, IReadOnlyList<MemoryRegion>> { [1] = modules });
        var missing = MissingMapsRevisions(events, history);
        var latestMaps = history.Count == 0 ? [] : history[history.Keys.Max()];
        return new
        {
            format = "kerneldbg.trace", format_version = FormatVersion, architecture = "aarch64",
            run = new
            {
                run_id = run?.RunId ?? "unknown", device_serial = run?.DeviceSerial,
                pid = run?.Pid ?? events.FirstOrDefault()?.Pid ?? 0,
                process_start_time_ticks = (run?.ProcessStartTimeTicks ?? events.FirstOrDefault()?.ProcessStartTime ?? 0).ToString(CultureInfo.InvariantCulture),
                kernel_abi = run?.KernelAbi ?? 9, wire_version = run?.WireVersion ?? 9,
                input_identity = run?.InputIdentity,
            },
            modules = latestMaps.Select(region => ProjectModule(region, latestMaps)).ToArray(),
            maps_revision = history.Keys.DefaultIfEmpty(0ul).Max().ToString(), maps_source = "bridge_capture",
            maps_history_available = history.Count != 0,
            maps_revisions = history.OrderBy(pair => pair.Key).Select(pair => new { revision = pair.Key.ToString(),
                modules = pair.Value.Select(region => ProjectModule(region, pair.Value)).ToArray() }).ToArray(),
            capture_profile = ProjectCapture(capture ?? new KernelDbgTraceCapture()),
            events = events.Select(evt => ProjectEvent(evt, includeSnapshots, mapsHistory: history)).ToArray(),
            integrity = Integrity(events, status, clientWriteError, missingMapsRevisions: missing),
            external_calls = roles is null ? [] : TraceAnalysis.CorrelateExternalCalls(events, roles, modules ?? [], history),
        };
    }

    public static ulong[] MissingMapsRevisions(IReadOnlyList<TraceEvent> events,
        IReadOnlyDictionary<ulong, IReadOnlyList<MemoryRegion>> history)
        => events.Select(evt => evt.MapsRevision).Concat(events.SelectMany(evt => evt.Snapshots.Select(snapshot => snapshot.MapsRevision)))
            .Distinct().Where(revision => !history.ContainsKey(revision)).Order().ToArray();

    public static object Integrity(IReadOnlyList<TraceEvent> events, TraceSessionStatus status, string? clientWriteError = null, int? eventCount = null,
        IReadOnlyList<ulong>? missingMapsRevisions = null)
    {
        var reasons = new List<string>();
        var actualCount = eventCount ?? events.Count;
        var gap = status.SequenceGap || events.Any(evt => evt.SequenceGap);
        if (gap) reasons.Add("sequence_gap");
        if (status.StatsAvailable && status.DroppedEventsDelta != 0) reasons.Add("kernel_ring_loss");
        if (status.StatsAvailable && status.DroppedEventsEnd < status.DroppedEventsStart) reasons.Add("kernel_counter_reset");
        if (status.BridgeDroppedEvents != 0) reasons.Add("bridge_worker_loss");
        if (status.WriterFailed) reasons.Add("bridge_writer_failed");
        if (!status.StatsAvailable) reasons.Add("kernel_statistics_unavailable");
        if (clientWriteError is not null) reasons.Add("client_write_failed");
        if (actualCount != status.EventCount) reasons.Add("event_count_mismatch");
        if (status.Active || !status.Complete) reasons.Add("collection_not_complete");
        if (status.Reason is not ("max_events" or "max_duration" or "stopped_by_client" or "process_exit"))
            reasons.Add(string.IsNullOrWhiteSpace(status.Reason) ? "completion_reason_unavailable" : status.Reason);
        if (events.Any(evt => evt.Snapshots.Any(snapshot => snapshot.Status != 0 || snapshot.BytesRead != snapshot.Requested)))
            reasons.Add("snapshot_read_incomplete");
        if (events.Any(evt => evt.Simd is { } simd && (simd.Status != 0 || simd.Registers.Length != 512))) reasons.Add("simd_capture_incomplete");
        if (events.Any(evt => evt.Consistency == "unknown" || evt.Snapshots.Any(snapshot => snapshot.Consistency == "unknown")))
            reasons.Add("snapshot_consistency_unavailable");
        if (missingMapsRevisions is { Count: > 0 }) reasons.Add("maps_revision_unavailable");
        return new
        {
            event_count = actualCount, expected_event_count = status.EventCount, sequence_gap = gap,
            statistics_available = status.StatsAvailable,
            dropped_events_start = status.StatsAvailable ? status.DroppedEventsStart.ToString() : null,
            dropped_events_end = status.StatsAvailable ? status.DroppedEventsEnd.ToString() : null,
            dropped_events_delta = status.StatsAvailable ? status.DroppedEventsDelta.ToString() : null,
            unscoped_dropped_counter = !status.StatsAvailable ? status.DroppedEvents.ToString() : null,
            bridge_worker_dropped_events = status.BridgeDroppedEvents.ToString(),
            bridge_writer_failed = status.WriterFailed, client_write_failed = clientWriteError is not null,
            client_write_error = clientWriteError, complete = reasons.Count == 0, reasons = reasons.ToArray(),
            missing_maps_revisions = missingMapsRevisions?.Select(revision => revision.ToString()).ToArray(),
        };
    }

    public static object ProjectEvent(TraceEvent evt, bool includeSnapshots = false, string[]? fields = null,
        string[]? registerNames = null, IReadOnlyList<MemoryRegion>? modules = null,
        IReadOnlyDictionary<ulong, IReadOnlyList<MemoryRegion>>? mapsHistory = null)
    {
        if (mapsHistory is not null) modules = mapsHistory.GetValueOrDefault(evt.MapsRevision);
        var registers = evt.Registers.Take(31).Select((value, index) => (name: $"x{index}", value, index))
            .Where(pair => (evt.RegisterMask & (1u << pair.index)) != 0)
            .Where(pair => registerNames is null || registerNames.Contains(pair.name, StringComparer.OrdinalIgnoreCase))
            .ToDictionary(pair => pair.name, pair => McpJson.Hex(pair.value));
        string? stackError = null;
        var stack = modules is null || fields is not null && !fields.Contains("call_stack", StringComparer.Ordinal)
            ? [] : TraceAnalysis.UnwindSafely(evt, modules, out stackError);
        var result = new Dictionary<string, object?>
        {
            ["sequence"] = evt.Sequence.ToString(), ["timestamp_ns"] = evt.TimestampNs.ToString(),
            ["pid"] = evt.Pid, ["tid"] = evt.Tid, ["process_start_time_ticks"] = evt.ProcessStartTime.ToString(),
            ["thread_start_time_ticks"] = evt.ThreadStartTimeTicks.ToString(),
            ["consistency"] = evt.Consistency,
            ["consistency_reason"] = string.IsNullOrEmpty(evt.ConsistencyReason) ? null : evt.ConsistencyReason,
            ["breakpoint_id"] = evt.BreakpointId, ["breakpoint_address"] = McpJson.Hex(evt.Address),
            ["pc"] = McpJson.Hex(evt.Pc), ["sp"] = McpJson.Hex(evt.Sp), ["pstate"] = McpJson.Hex(evt.Pstate),
            ["nzcv"] = McpJson.Hex(evt.Pstate & 0xf0000000), ["stop_reason"] = evt.StopReason,
            ["sequence_gap"] = evt.SequenceGap, ["registers"] = registers,
            ["system_registers"] = new { tpidr_el0 = McpJson.Hex(evt.TpidrEl0) },
            ["simd"] = ProjectSimd(evt.Simd),
            ["maps_revision"] = evt.MapsRevision.ToString(),
            ["maps_available"] = modules is not null,
            ["call_stack"] = stack,
            ["call_stack_error"] = stackError,
            ["module"] = modules is null ? null : TraceAnalysis.DescribeAddress(evt.Pc, modules),
            ["snapshots"] = evt.Snapshots.Select(snapshot => new
            {
                address = McpJson.Hex(snapshot.Address), vma_start = McpJson.Hex(snapshot.VmaStart), vma_end = McpJson.Hex(snapshot.VmaEnd),
                requested = snapshot.Requested, bytes_read = snapshot.BytesRead, status = snapshot.Status,
                read_state = snapshot.Status == 0 && snapshot.BytesRead == snapshot.Requested ? "complete" : snapshot.BytesRead > 0 ? "partial" : "failed",
                permissions = snapshot.Permissions, path = snapshot.Path, maps_revision = snapshot.MapsRevision.ToString(),
                maps_available = mapsHistory?.ContainsKey(snapshot.MapsRevision),
                consistency = snapshot.Consistency, consistency_reason = string.IsNullOrEmpty(snapshot.ConsistencyReason) ? null : snapshot.ConsistencyReason,
                data_base64 = includeSnapshots ? Convert.ToBase64String(snapshot.Data) : null,
            }).ToArray(),
        };
        if (fields is not null)
        {
            var unknown = fields.Where(field => !result.ContainsKey(field)).ToArray();
            if (unknown.Length != 0) throw new ArgumentException($"Unknown event fields: {string.Join(", ", unknown)}");
            return result.Where(pair => fields.Contains(pair.Key, StringComparer.Ordinal)).ToDictionary(pair => pair.Key, pair => pair.Value);
        }
        return result;
    }

    private static object ProjectCapture(KernelDbgTraceCapture capture) => new
    {
        profile = capture.Profile, registers = capture.Registers, maps_on_start = capture.MapsOnStart, capture_simd = capture.CaptureSimd,
        consistency = capture.Consistency, consistency_timeout_ms = capture.ConsistencyTimeoutMs,
        register_names = capture.RegisterNames,
        memory = capture.Memory?.Select(spec => new { address = spec.Address, @base = spec.Base, offset = spec.Offset,
            before = spec.Before, after = spec.After, length = spec.Length, pointer_offsets = spec.PointerOffsets }).ToArray(),
    };

    private static object? ProjectSimd(SimdSnapshot? simd)
    {
        if (simd is null) return null;
        var available = simd.Status == 0 && simd.Registers.Length == 512;
        var registers = new Dictionary<string, string>();
        if (available)
            for (var index = 0; index < 32; index++)
            {
                var bytes = simd.Registers.AsSpan(index * 16, 16).ToArray();
                Array.Reverse(bytes);
                registers[$"v{index}"] = "0x" + Convert.ToHexStringLower(bytes);
            }
        return new { status = simd.Status == 0 && !available ? -74 : simd.Status, available,
            registers, fpsr = available ? McpJson.Hex(simd.Fpsr) : null, fpcr = available ? McpJson.Hex(simd.Fpcr) : null };
    }

    public static object ProjectModule(MemoryRegion region, IReadOnlyList<MemoryRegion>? modules = null) => new
    {
        start = McpJson.Hex(region.Start), end = McpJson.Hex(region.End), offset = McpJson.Hex(region.Offset),
        load_bias = McpJson.Hex(TraceAnalysis.ModuleLoadBias(region, modules ?? [region])),
        inode = region.Inode.ToString(), device = region.Device, permissions = region.Permissions, path = region.Path,
        region_id = $"{region.Device}:{region.Inode}:{region.Start:x}:{region.Offset:x}",
        region_alias = TraceAddressSelector.Alias(region, modules ?? [region]),
    };

    /// <summary>Reads both C# and native legacy v1 variants, returns a normalized v2 JSON tree.</summary>
    public static JsonObject Read(string json)
    {
        var root = JsonNode.Parse(json) as JsonObject ?? throw new JsonException("Trace must be a JSON object");
        var version = root["format_version"]?.GetValue<int>() ?? 1;
        if (version is not (1 or 2)) throw new JsonException($"Unsupported trace format_version {version}");
        if (root["events"] is not JsonArray events) throw new JsonException("Trace events must be an array");
        if (version == 2)
        {
            if (root["format"]?.GetValue<string>() != "kerneldbg.trace") throw new JsonException("Invalid trace format");
            foreach (var node in events)
                if (node is not JsonObject evt || evt["registers"] is not JsonObject) throw new JsonException("v2 event registers must be an object");
            return root;
        }
        foreach (var node in events)
        {
            var evt = node as JsonObject ?? throw new JsonException("Trace event must be an object");
            if (evt["registers"] is JsonArray legacy)
            {
                var normalized = new JsonObject();
                for (var index = 0; index < legacy.Count; index++)
                {
                    if (legacy[index] is JsonObject pair)
                        normalized[(pair["name"]?.GetValue<string>() ?? $"x{index}").ToLowerInvariant()] = pair["value"]?.DeepClone();
                    else normalized[$"x{index}"] = legacy[index]?.DeepClone();
                }
                evt["registers"] = normalized;
            }
            evt["registers"] ??= new JsonObject();
            evt["consistency"] ??= "unknown";
            evt["consistency_reason"] ??= "legacy_consistency_unavailable";
            if (evt["pc"] is null) evt["pc"] = evt["runtime_pc"]?.DeepClone();
            evt.Remove("runtime_pc");
            if (evt["snapshots"] is null) evt["snapshots"] = evt["memory_pages"]?.DeepClone() ?? new JsonArray();
            evt.Remove("memory_pages");
            foreach (var snapshot in evt["snapshots"]!.AsArray().OfType<JsonObject>())
            {
                if (snapshot["address"] is null) snapshot["address"] = snapshot["start"]?.DeepClone();
                snapshot.Remove("start");
                // Old native writer mislabeled a hex payload. Only reinterpret when byte counts prove that variant.
                if (snapshot["data_base64"] is JsonValue encoded && snapshot["bytes_read"] is JsonValue count)
                {
                    var data = encoded.GetValue<string>();
                    var byteCount = count.GetValue<uint>();
                    if (byteCount > 0 && data.Length == byteCount * 2L && data.All(Uri.IsHexDigit))
                        snapshot["data_base64"] = Convert.ToBase64String(Convert.FromHexString(data));
                }
            }
        }
        root["format"] = "kerneldbg.trace"; root["format_version"] = 2; root["architecture"] ??= "aarch64";
        root["modules"] ??= new JsonArray(); root["capture_profile"] ??= new JsonObject();
        root["run"] ??= new JsonObject { ["run_id"] = "legacy-import", ["source_format_version"] = 1 };
        root["integrity"] = new JsonObject { ["event_count"] = events.Count, ["complete"] = false,
            ["reasons"] = new JsonArray("legacy_integrity_unavailable"), ["sequence_gap"] = events.OfType<JsonObject>().Any(evt => evt["sequence_gap"]?.GetValue<bool>() == true) };
        return root;
    }

    public static async Task WriteAtomicAsync(string outputPath, object document, CancellationToken cancellationToken)
    {
        if (!Path.IsPathFullyQualified(outputPath)) throw new ArgumentException("output_path must be absolute", nameof(outputPath));
        Directory.CreateDirectory(Path.GetDirectoryName(outputPath)!);
        var temporary = outputPath + "." + Guid.NewGuid().ToString("N") + ".partial";
        try
        {
            await using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 64 * 1024, FileOptions.Asynchronous))
            {
                await JsonSerializer.SerializeAsync(stream, document, new JsonSerializerOptions { WriteIndented = true }, cancellationToken).ConfigureAwait(false);
                await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                stream.Flush(flushToDisk: true);
            }
            cancellationToken.ThrowIfCancellationRequested();
            File.Move(temporary, outputPath, overwrite: true);
        }
        catch
        {
            // Keep the incomplete file for diagnosis. It is never exposed as a successful export.
            throw;
        }
    }
}

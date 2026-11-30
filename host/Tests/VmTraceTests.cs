using System.Reflection;
using System.Text.Json;
using System.Text.Json.Nodes;
using KernelDBG.Models;
using KernelDBG.Cli.Runtime;
using Microsoft.Extensions.Logging.Abstractions;

namespace KernelDBG.Cli.Tests;

public sealed class VmTraceTests
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Connection_reports_physical_slots_separately_from_software_budget(bool known)
    {
        var info = new ConnectionInfo(new("serial", DeviceState.Device, "model", "product", "device", null),
            new(known ? 11u : 10u, known ? 11u : 10u, 0, 262144, 64, 256, "kernel", "model",
                known ? 6u : null, known ? 4u : null), 1234);
        var projection = typeof(KernelDbgAgentHost).GetMethod("ProjectConnection", BindingFlags.Static | BindingFlags.NonPublic)!;
        using var json = JsonDocument.Parse(DebugJson.Serialize(projection.Invoke(null, [info])));
        var bridge = json.RootElement.GetProperty("bridge");
        Assert.False(bridge.TryGetProperty("max_breakpoints", out _));
        Assert.Equal(64, bridge.GetProperty("perf_handle_budget").GetInt32());
        Assert.Equal(64, bridge.GetProperty("batch_request_limit").GetInt32());
        Assert.Equal(known, bridge.GetProperty("hardware_slots_known").GetBoolean());
        if (known)
        {
            Assert.Equal(6, bridge.GetProperty("execute_hardware_slots").GetInt32());
            Assert.Equal(4, bridge.GetProperty("watchpoint_hardware_slots").GetInt32());
        }
        else Assert.False(bridge.TryGetProperty("execute_hardware_slots", out _));
    }

    internal static TraceEvent Event(ulong sequence = 1) => new(sequence, 100, 7, 8, 9, 10,
        0x1234, 0x1234, 0x2000, 0, false, Enumerable.Range(0, 31).Select(x => (ulong)x).ToArray(),
        0x60000000, 0x3000, [new(0x2000, 0x2000, 0x3000, 4, 4, 0, "rw-p", "", [0xde, 0xad, 0xbe, 0xef])]);

    [Fact]
    public void Export_uses_v2_register_map_and_preserves_pstate()
    {
        var method = typeof(KernelDbgAgentHost).GetMethod("BuildUnicornDocument", BindingFlags.Static | BindingFlags.NonPublic)!;
        using var document = JsonDocument.Parse(DebugJson.Serialize(method.Invoke(null, [new[] { Event() }, true])));
        Assert.Equal(2, document.RootElement.GetProperty("format_version").GetInt32());
        var evt = document.RootElement.GetProperty("events")[0];
        Assert.Equal(JsonValueKind.Object, evt.GetProperty("registers").ValueKind);
        Assert.Equal("0x0000000060000000", evt.GetProperty("pstate").GetString());
    }

    [Fact]
    public void Module_resolution_supports_nonzero_file_offset()
    {
        var method = typeof(KernelDbgAgentHost).GetMethod("ResolveBreakpointAddress", BindingFlags.Static | BindingFlags.NonPublic)!;
        object?[] args = [new KernelDbgBreakpointSpec("0x1234", AddressMode: "module_relative", Module: "/data/a.so"),
            new[] { new MemoryRegion(0x11000, 0x13000, 0x1000, 1, "r-xp", "00:00", "/data/a.so") }, null, 0ul];
        Assert.Equal(0x11234ul, method.Invoke(null, args));
    }

    [Fact]
    public void Module_resolution_uses_offset_zero_anchor_despite_relro_alias()
    {
        var method = typeof(KernelDbgAgentHost).GetMethod("ResolveBreakpointAddress", BindingFlags.Static | BindingFlags.NonPublic)!;
        object?[] args = [new KernelDbgBreakpointSpec("0x1234", AddressMode: "module_relative", Module: "a.so"),
            new[] { new MemoryRegion(0x10000, 0x11000, 0, 1, "r--p", "00:00", "/data/a.so"),
                new MemoryRegion(0x11000, 0x13000, 0x1000, 1, "r-xp", "00:00", "/data/a.so"),
                new MemoryRegion(0x14000, 0x15000, 0x3000, 1, "rw-p", "00:00", "/data/a.so") }, null, 0ul];
        Assert.Equal(0x11234ul, method.Invoke(null, args));
    }

    [Fact]
    public void Module_resolution_handles_android_pie_multiple_offset_zero_load_segments()
    {
        var method = typeof(KernelDbgAgentHost).GetMethod("ResolveBreakpointAddress", BindingFlags.Static | BindingFlags.NonPublic)!;
        object?[] args = [new KernelDbgBreakpointSpec("0x18d8", AddressMode: "module_relative", Module: "/data/local/tmp/target"),
            new[] { new MemoryRegion(0x64d1148000, 0x64d1149000, 0, 1, "r--p", "00:00", "/data/local/tmp/target"),
                new MemoryRegion(0x64d1149000, 0x64d114a000, 0, 1, "r-xp", "00:00", "/data/local/tmp/target"),
                new MemoryRegion(0x64d114a000, 0x64d114b000, 0, 1, "rw-p", "00:00", "/data/local/tmp/target") }, null, 0ul];
        Assert.Equal(0x64d11498d8ul, method.Invoke(null, args));
    }

    [Fact]
    public void Event_and_stack_module_relative_addresses_share_the_image_load_anchor()
    {
        MemoryRegion[] maps = [new(0x56d5541000, 0x56d5542000, 0, 1, "r--p", "00:00", "/data/target"),
            new(0x56d5542000, 0x56d5543000, 0, 1, "r-xp", "00:00", "/data/target")];
        using var document = JsonDocument.Parse(DebugJson.Serialize(TraceSchema.ProjectEvent(Event() with { Pc = 0x56d55428d8 }, modules: maps)));
        Assert.Equal("0x00000000000018d8", document.RootElement.GetProperty("module").GetProperty("relative_address").GetString());
        Assert.Equal("0x00000056d5541000", document.RootElement.GetProperty("module").GetProperty("load_bias").GetString());
        Assert.Equal("0x00000000000018d8", document.RootElement.GetProperty("call_stack")[0].GetProperty("module").GetProperty("relative_address").GetString());
    }

    [Fact]
    public void Schema_v2_round_trip_preserves_identity_registers_and_bytes()
    {
        var input = Event() with { RegisterMask = (1u << 0) | (1u << 30), MapsRevision = 3,
            Snapshots = Event().Snapshots.Select(snapshot => snapshot with { MapsRevision = 3 }).ToArray() };
        var json = DebugJson.Serialize(TraceSchema.Build([input], Status(1), new("run-1", "device", 7, ulong.MaxValue, 9, 10),
            mapsHistory: new Dictionary<ulong, IReadOnlyList<MemoryRegion>> { [3] = [] }));
        var result = TraceSchema.Read(json);
        Assert.Equal("18446744073709551615", result["run"]!["process_start_time_ticks"]!.GetValue<string>());
        var evt = result["events"]![0]!;
        Assert.Equal(2, evt["registers"]!.AsObject().Count);
        Assert.Equal("3", evt["maps_revision"]!.GetValue<string>());
        Assert.Equal(new byte[] { 0xde, 0xad, 0xbe, 0xef }, Convert.FromBase64String(evt["snapshots"]![0]!["data_base64"]!.GetValue<string>()));
        Assert.True(result["integrity"]!["complete"]!.GetValue<bool>());
    }

    [Fact]
    public void Legacy_reader_normalizes_register_array_and_native_hex_mislabel()
    {
        var result = TraceSchema.Read("""
            {"format_version":1,"events":[{"runtime_pc":"0x1000","registers":[{"name":"X0","value":"0xffffffffffffffff"}],
            "memory_pages":[{"start":"0x2000","bytes_read":4,"data_base64":"deadbeef"}]}]}
            """);
        var evt = result["events"]![0]!;
        Assert.Equal("0xffffffffffffffff", evt["registers"]!["x0"]!.GetValue<string>());
        Assert.Equal("0x1000", evt["pc"]!.GetValue<string>());
        Assert.Equal("3q2+7w==", evt["snapshots"]![0]!["data_base64"]!.GetValue<string>());
        Assert.False(result["integrity"]!["complete"]!.GetValue<bool>());
        Assert.Null(evt["pstate"]); // Missing v1 state must not be fabricated.
    }

    [Fact]
    public void Legacy_reader_preserves_valid_base64_that_looks_like_hex()
    {
        var result = TraceSchema.Read("""{"events":[{"registers":[],"memory_pages":[{"bytes_read":6,"data_base64":"deadbeef"}]}]}""");
        Assert.Equal("deadbeef", result["events"]![0]!["snapshots"]![0]!["data_base64"]!.GetValue<string>());
    }

    [Theory]
    [InlineData("{\"format_version\":3,\"events\":[]}")]
    [InlineData("{\"format_version\":2,\"format\":\"kerneldbg.trace\",\"events\":[{\"registers\":[]}]}")]
    [InlineData("{\"format_version\":2,\"events\":[]}")]
    public void Schema_reader_rejects_unsupported_or_malformed_documents(string json)
        => Assert.Throws<JsonException>(() => TraceSchema.Read(json));

    [Fact]
    public void Event_projection_omits_snapshot_bytes_by_default_and_supports_fields()
    {
        using var document = JsonDocument.Parse(DebugJson.Serialize(TraceSchema.ProjectEvent(Event())));
        Assert.False(document.RootElement.GetProperty("snapshots")[0].TryGetProperty("data_base64", out _));
        using var selected = JsonDocument.Parse(DebugJson.Serialize(TraceSchema.ProjectEvent(Event(), fields: ["sequence", "pc"])));
        Assert.Equal(2, selected.RootElement.EnumerateObject().Count());
        Assert.Throws<ArgumentException>(() => TraceSchema.ProjectEvent(Event(), fields: ["typo"]));
    }

    [Fact]
    public void Integrity_uses_session_delta_and_sticky_gap_even_if_last_event_has_no_gap()
    {
        var status = Status(2) with { DroppedEventsStart = 99, DroppedEventsEnd = 99 };
        using var clean = JsonDocument.Parse(DebugJson.Serialize(TraceSchema.Integrity([Event(), Event(2)], status)));
        Assert.Equal("0", clean.RootElement.GetProperty("dropped_events_delta").GetString());
        Assert.True(clean.RootElement.GetProperty("complete").GetBoolean());
        using var gap = JsonDocument.Parse(DebugJson.Serialize(TraceSchema.Integrity([Event() with { SequenceGap = true }, Event(2)], status)));
        Assert.True(gap.RootElement.GetProperty("sequence_gap").GetBoolean());
        Assert.False(gap.RootElement.GetProperty("complete").GetBoolean());
    }

    [Fact]
    public void Integrity_separately_reports_every_failure_layer()
    {
        var status = Status(2) with { DroppedEventsStart = 20, DroppedEventsEnd = 23, BridgeDroppedEvents = 2, WriterFailed = true };
        using var document = JsonDocument.Parse(DebugJson.Serialize(TraceSchema.Integrity([Event()], status, "disk full")));
        var root = document.RootElement;
        Assert.Equal("3", root.GetProperty("dropped_events_delta").GetString());
        Assert.False(root.GetProperty("complete").GetBoolean());
        Assert.Equal(new[] { "kernel_ring_loss", "bridge_worker_loss", "bridge_writer_failed", "client_write_failed", "event_count_mismatch" },
            root.GetProperty("reasons").EnumerateArray().Select(item => item.GetString()).ToArray());
    }

    [Fact]
    public async Task Export_restarts_at_cursor_zero_and_repeat_reads_do_not_consume_events()
    {
        var source = Enumerable.Range(1, 2505).Select(sequence => Event((ulong)sequence)).ToArray();
        var requested = new List<int>();
        Task<TraceEventPage> Read(int cursor, int limit, CancellationToken token)
        {
            requested.Add(cursor);
            var page = source.Skip(cursor).Take(limit).ToArray();
            return Task.FromResult(new TraceEventPage(source.Length, cursor + page.Length, page, cursor));
        }
        var first = await Read(1000, 20, CancellationToken.None);
        var repeated = await Read(1000, 20, CancellationToken.None);
        Assert.Equal(first.Events, repeated.Events);
        requested.Clear();
        var all = await KernelDbgAgentHost.ReadAllTracePagesAsync(source.Length, Read, CancellationToken.None);
        Assert.Equal(new[] { 0, 1000, 2000 }, requested);
        Assert.Equal(source, all);
    }

    [Fact]
    public async Task Export_rejects_truncation_instead_of_silently_delivering_partial_success()
    {
        await Assert.ThrowsAsync<InvalidDataException>(() => KernelDbgAgentHost.ReadAllTracePagesAsync(2,
            (cursor, limit, token) => Task.FromResult(new TraceEventPage(2, cursor, [], cursor)), CancellationToken.None));
    }

    [Fact]
    public async Task Atomic_export_round_trips_and_cancellation_preserves_previous_result()
    {
        var directory = Path.Combine(Path.GetTempPath(), "kerneldbg-trace-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            var path = Path.Combine(directory, "trace.json");
            await TraceSchema.WriteAtomicAsync(path, TraceSchema.Build([Event()], Status(1)), CancellationToken.None);
            var expected = await File.ReadAllTextAsync(path);
            Assert.Equal(2, TraceSchema.Read(expected)["format_version"]!.GetValue<int>());
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => TraceSchema.WriteAtomicAsync(path, new { overwrite = true }, new CancellationToken(true)));
            Assert.Equal(expected, await File.ReadAllTextAsync(path));
        }
        finally { Directory.Delete(directory, true); }
    }

    [Fact]
    public void Memory_capture_supports_tls_and_bounded_pointer_chains()
    {
        var capture = Assert.Single(KernelDbgAgentHost.BuildMemoryCapture([new(Base: "tpidr_el0", Length: 4096, PointerOffsets: [16, 32])]));
        Assert.Equal(TraceCaptureKind.TpidrEl0, capture.Kind);
        Assert.Equal(new long[] { 16, 32 }, capture.PointerOffsets);
        Assert.Throws<ArgumentException>(() => KernelDbgAgentHost.BuildMemoryCapture([new(Base: "x31")]));
        Assert.Throws<ArgumentException>(() => KernelDbgAgentHost.BuildMemoryCapture([new(Base: "sp", Before: -1)]));
        Assert.Throws<ArgumentException>(() => KernelDbgAgentHost.BuildMemoryCapture([new(Base: "sp", Length: 262145)]));
        Assert.Throws<ArgumentException>(() => KernelDbgAgentHost.BuildMemoryCapture([new(Base: "sp", PointerOffsets: [1, 2, 3, 4, 5])]));
    }

    [Fact]
    public void Named_profiles_are_generic_and_external_call_contains_x0_through_x8()
    {
        var capture = KernelDbgAgentHost.ResolveCaptureProfile(new(Profile: "external-call"));
        Assert.Equal(Enumerable.Range(0, 9).Select(index => $"x{index}").Concat(["x29", "x30"]), capture.RegisterNames);
        Assert.Equal("sp", Assert.Single(capture.Memory!).Base);
        Assert.Throws<ArgumentException>(() => KernelDbgAgentHost.ResolveCaptureProfile(new(Profile: "sample-specific")));
    }

    [Fact]
    public void Stack_candidates_filter_non_executable_and_normalize_pac_tbi()
    {
        MemoryRegion[] modules = [new(0x1000, 0x2000, 0, 1, "r-xp", "00:00", "code")];
        Assert.Equal(0x1234ul, TraceAnalysis.NormalizeExecutableAddress(0xaabb000000001234, modules));
        Assert.Null(TraceAnalysis.NormalizeExecutableAddress(0x2345, modules));
        var registers = new ulong[31]; registers[30] = 0xaa00000000001300;
        using var frames = JsonDocument.Parse(DebugJson.Serialize(TraceAnalysis.Unwind(Event() with { Registers = registers }, modules)));
        Assert.Equal(2, frames.RootElement.GetArrayLength());
        Assert.Equal("lr_candidate", frames.RootElement[1].GetProperty("source").GetString());
    }

    [Fact]
    public void External_call_correlation_does_not_cross_process_identity_or_tid()
    {
        var events = new[] { Event() with { BreakpointId = 1 }, Event(2) with { BreakpointId = 2 },
            Event(3) with { BreakpointId = 2, Tid = 99 }, Event(4) with { BreakpointId = 2, ProcessStartTime = 99 } };
        using var correlations = JsonDocument.Parse(DebugJson.Serialize(TraceAnalysis.CorrelateExternalCalls(events,
            new Dictionary<uint, string> { [1] = "dispatcher", [2] = "external-call" }, [])));
        Assert.Equal("1", correlations.RootElement[0].GetProperty("episode_sequence").GetString());
        Assert.False(correlations.RootElement[1].TryGetProperty("episode_sequence", out _));
        Assert.False(correlations.RootElement[2].TryGetProperty("episode_sequence", out _));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    public async Task Every_batch_phase_failure_cleans_up_and_never_runs_later_phases(int failingPhase)
    {
        var calls = new List<string>();
        string[] names = ["launch_open", "install_breakpoints", "create_trace", "continue_startup", "collect_export"];
        var phases = names.Select((name, index) => (Func<CancellationToken, Task>)(_ =>
        {
            calls.Add(name);
            return index == failingPhase ? Task.FromException(new IOException(name)) : Task.CompletedTask;
        })).ToArray();
        var result = await VmTraceTransaction.ExecuteAsync(phases, () =>
        {
            calls.Add("cleanup");
            return Task.FromResult(new KernelDbgTraceCleanupResult(true, [], [], [], []));
        }, CancellationToken.None);
        Assert.Equal(names.Take(failingPhase + 1).Append("cleanup"), calls);
        Assert.IsType<IOException>(result.Error);
        Assert.True(result.Cleanup.Complete);
    }

    [Fact]
    public async Task Batch_startup_is_continued_only_after_trace_is_ready_and_cleanup_runs_on_cancellation()
    {
        using var cancellation = new CancellationTokenSource();
        var calls = new List<string>();
        var result = await VmTraceTransaction.ExecuteAsync([
            _ => { calls.Add("launch_open"); return Task.CompletedTask; },
            _ => { calls.Add("install_breakpoints"); return Task.CompletedTask; },
            _ => { calls.Add("create_trace"); cancellation.Cancel(); return Task.CompletedTask; },
            _ => { calls.Add("continue_startup"); return Task.CompletedTask; },
        ], () => { calls.Add("cleanup"); return Task.FromResult(new KernelDbgTraceCleanupResult(true, [], [], [], [])); }, cancellation.Token);
        Assert.Equal(new[] { "launch_open", "install_breakpoints", "create_trace", "cleanup" }, calls);
        Assert.IsType<OperationCanceledException>(result.Error);
        Assert.True(result.Cleanup.Complete);
    }

    [Fact]
    public async Task Cleanup_failure_is_structured_and_never_reported_as_success()
    {
        var result = await VmTraceTransaction.ExecuteAsync([], () => throw new IOException("bridge disconnected"), CancellationToken.None);
        Assert.False(result.Cleanup.Complete);
        Assert.Contains("bridge disconnected", Assert.Single(result.Cleanup.Errors));
    }

    [Fact]
    public void Simd_projection_preserves_all_128_bits_and_fpsr_fpcr()
    {
        var bytes = new byte[512]; bytes[0] = 1; bytes[15] = 0x80;
        using var document = JsonDocument.Parse(DebugJson.Serialize(TraceSchema.ProjectEvent(Event() with { Simd = new(bytes, 0x10, 0x20) })));
        var simd = document.RootElement.GetProperty("simd");
        Assert.Equal("0x80000000000000000000000000000001", simd.GetProperty("registers").GetProperty("v0").GetString());
        Assert.Equal(32, simd.GetProperty("registers").EnumerateObject().Count());
        Assert.Equal("0x0000000000000010", simd.GetProperty("fpsr").GetString());
    }

    [Fact]
    public void External_correlation_rejects_reused_tid_start_time()
    {
        using var document = JsonDocument.Parse(DebugJson.Serialize(TraceAnalysis.CorrelateExternalCalls([
            Event() with { BreakpointId = 1, ThreadStartTimeTicks = 100 },
            Event(2) with { BreakpointId = 2, ThreadStartTimeTicks = 200 }],
            new Dictionary<uint, string> { [1] = "dispatcher", [2] = "external-call" }, [])));
        Assert.False(document.RootElement[0].TryGetProperty("episode_sequence", out _));
    }

    [Fact]
    public void Statistics_do_not_treat_unselected_registers_as_zero_samples()
    {
        using var document = JsonDocument.Parse(DebugJson.Serialize(TraceAnalysis.RegisterStatistics([Event() with { RegisterMask = 1 }], ["x0", "x5"])));
        Assert.Equal(1, document.RootElement.GetProperty("x0").GetProperty("samples").GetInt32());
        Assert.Equal(0, document.RootElement.GetProperty("x5").GetProperty("samples").GetInt32());
    }

    [Theory]
    [InlineData("disconnected")]
    [InlineData("cancel")]
    [InlineData("cleanup_failed")]
    [InlineData("")]
    public void Integrity_rejects_uncontrolled_or_unknown_completion(string reason)
    {
        using var document = JsonDocument.Parse(DebugJson.Serialize(TraceSchema.Integrity([Event()], Status(1) with { Reason = reason })));
        Assert.False(document.RootElement.GetProperty("complete").GetBoolean());
    }

    [Fact]
    public async Task Empty_cleanup_is_idempotent_even_when_the_request_is_cancelled()
    {
        await using var host = new KernelDbgAgentHost(NullLogger<KernelDbgAgentHost>.Instance);
        var first = await host.CleanupVmTraceResourcesAsync(new CancellationToken(true));
        var second = await host.CleanupVmTraceResourcesAsync(CancellationToken.None);
        Assert.True(first.Complete);
        Assert.True(second.Complete);
        Assert.Empty(second.RemainingStops);
    }

    [Fact]
    public async Task Disconnected_cleanup_preserves_owned_resource_and_stop_evidence_for_retry()
    {
        await using var host = new KernelDbgAgentHost(NullLogger<KernelDbgAgentHost>.Instance);
        var breakpoints = (Dictionary<uint, KernelDbgBreakpointSpec>)typeof(KernelDbgAgentHost)
            .GetField("_vmOwnedBreakpoints", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(host)!;
        breakpoints[10] = new("0x1000");
        host.BufferBreakpointEvent(new(10, 9, 100, 0x1000, 0x1000, 0x2000, 7, 8,
            BreakpointType.Execute, BreakpointEventFlags.Stopped, false));
        var first = await host.CleanupVmTraceResourcesAsync(new CancellationToken(true));
        Assert.False(first.Complete);
        Assert.Equal(new uint[] { 10 }, first.RemainingBreakpoints);
        Assert.Equal(new[] { "stop:9" }, first.RemainingStops);
        typeof(KernelDbgAgentHost).GetMethod("OnConnectionLost", BindingFlags.Instance | BindingFlags.NonPublic)!.Invoke(host, ["test socket loss"]);
        var retried = await host.CleanupVmTraceResourcesAsync(CancellationToken.None);
        Assert.False(retried.Complete);
        Assert.Equal(new[] { "stop:9" }, retried.RemainingStops);
    }

    [Fact]
    public void Unknown_consistency_is_projected_and_marks_integrity_incomplete()
    {
        var evt = Event() with { Consistency = "unknown", ConsistencyReason = "quiesce_timeout" };
        using var document = JsonDocument.Parse(DebugJson.Serialize(TraceSchema.Build([evt], Status(1))));
        Assert.Equal("unknown", document.RootElement.GetProperty("events")[0].GetProperty("consistency").GetString());
        Assert.Equal("quiesce_timeout", document.RootElement.GetProperty("events")[0].GetProperty("consistency_reason").GetString());
        Assert.False(document.RootElement.GetProperty("integrity").GetProperty("complete").GetBoolean());
        var profile = KernelDbgAgentHost.ResolveCaptureProfile(new(Profile: "entry-full", Consistency: "thread_group_best_effort", ConsistencyTimeoutMs: 100));
        Assert.Equal("thread_group_best_effort", profile.Consistency);
        Assert.Equal(100u, profile.ConsistencyTimeoutMs);
    }

    [Theory]
    [InlineData("glob", "/data/*.so")]
    [InlineData("regex", "^/data/a\\.so$")]
    [InlineData("basename", "a.so")]
    public void Module_selectors_support_glob_regex_basename_and_file_identity(string mode, string pattern)
    {
        MemoryRegion[] maps = [new(0x1000, 0x2000, 0, 12, "r-xp", "08:01", "/data/a.so"),
            new(0x3000, 0x4000, 0, 13, "r-xp", "08:02", "/system/b.so")];
        var result = TraceAddressSelector.Select(new("0x10", Module: pattern, ModuleMatch: mode, ModuleDevice: "08:01", ModuleInode: "12"), maps);
        Assert.Equal(maps[0], Assert.Single(result));
    }

    [Fact]
    public void File_offset_resolves_the_executable_segment_and_anonymous_alias_is_run_local()
    {
        var method = typeof(KernelDbgAgentHost).GetMethod("ResolveBreakpointAddress", BindingFlags.Static | BindingFlags.NonPublic)!;
        MemoryRegion[] maps = [new(0x1000, 0x2000, 0, 1, "r--p", "00:00", "/data/a.so"),
            new(0x2000, 0x3000, 0, 1, "r-xp", "00:00", "/data/a.so"),
            new(0x4000, 0x5000, 0, 0, "r-xp", "00:00", "")];
        object?[] fileArgs = [new KernelDbgBreakpointSpec("0x8d8", AddressMode: "file_offset", Module: "/data/a.so"), maps, null, 0ul];
        Assert.Equal(0x28d8ul, method.Invoke(null, fileArgs));
        object?[] aliasArgs = [new KernelDbgBreakpointSpec("0x100", AddressMode: "module_relative", RegionAlias: "anonymous-exec:0"), maps, null, 0ul];
        Assert.Equal(0x4100ul, method.Invoke(null, aliasArgs));
        Assert.Equal("anonymous-exec:0", TraceAddressSelector.Alias(maps[2], maps));
    }

    [Fact]
    public void Export_must_not_symbolicate_new_revision_using_initial_maps()
    {
        MemoryRegion[] initial = [new(0x1000, 0x2000, 0, 1, "r-xp", "00:00", "/old.so")];
        using var document = JsonDocument.Parse(DebugJson.Serialize(TraceSchema.Build([Event() with { MapsRevision = 2 }], Status(1), modules: initial)));
        Assert.Equal(JsonValueKind.Null, document.RootElement.GetProperty("events")[0].GetProperty("module").ValueKind);
        Assert.False(document.RootElement.GetProperty("integrity").GetProperty("complete").GetBoolean());
    }

    [Fact]
    public void Maps_history_matches_each_event_and_external_call_to_its_own_revision()
    {
        var history = new Dictionary<ulong, IReadOnlyList<MemoryRegion>>
        {
            [1] = [new(0x1000, 0x2000, 0, 1, "r-xp", "00:00", "/old.so")],
            [2] = [new(0x1000, 0x2000, 0, 2, "r-xp", "00:00", "/new.so")],
        };
        var events = new[] { Event() with { MapsRevision = 1, Snapshots = [], BreakpointId = 1 },
            Event(2) with { MapsRevision = 2, Snapshots = [], BreakpointId = 2 } };
        using var document = JsonDocument.Parse(DebugJson.Serialize(TraceSchema.Build(events, Status(2),
            roles: new Dictionary<uint, string> { [1] = "dispatcher", [2] = "external-call" }, mapsHistory: history)));
        var root = document.RootElement;
        Assert.Equal(2, root.GetProperty("maps_revisions").GetArrayLength());
        Assert.Equal("/old.so", root.GetProperty("events")[0].GetProperty("module").GetProperty("path").GetString());
        Assert.Equal("/new.so", root.GetProperty("events")[1].GetProperty("module").GetProperty("path").GetString());
        Assert.Equal("/new.so", root.GetProperty("external_calls")[0].GetProperty("module").GetProperty("path").GetString());
        Assert.Equal("/new.so", root.GetProperty("events")[1].GetProperty("call_stack")[0].GetProperty("module").GetProperty("path").GetString());
        Assert.Equal("2", root.GetProperty("maps_revision").GetString());
        Assert.True(root.GetProperty("integrity").GetProperty("complete").GetBoolean());
    }

    [Fact]
    public void Missing_snapshot_revision_is_explicit_even_when_event_revision_is_available()
    {
        var history = new Dictionary<ulong, IReadOnlyList<MemoryRegion>> { [1] = [] };
        var evt = Event() with { MapsRevision = 1, Snapshots = [Event().Snapshots[0] with { MapsRevision = 9 }] };
        using var document = JsonDocument.Parse(DebugJson.Serialize(TraceSchema.Build([evt], Status(1), mapsHistory: history)));
        Assert.False(document.RootElement.GetProperty("integrity").GetProperty("complete").GetBoolean());
        Assert.Equal("9", document.RootElement.GetProperty("integrity").GetProperty("missing_maps_revisions")[0].GetString());
    }

    [Fact]
    public void Legacy_global_dropped_counter_is_never_reported_as_session_delta()
    {
        using var document = JsonDocument.Parse(JsonSerializer.Serialize(TraceSchema.Integrity([Event()],
            Status(1) with { StatsAvailable = false, DroppedEvents = 999 })));
        Assert.Equal(JsonValueKind.Null, document.RootElement.GetProperty("dropped_events_delta").ValueKind);
        Assert.False(document.RootElement.GetProperty("complete").GetBoolean());
    }

    private static TraceSessionStatus Status(int count) => new(false, true, count, false, 1, (ulong)count, "max_events", 0);
}

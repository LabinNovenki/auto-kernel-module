using System.Reflection;
using System.Text.Json;
using System.Text.Json.Nodes;
using KernelDBG.Avalonia.Client.Models;
using KernelDBG.Mcp.Server.Runtime;
using Microsoft.Extensions.Logging.Abstractions;

namespace KernelDBG.Mcp.Server.Tests;

public sealed class DebugJobTests
{
    private static DebugRecipe Recipe(string directory) => new("generic-test", directory,
        new("attach", Pid: 123), [new("entry", [new("entry-trigger", new("0x1000"))])],
        new(AllowExecution: true));

    [Fact]
    public async Task Delayed_previous_target_exit_does_not_cancel_a_preparing_job()
    {
        await using var host = new KernelDbgAgentHost(NullLogger<KernelDbgAgentHost>.Instance);
        var preparing = new DebugRecipeJob(Recipe(Path.GetTempPath()));
        var previous = ProcessIdentity(123, 100);
        SetHostField(host, "_activeDebugJob", preparing);
        SetHostField(host, "_process", previous);
        NotifyTargetLoss(host, previous);
        Assert.False(preparing.Cancellation.IsCancellationRequested);
    }

    [Theory]
    [InlineData(123)]
    [InlineData(456)]
    public async Task Delayed_previous_target_exit_preserves_new_startup_stops(int nextPid)
    {
        await using var host = new KernelDbgAgentHost(NullLogger<KernelDbgAgentHost>.Instance);
        var previous = ProcessIdentity(123, 100);
        SetHostField(host, "_process", previous);
        host.BufferBreakpointEvent(new(5, 90, 1, 0x1000, 0x1000, 0x2000, 123, 123, BreakpointType.Execute,
            BreakpointEventFlags.Stopped, false, ProcessStartTimeTicks: 100));
        host.BufferBreakpointEvent(new(6, 91, 2, 0x1000, 0x1000, 0x2000, nextPid, nextPid, BreakpointType.Execute,
            BreakpointEventFlags.Stopped | BreakpointEventFlags.EarlyStop, false,
            StopReason: EarlyStopReason.NativeExec, ProcessStartTimeTicks: 200));
        NotifyTargetLoss(host, previous);
        var retained = JsonNode.Parse(McpJson.Serialize(Assert.Single(host.GetStops())))!;
        Assert.Equal("stop:91", retained["stop_id"]!.GetValue<string>());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Bound_target_exit_is_recorded_before_host_process_publication(bool oldProcessStillSelected)
    {
        await using var host = new KernelDbgAgentHost(NullLogger<KernelDbgAgentHost>.Instance);
        var acquiring = new DebugRecipeJob(Recipe(Path.GetTempPath()));
        acquiring.BindTarget(456, 200);
        SetHostField(host, "_activeDebugJob", acquiring);
        if (oldProcessStillSelected) SetHostField(host, "_process", ProcessIdentity(123, 100));
        NotifyTargetLoss(host, ProcessIdentity(456, 200));
        Assert.True(acquiring.Cancellation.IsCancellationRequested);
        Assert.Equal("failed", acquiring.CancellationOutcome(false, false, null).Outcome);
    }

    [Fact]
    public async Task Previous_identity_exit_does_not_cancel_a_bound_reused_pid()
    {
        await using var host = new KernelDbgAgentHost(NullLogger<KernelDbgAgentHost>.Instance);
        var acquiring = new DebugRecipeJob(Recipe(Path.GetTempPath()));
        acquiring.BindTarget(123, 200);
        SetHostField(host, "_activeDebugJob", acquiring);
        SetHostField(host, "_process", ProcessIdentity(123, 100));
        NotifyTargetLoss(host, ProcessIdentity(123, 100));
        Assert.False(acquiring.Cancellation.IsCancellationRequested);
    }

    [Theory]
    [InlineData(false, "failed")]
    [InlineData(true, "completed")]
    public void Target_exit_policy_cannot_complete_a_job_before_trace_start(bool traceStarted, string expected)
    {
        var job = new DebugRecipeJob(Recipe(Path.GetTempPath()));
        job.BindTarget(123, 100);
        Assert.True(job.RecordTargetLoss(123, 100, "target exited"));
        Assert.Equal(expected, job.CancellationOutcome(traceStarted, false, null).Outcome);
    }

    [Fact]
    public void User_cancellation_is_not_reclassified_as_completion_by_a_later_target_exit()
    {
        var job = new DebugRecipeJob(Recipe(Path.GetTempPath()));
        job.BindTarget(123, 100);
        job.RequestCancellation();
        job.RecordTargetLoss(123, 100, "target exited after cancel");
        Assert.Equal("cancelled", job.CancellationOutcome(true, false, null).Outcome);
        job.Update("cancelled");
        job.RequestCancellation();
        Assert.True(job.IsTerminal);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Native_trace_stop_ack_prevents_late_events_from_recreating_cleanup_stops(bool eventArrivesBeforeAck)
    {
        await using var host = new KernelDbgAgentHost(NullLogger<KernelDbgAgentHost>.Instance);
        var stopped = new BreakpointHit(10, 90, 1, 0x1000, 0x1000, 0x2000, 123, 123,
            BreakpointType.Execute, BreakpointEventFlags.Stopped, false);
        SetHostField(host, "_vmNativeTraceBreakpoints", new uint[] { 10 });
        SetHostField(host, "_vmNativeTraceStopped", false);
        if (eventArrivesBeforeAck)
        {
            host.BufferBreakpointEvent(stopped);
            var pending = (Dictionary<string, BreakpointHit>)typeof(KernelDbgAgentHost)
                .GetField("_vmCleanupPendingStops", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(host)!;
            pending[KernelDbgAgentHost.StopId(stopped)] = stopped;
        }
        host.RetireNativeTraceStops(new HashSet<uint>()); // Successful StopTrace acknowledgement and empty native breakpoint list.
        host.BufferBreakpointEvent(stopped with { Sequence = 91 });
        Assert.Empty(host.GetStops());
        // With no bridge initialized, attempting a redundant Resume would
        // deterministically fail cleanup; released stop IDs must be absent.
        var cleanup = await host.CleanupVmTraceResourcesAsync(CancellationToken.None);
        Assert.True(cleanup.Complete, string.Join("; ", cleanup.Errors));
        Assert.Empty(cleanup.RemainingStops);
    }

    [Fact]
    public async Task Previous_trace_late_stop_is_ignored_while_new_trace_and_watch_stops_are_preserved()
    {
        await using var host = new KernelDbgAgentHost(NullLogger<KernelDbgAgentHost>.Instance);
        SetHostField(host, "_vmNativeTraceBreakpoints", new uint[] { 10 });
        host.RetireNativeTraceStops(new HashSet<uint>());
        SetHostField(host, "_vmNativeTraceBreakpoints", new uint[] { 20 });
        SetHostField(host, "_vmNativeTraceStopped", false);
        var stopped = new BreakpointHit(10, 90, 1, 0x1000, 0x1000, 0x2000, 123, 123,
            BreakpointType.Execute, BreakpointEventFlags.Stopped, false);
        host.BufferBreakpointEvent(stopped);
        host.BufferBreakpointEvent(stopped with { LogicalId = 20, Sequence = 91 });
        host.BufferBreakpointEvent(stopped with { LogicalId = 30, Sequence = 92,
            EventFlags = BreakpointEventFlags.Stopped | BreakpointEventFlags.EarlyStop, StopReason = EarlyStopReason.NativeExec });
        var stops = host.GetStops().Select(stop => JsonNode.Parse(McpJson.Serialize(stop))!["stop_id"]!.GetValue<string>()).ToArray();
        Assert.Equal(new[] { "stop:91", "stop:92" }, stops);
    }

    [Fact]
    public async Task Newly_installed_breakpoint_reenables_its_stop_identity()
    {
        await using var host = new KernelDbgAgentHost(NullLogger<KernelDbgAgentHost>.Instance);
        SetHostField(host, "_vmNativeTraceBreakpoints", new uint[] { 10 });
        host.RetireNativeTraceStops(new HashSet<uint>());
        host.TrackActiveBreakpoint(10);
        host.BufferBreakpointEvent(new(10, 90, 1, 0x1000, 0x1000, 0x2000, 123, 123,
            BreakpointType.Execute, BreakpointEventFlags.Stopped, false));
        Assert.Single(host.GetStops());
    }

    [Fact]
    public async Task Breakpoint_still_live_after_trace_ack_preserves_stop_and_cleanup_failure_evidence()
    {
        await using var host = new KernelDbgAgentHost(NullLogger<KernelDbgAgentHost>.Instance);
        SetHostField(host, "_vmNativeTraceBreakpoints", new uint[] { 10, 20 });
        host.RetireNativeTraceStops(new HashSet<uint> { 20 });
        var owned = (Dictionary<uint, KernelDbgBreakpointSpec>)typeof(KernelDbgAgentHost)
            .GetField("_vmOwnedBreakpoints", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(host)!;
        owned[20] = new("0x1000");
        host.BufferBreakpointEvent(new(20, 91, 1, 0x1000, 0x1000, 0x2000, 123, 123,
            BreakpointType.Execute, BreakpointEventFlags.Stopped, false));
        Assert.Single(host.GetStops());
        var cleanup = await host.CleanupVmTraceResourcesAsync(CancellationToken.None);
        Assert.False(cleanup.Complete);
        Assert.Equal(new uint[] { 20 }, cleanup.RemainingBreakpoints);
        Assert.Equal(new[] { "stop:91" }, cleanup.RemainingStops);
    }

    private static ProcessMetadata ProcessIdentity(int pid, ulong start) => new(pid, pid, 1, 0, 0, start,
        "R", "native-target", "native-target", 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, "/data/local/tmp/native-target", "test");
    private static void SetHostField(KernelDbgAgentHost host, string name, object value)
        => typeof(KernelDbgAgentHost).GetField(name, BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(host, value);
    private static void NotifyTargetLoss(KernelDbgAgentHost host, ProcessMetadata process)
        => typeof(KernelDbgAgentHost).GetMethod("OnTargetProcessLost", BindingFlags.Instance | BindingFlags.NonPublic)!.Invoke(host, [process, "delayed target exit"]);

    [Fact]
    public void High_level_job_tools_are_available()
    {
        var tools = typeof(KernelDbgAgentHost).Assembly.GetTypes()
            .SelectMany(type => type.GetMethods(BindingFlags.Public | BindingFlags.Static))
            .Select(method => method.Name).ToHashSet();
        foreach (var name in new[] { "start", "status", "events", "export", "cancel" })
            Assert.Contains($"kerneldbg_job_{name}", tools);
    }

    [Theory]
    [InlineData("shell")]
    [InlineData("script")]
    [InlineData("before_run")]
    public void Recipe_rejects_non_declarative_unknown_fields(string field)
    {
        var node = JsonSerializer.SerializeToNode(Recipe(Path.GetTempPath()), DebugRecipeJson.Options)!.AsObject();
        node[field] = "arbitrary command";
        Assert.Throws<JsonException>(() => DebugRecipeJson.Parse(node.ToJsonString()));
    }

    [Fact]
    public void Recipe_rejects_unknown_nested_fields()
    {
        var node = JsonSerializer.SerializeToNode(Recipe(Path.GetTempPath()), DebugRecipeJson.Options)!.AsObject();
        node["target"]!["shell"] = "arbitrary command";
        Assert.Throws<JsonException>(() => DebugRecipeJson.Parse(node.ToJsonString()));
    }

    [Theory]
    [InlineData("/data/local/tmp/sh")]
    [InlineData("/data/local/tmp/tool.py")]
    [InlineData("/data/adb/python3")]
    [InlineData("/data/local/tmp/../system/bin/sh")]
    public void Recipe_rejects_shells_scripts_and_path_traversal(string executable)
    {
        var recipe = Recipe(Path.GetTempPath()) with { Target = new("launch", new(executable)) };
        Assert.Throws<ArgumentException>(() => DebugRecipeJson.Validate(recipe));
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task Start_requires_both_explicit_execution_and_trace_confirmation(bool execution, bool trace)
    {
        await using var host = new KernelDbgAgentHost(NullLogger<KernelDbgAgentHost>.Instance);
        Assert.Throws<InvalidOperationException>(() => host.StartDebugJob(Recipe(Path.GetTempPath()), execution, trace));
    }

    [Fact]
    public async Task Start_rejects_existing_owned_breakpoints_before_any_device_switch()
    {
        await using var host = new KernelDbgAgentHost(NullLogger<KernelDbgAgentHost>.Instance);
        host.TrackActiveBreakpoint(19);
        var error = Assert.Throws<InvalidOperationException>(() => host.StartDebugJob(Recipe(Path.GetTempPath()) with { DeviceSerial = "another-device" }, true, true));
        Assert.Contains("cleaned up first", error.Message);
        host.UntrackActiveBreakpoint(19);
    }

    [Fact]
    public async Task Start_rejects_existing_owned_stops_before_any_device_switch()
    {
        await using var host = new KernelDbgAgentHost(NullLogger<KernelDbgAgentHost>.Instance);
        host.BufferBreakpointEvent(new(19, 71, 1, 0x1000, 0x1000, 0x2000, 123, 123,
            KernelDBG.Avalonia.Client.Models.BreakpointType.Execute, KernelDBG.Avalonia.Client.Models.BreakpointEventFlags.Stopped, false));
        Assert.Throws<InvalidOperationException>(() => host.StartDebugJob(Recipe(Path.GetTempPath()) with { DeviceSerial = "another-device" }, true, true));
        Assert.Single(host.GetStops());
    }

    [Fact]
    public void Mutation_permissions_cannot_bypass_existing_explicit_mutation_tools()
        => Assert.Throws<NotSupportedException>(() => DebugRecipeJson.Validate(Recipe(Path.GetTempPath()) with
        { Permissions = new(true, AllowRegisterWrite: true) }));

    [Fact]
    public void Stage_advances_only_after_its_named_trigger_count()
    {
        var recipe = Recipe(Path.GetTempPath()) with
        {
            Stages = [new("entry", [new("first", new("0x1000")), new("second", new("0x2000"))], "second", 2),
                new("dispatch", [new("dispatch", new("0x3000"))], "dispatch", 3)],
        };
        DebugRecipeJson.Validate(recipe);
        var scheduler = new DebugRecipeStageScheduler(recipe);
        Assert.False(scheduler.Observe("first"));
        Assert.False(scheduler.Observe("second"));
        Assert.True(scheduler.Observe("second"));
        Assert.True(scheduler.Advance());
        Assert.False(scheduler.Observe("second"));
        Assert.False(scheduler.Observe("dispatch"));
        Assert.False(scheduler.Observe("dispatch"));
        Assert.True(scheduler.Observe("dispatch"));
        Assert.False(scheduler.Advance());
    }

    [Fact]
    public void Repair_preserves_provenance_and_rejects_unknown_trigger_and_large_capture()
    {
        var recipe = Recipe(Path.GetTempPath()) with { Repairs = [new("replay-17", "entry-trigger", [new(Base: "x2", Length: 4096)])] };
        var roundTrip = DebugRecipeJson.Parse(JsonSerializer.Serialize(recipe, DebugRecipeJson.Options));
        Assert.Equal("replay-17", roundTrip.Repairs![0].ReplayFailureId);
        Assert.Throws<ArgumentException>(() => DebugRecipeJson.Validate(recipe with { Repairs = [new("replay-17", "missing", [new(Base: "x2")])] }));
        Assert.Throws<ArgumentException>(() => DebugRecipeJson.Validate(recipe with { Repairs = [new("replay-17", "entry-trigger", [new(Base: "x2", Length: 262145)])] }));
    }

    [Fact]
    public void Repair_accepts_module_relative_trigger_and_preserves_original_selector()
    {
        var recipe = Recipe(Path.GetTempPath()) with
        {
            Stages = [new("dispatch", [new("dispatch-point", new("0x1234", AddressMode: "module_relative", Module: "/data/local/tmp/target"))])],
            Repairs = [new("replay-failure-3", "target+0x1234", [new(Base: "x2", Length: 4096)])],
        };
        DebugRecipeJson.Validate(recipe);
        Assert.True(DebugRecipeJson.MatchesRepairTrigger(recipe.Stages[0].Breakpoints[0], "target+0x1234"));
        Assert.False(DebugRecipeJson.MatchesRepairTrigger(recipe.Stages[0].Breakpoints[0], "target+0x4321"));
    }

    [Fact]
    public void Pointer_chains_and_memory_captures_have_a_bounded_budget()
    {
        Assert.Throws<ArgumentException>(() => DebugRecipeJson.ValidateMemory([new(Base: "x2", PointerOffsets: [1, 2, 3, 4, 5])]));
        Assert.Throws<ArgumentException>(() => DebugRecipeJson.ValidateMemory([new(Address: "0x1000", Base: "x2")]));
        Assert.Throws<ArgumentException>(() => DebugRecipeJson.ValidateMemory(Enumerable.Repeat(new KernelDbgMemorySnapshotSpec(Base: "x2", Length: 262144), 17).ToArray()));
        DebugRecipeJson.ValidateMemory([new(Base: "tpidr_el0", Offset: -8, Length: 4096, PointerOffsets: [16, 32])]);
    }

    [Fact]
    public void Signed_offsets_preserve_u64_boundaries_without_wrapping()
    {
        Assert.Equal(0ul, KernelDbgAgentHost.AddDebugJobOffset(1ul << 63, long.MinValue));
        Assert.Throws<OverflowException>(() => KernelDbgAgentHost.AddDebugJobOffset(0, -1));
        Assert.Throws<OverflowException>(() => KernelDbgAgentHost.AddDebugJobOffset(ulong.MaxValue, 1));
    }

    [Fact]
    public async Task Artifact_pages_repeat_without_consuming_export_and_blobs_deduplicate()
    {
        var directory = Path.Combine(Path.GetTempPath(), "kerneldbg-job-test-" + Guid.NewGuid().ToString("N"));
        await using var artifacts = new DebugRecipeArtifacts(Recipe(directory), "test-run");
        artifacts.Append(EventNode("1"));
        artifacts.Append(EventNode("2"));
        var first = McpJson.Serialize(artifacts.Page(0, 1, false, null));
        Assert.Equal(first, McpJson.Serialize(artifacts.Page(0, 1, false, null)));
        Assert.DoesNotContain("data_base64", first);
        Assert.Contains("data_ref", first);
        Assert.Single(Directory.GetFiles(Path.Combine(artifacts.DirectoryPath, "pages"), "*.bin"));
        Assert.Contains("data_base64", McpJson.Serialize(artifacts.Page(0, 1, true, null)));
        artifacts.Complete(new JsonObject { ["format"] = "kerneldbg.trace", ["format_version"] = 2,
            ["integrity"] = new JsonObject { ["event_count"] = 2, ["complete"] = true } }, new { state = "completed" });
        var exported = JsonNode.Parse(await File.ReadAllTextAsync(artifacts.ExportPath))!;
        Assert.Equal(2, exported["events"]!.AsArray().Count);
        Assert.Equal(first, McpJson.Serialize(artifacts.Page(0, 1, false, null)));
        Assert.True(File.Exists(Path.Combine(artifacts.DirectoryPath, "artifacts.complete")));
        Assert.EndsWith("events.jsonl", artifacts.EventsPath);
    }

    [Fact]
    public async Task Artifact_projection_and_invalid_cursor_are_explicit()
    {
        var directory = Path.Combine(Path.GetTempPath(), "kerneldbg-job-test-" + Guid.NewGuid().ToString("N"));
        await using var artifacts = new DebugRecipeArtifacts(Recipe(directory), "test-run");
        artifacts.Append(EventNode("1"));
        var response = JsonNode.Parse(McpJson.Serialize(artifacts.Page(0, 1, false, ["sequence"])))!;
        Assert.Single(response["events"]![0]!.AsObject());
        Assert.Equal(1, response["next_cursor"]!.GetValue<int>());
        Assert.Throws<ArgumentOutOfRangeException>(() => artifacts.Page(2, 1, false, null));
    }

    [Fact]
    public async Task Disk_quota_failure_preserves_previously_written_events()
    {
        var directory = Path.Combine(Path.GetTempPath(), "kerneldbg-job-test-" + Guid.NewGuid().ToString("N"));
        await using var artifacts = new DebugRecipeArtifacts(Recipe(directory) with { DiskQuotaBytes = 1024 * 1024 }, "test-run");
        artifacts.Append(EventNode("1"));
        var large = EventNode("2");
        large["snapshots"]![0]!["data_base64"] = Convert.ToBase64String(new byte[1024 * 1024]);
        Assert.Throws<IOException>(() => artifacts.Append(large));
        Assert.Equal(1, artifacts.Count);
        Assert.Contains("\"sequence\": \"1\"", McpJson.Serialize(artifacts.Page(0, 1, false, null)));
    }

    [Fact]
    public async Task Failed_finalization_preserves_events_and_releases_the_writer_handle()
    {
        var directory = Path.Combine(Path.GetTempPath(), "kerneldbg-job-test-" + Guid.NewGuid().ToString("N"));
        var artifacts = new DebugRecipeArtifacts(Recipe(directory) with { DiskQuotaBytes = 1024 * 1024 }, "test-run");
        artifacts.Append(EventNode("1"));
        Assert.Throws<IOException>(() => artifacts.Complete(new JsonObject { ["metadata"] = new string('x', 2 * 1024 * 1024) }, new { state = "failed" }));
        await artifacts.DisposeAsync();
        using (var exclusive = new FileStream(artifacts.EventsPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            Assert.True(exclusive.Length > 0);
        Assert.Equal(1, artifacts.Count);
        Assert.False(File.Exists(Path.Combine(artifacts.DirectoryPath, "artifacts.complete")));
    }

    [Fact]
    public async Task Job_start_returns_id_before_preparation_failure_and_persists_diagnostic_artifacts()
    {
        await using var host = new KernelDbgAgentHost(NullLogger<KernelDbgAgentHost>.Instance);
        var directory = Path.Combine(Path.GetTempPath(), "kerneldbg-job-test-" + Guid.NewGuid().ToString("N"));
        var start = JsonNode.Parse(McpJson.Serialize(host.StartDebugJob(Recipe(directory), true, true)))!;
        var id = start["job_id"]!.GetValue<string>();
        var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(5);
        JsonNode status;
        do
        {
            status = JsonNode.Parse(McpJson.Serialize(host.DebugJobStatus(id)))!;
            if (status["state"]!.GetValue<string>() == "failed") break;
            await Task.Delay(10);
        } while (DateTime.UtcNow < deadline);
        Assert.Equal("failed", status["state"]!.GetValue<string>());
        Assert.Contains("No Android device", status["error"]!.GetValue<string>());
        Assert.True(status["cleanup"]!["complete"]!.GetValue<bool>());
        Assert.False(status["integrity"]!["complete"]!.GetValue<bool>());
        Assert.True(File.Exists(status["output_path"]!.GetValue<string>()));
        Assert.Equal(0, JsonNode.Parse(McpJson.Serialize(host.DebugJobEvents(id, 0, 1, false, null)))!["total"]!.GetValue<int>());
    }

    [Theory]
    [InlineData("event_count")]
    [InlineData("statistics")]
    public async Task Job_without_a_trace_reports_only_observed_integrity_diagnostics(string diagnostic)
    {
        await using var host = new KernelDbgAgentHost(NullLogger<KernelDbgAgentHost>.Instance);
        var directory = Path.Combine(Path.GetTempPath(), "kerneldbg-job-test-" + Guid.NewGuid().ToString("N"));
        var started = JsonNode.Parse(McpJson.Serialize(host.StartDebugJob(Recipe(directory), true, true)))!;
        var id = started["job_id"]!.GetValue<string>();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        JsonNode status;
        do
        {
            status = JsonNode.Parse(McpJson.Serialize(host.DebugJobStatus(id)))!;
            if (status["state"]!.GetValue<string>() == "failed") break;
            await Task.Delay(10, timeout.Token);
        } while (true);
        var integrity = status["integrity"]!;
        Assert.Equal(0, integrity["event_count"]!.GetValue<int>());
        Assert.Equal(0, integrity["trace_event_count"]!.GetValue<int>());
        if (diagnostic == "event_count")
            Assert.DoesNotContain("event_count_mismatch", integrity["reasons"]!.AsArray().Select(reason => reason!.GetValue<string>()));
        else
        {
            Assert.False(integrity["statistics_available"]!.GetValue<bool>());
            Assert.Null(integrity["dropped_events_start"]);
            Assert.Null(integrity["dropped_events_end"]);
            Assert.Null(integrity["dropped_events_delta"]);
            Assert.Null(integrity["unscoped_dropped_counter"]);
            Assert.Contains("kernel_statistics_unavailable", integrity["reasons"]!.AsArray().Select(reason => reason!.GetValue<string>()));
        }
    }

    private static JsonObject EventNode(string sequence) => new()
    {
        ["sequence"] = sequence, ["registers"] = new JsonObject { ["x0"] = "0x0000000000000001" },
        ["snapshots"] = new JsonArray(new JsonObject { ["address"] = "0x0000000000001000",
            ["data_base64"] = Convert.ToBase64String([1, 2, 3, 4]) }),
    };
}

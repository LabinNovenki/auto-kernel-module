using System.Text.Json;
using System.Text.Json.Nodes;
using KernelDBG.Avalonia.Client.Infrastructure.Adb;
using KernelDBG.Mcp.Server.Runtime;
using Microsoft.Extensions.Logging.Abstractions;

namespace KernelDBG.Mcp.Server.Tests;

public sealed class DebugJobDeviceFactAttribute : FactAttribute
{
    public DebugJobDeviceFactAttribute()
    {
        if (Environment.GetEnvironmentVariable("AKDBG_JOB_DEVICE_TESTS") != "1")
            Skip = "Enable AKDBG_JOB_DEVICE_TESTS=1 explicitly and prepare the native trace target";
    }
}

[Collection("Debug job Android device")]
public sealed class DebugJobDeviceTests
{
    [DebugJobDeviceFact]
    public async Task Staged_job_repair_pagination_export_and_cleanup_on_real_device()
    {
        var serial = Required("AKDBG_DEVICE_SERIAL");
        var targetRemote = Required("AKDBG_TRACE_TARGET_REMOTE");
        var targetRva = Required("AKDBG_TRACE_TARGET_RVA");
        var adb = await AdbClient.CreateAsync();
        await adb.PushAsync(serial, Required("AKDBG_TRACE_TARGET_LOCAL"), targetRemote);
        await adb.HardenRootFileAsync(serial, "0500", targetRemote);
        await using var host = new KernelDbgAgentHost(NullLogger<KernelDbgAgentHost>.Instance);
        await host.InitializeAsync(Required("AKDBG_BRIDGE_PATH"), CancellationToken.None);
        await host.ConnectAsync(serial, CancellationToken.None);
        var location = new KernelDbgBreakpointSpec(targetRva, AddressMode: "module_relative", Module: targetRemote, AllThreads: false);
        var output = Environment.GetEnvironmentVariable("AKDBG_TEST_RESULTS") ?? Path.Combine(Path.GetTempPath(), "kerneldbg-job-device");
        var recipe = new DebugRecipe("device-staged-regression", Path.GetFullPath(output),
            new("launch", new(targetRemote, Arguments: ["40"])),
            [new("first-stage", [new("first-trigger", location, Memory: [new(Base: "pc", Length: 16)], Role: "dispatcher")], "first-trigger", 2),
             new("second-stage", [new("second-trigger", location, Memory: [new(Base: "pc", Length: 16)], Role: "external-call")], "second-trigger", 2)],
            new(AllowExecution: true), MaxEvents: 10, MaxDurationMs: 30000);
        var initial = Node(host.StartDebugJob(recipe, true, true));
        var id = initial["job_id"]!.GetValue<string>();
        var status = await WaitAsync(host, id);
        Assert.True(status["state"]!.GetValue<string>() == "completed", status.ToJsonString());
        Assert.True(status["cleanup"]!["complete"]!.GetValue<bool>(), status.ToJsonString());
        Assert.True(status["integrity"]!["complete"]!.GetValue<bool>(), status.ToJsonString());
        Assert.Equal(4, status["event_count"]!.GetValue<int>());
        var page = McpJson.Serialize(host.DebugJobEvents(id, 0, 2, false, null));
        Assert.Equal(page, McpJson.Serialize(host.DebugJobEvents(id, 0, 2, false, null)));
        Assert.DoesNotContain("data_base64", page);
        var exported = Node(host.DebugJobExport(id));
        Assert.True(exported["ready"]!.GetValue<bool>());
        var trace = JsonNode.Parse(await File.ReadAllTextAsync(exported["output_path"]!.GetValue<string>()))!;
        Assert.Equal(4, trace["events"]!.AsArray().Count);
        Assert.Equal(["first-stage", "second-stage"], trace["events"]!.AsArray().Select(evt => evt!["stage"]!.GetValue<string>()).Distinct());
        Assert.Empty(await host.ListBreakpointsAsync(CancellationToken.None));
        Assert.Empty(await host.ListWatchesAsync(CancellationToken.None));
        Assert.Empty(host.GetStops());
        await WaitTargetExitAsync(host, trace["run"]!["pid"]!.GetValue<int>(), trace["run"]!["process_start_time_ticks"]!.GetValue<string>());
        var repaired = Node(host.RepairDebugJob(id, JsonSerializer.Serialize(new[] { new DebugRepairRequest("device-replay-missing-stack", "first-trigger", [new(Base: "sp", Length: 64)]) }, DebugRecipeJson.Options), true, true));
        var repairId = repaired["job_id"]!.GetValue<string>();
        var repairStatus = await WaitAsync(host, repairId);
        Assert.Equal("completed", repairStatus["state"]!.GetValue<string>());
        Assert.True(repairStatus["cleanup"]!["complete"]!.GetValue<bool>(), repairStatus.ToJsonString());
        Assert.True(repairStatus["integrity"]!["complete"]!.GetValue<bool>(), repairStatus.ToJsonString());
        Assert.Equal(4, repairStatus["event_count"]!.GetValue<int>());
        Assert.Equal(2, repairStatus["snapshot_revision"]!.GetValue<int>());
        Assert.Equal(status["run_id"]!.GetValue<string>(), repairStatus["parent_run_id"]!.GetValue<string>());
        Assert.NotEqual(status["run_id"]!.GetValue<string>(), repairStatus["run_id"]!.GetValue<string>());
        var repairedTrace = JsonNode.Parse(await File.ReadAllTextAsync(Node(host.DebugJobExport(repairId))["output_path"]!.GetValue<string>()))!;
        Assert.Contains(repairedTrace["events"]!.AsArray(), evt => evt!["repair_failure_ids"]!.AsArray().Any(failure => failure!.GetValue<string>() == "device-replay-missing-stack") && evt["snapshots"]!.AsArray().Count >= 2);
        Assert.Empty(host.GetStops());
        Assert.Empty(await host.ListBreakpointsAsync(CancellationToken.None));
        await WaitTargetExitAsync(host, repairedTrace["run"]!["pid"]!.GetValue<int>(), repairedTrace["run"]!["process_start_time_ticks"]!.GetValue<string>());
        var cancellationRecipe = recipe with { Name = "device-cancel-regression",
            Target = new("launch", new(targetRemote, Arguments: ["5200"])),
            Stages = [new("cancel-stage", [new("cancel-trigger", location, Memory: [new(Base: "pc", Length: 16)])], "cancel-trigger", 1000)], MaxEvents = 2000 };
        var cancellationId = Node(host.StartDebugJob(cancellationRecipe, true, true))["job_id"]!.GetValue<string>();
        using (var cancellationReady = new CancellationTokenSource(TimeSpan.FromSeconds(20)))
            while (Node(host.DebugJobStatus(cancellationId))["event_count"]!.GetValue<int>() == 0)
            {
                var current = Node(host.DebugJobStatus(cancellationId));
                Assert.DoesNotContain(current["state"]!.GetValue<string>(), new[] { "failed", "cancelled", "completed" });
                await Task.Delay(10, cancellationReady.Token);
            }
        host.CancelDebugJob(cancellationId);
        var cancelled = await WaitAsync(host, cancellationId);
        Assert.True(cancelled["state"]!.GetValue<string>() == "cancelled", cancelled.ToJsonString());
        Assert.True(cancelled["cleanup"]!["complete"]!.GetValue<bool>(), cancelled.ToJsonString());
        Assert.Empty(host.GetStops());
        Assert.Empty(await host.ListBreakpointsAsync(CancellationToken.None));
        Assert.Empty(await host.ListWatchesAsync(CancellationToken.None));
        var cancelledTrace = JsonNode.Parse(await File.ReadAllTextAsync(Node(host.DebugJobExport(cancellationId))["output_path"]!.GetValue<string>()))!;
        await WaitTargetExitAsync(host, cancelledTrace["run"]!["pid"]!.GetValue<int>(), cancelledTrace["run"]!["process_start_time_ticks"]!.GetValue<string>());
        var startupCancellationRecipe = recipe with { Name = "device-startup-cancel-regression",
            Target = new("launch", new(targetRemote + "-does-not-exist")), StartupTimeoutSeconds = 30 };
        var startupCancellationId = Node(host.StartDebugJob(startupCancellationRecipe, true, true))["job_id"]!.GetValue<string>();
        using (var watchReady = new CancellationTokenSource(TimeSpan.FromSeconds(10)))
            while ((await host.Session.ListWatchesAsync()).Count == 0)
                await Task.Delay(10, watchReady.Token);
        host.CancelDebugJob(startupCancellationId);
        var startupCancelled = await WaitAsync(host, startupCancellationId);
        Assert.Equal("cancelled", startupCancelled["state"]!.GetValue<string>());
        Assert.True(startupCancelled["cleanup"]!["complete"]!.GetValue<bool>(), startupCancelled.ToJsonString());
        var startupIntegrity = startupCancelled["integrity"]!;
        Assert.Equal(0, startupIntegrity["event_count"]!.GetValue<int>());
        Assert.Equal(0, startupIntegrity["trace_event_count"]!.GetValue<int>());
        Assert.False(startupIntegrity["statistics_available"]!.GetValue<bool>());
        Assert.Null(startupIntegrity["dropped_events_start"]);
        Assert.Null(startupIntegrity["dropped_events_end"]);
        Assert.Null(startupIntegrity["dropped_events_delta"]);
        Assert.Null(startupIntegrity["unscoped_dropped_counter"]);
        Assert.DoesNotContain("event_count_mismatch", startupIntegrity["reasons"]!.AsArray().Select(reason => reason!.GetValue<string>()));
        Assert.Empty(host.GetStops());
        Assert.Empty(await host.ListWatchesAsync(CancellationToken.None));
        await File.WriteAllTextAsync(Path.Combine(output, "device-debug-job.json"), new JsonObject
        { ["initial"] = status.DeepClone(), ["repair"] = repairStatus.DeepClone(), ["cancelled"] = cancelled.DeepClone(),
          ["startup_cancelled"] = startupCancelled.DeepClone() }.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
    }

    private static async Task<JsonNode> WaitAsync(KernelDbgAgentHost host, string id)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        while (true)
        {
            var status = Node(host.DebugJobStatus(id));
            if (status["state"]!.GetValue<string>() is "completed" or "failed" or "cancelled") return status;
            await Task.Delay(25, timeout.Token);
        }
    }

    private static async Task WaitTargetExitAsync(KernelDbgAgentHost host, int pid, string startTime)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        while ((await host.ListProcessesAsync(false, null, timeout.Token)).Any(process => process.Pid == pid && process.StartTimeTicks.ToString() == startTime))
            await Task.Delay(100, timeout.Token);
    }

    private static JsonNode Node(object value) => JsonNode.Parse(McpJson.Serialize(value))!;
    private static string Required(string name) => Environment.GetEnvironmentVariable(name) ?? throw new InvalidOperationException($"{name} is required");
}

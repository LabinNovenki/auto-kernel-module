using System.Text.Json.Nodes;
using System.Diagnostics;
using KernelDBG.Avalonia.Client.Infrastructure.Adb;
using KernelDBG.Mcp.Server.Runtime;
using Microsoft.Extensions.Logging.Abstractions;

namespace KernelDBG.Mcp.Server.Tests;

public sealed class StartupReproFactAttribute : FactAttribute
{
    public StartupReproFactAttribute()
    {
        if (Environment.GetEnvironmentVariable("AKDBG_REPRO_TARGET") is null)
            Skip = "Set AKDBG_REPRO_TARGET explicitly to launch and stop an external ELF target";
    }
}

[Collection("Debug job Android device")]
public sealed class StartupDeviceTests
{
    private static string Required(string key) => Environment.GetEnvironmentVariable(key) ?? throw new InvalidOperationException(key);
    private static JsonNode Node(object result) => JsonNode.Parse(McpJson.Serialize(result))!;

    [StartupReproFact]
    public async Task Requested_reproduction_target_stops_during_module_load()
    {
        await using var host = new KernelDbgAgentHost(NullLogger<KernelDbgAgentHost>.Instance);
        await host.InitializeAsync(Required("AKDBG_BRIDGE_PATH"), CancellationToken.None);
        var devices = await host.Session.ListDevicesAsync();
        Assert.True(devices.Any(device => device.Serial == Required("AKDBG_DEVICE_SERIAL")), McpJson.Serialize(devices));
        await host.ConnectAsync(Required("AKDBG_DEVICE_SERIAL"), CancellationToken.None);
        try
        {
            var launch = Node(await host.LaunchProfileAsync(new(Required("AKDBG_REPRO_TARGET"), PauseAt: "exec",
                StdoutPath: "/data/local/tmp/akdbg-startup-repro.stdout", StderrPath: "/data/local/tmp/akdbg-startup-repro.stderr"),
                TimeSpan.FromSeconds(45), CancellationToken.None));
            await File.WriteAllTextAsync(Path.Combine(Required("AKDBG_TEST_RESULTS"), "requested-reproduction-exec.json"), launch.ToJsonString());
            var result = Node(await host.AttachWaitModuleAsync(host.Process!.Pid, null, "libc.so", null,
                TimeSpan.FromSeconds(30), CancellationToken.None, resumeStartupStop: true));
            Assert.Equal("load_stopped", result["module_state"]!.GetValue<string>());
            Assert.True(result["paused_by_this_operation"]!.GetValue<bool>());
            await File.WriteAllTextAsync(Path.Combine(Required("AKDBG_TEST_RESULTS"), "requested-reproduction.json"), result.ToJsonString());
        }
        finally
        {
            // Terminate only the process this test launched, after identity verification.
            // Queue SIGKILL before closing the stop owner, so target application code
            // does not run merely as a side effect of test cleanup.
            if (host.Process is { } process)
            {
                var current = await host.Session.GetProcessMetadataAsync();
                Assert.Equal(process.StartTimeTicks, current.StartTimeTicks);
                var info = new ProcessStartInfo(Required("AKDBG_ADB_PATH")) { UseShellExecute = false,
                    CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
                foreach (var arg in new[] { "-s", Required("AKDBG_DEVICE_SERIAL"), "shell", "su", "-c", $"kill -9 {process.Pid}" }) info.ArgumentList.Add(arg);
                using var kill = Process.Start(info)!;
                await kill.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(10));
                Assert.Equal(0, kill.ExitCode);
            }
        }
    }

    [DebugJobDeviceFact]
    public async Task Module_wait_ignores_other_PID_and_installs_before_module_code_runs()
    {
        var serial = Required("AKDBG_DEVICE_SERIAL");
        var target = Required("AKDBG_TRACE_TARGET_REMOTE");
        var module = Required("AKDBG_TRACE_MODULE_REMOTE");
        var adb = await AdbClient.CreateAsync();
        await adb.PushAsync(serial, Required("AKDBG_TRACE_TARGET_LOCAL"), target);
        await adb.HardenRootFileAsync(serial, "0500", target);
        await adb.PushAsync(serial, Required("AKDBG_TRACE_MODULE_LOCAL"), module);
        await adb.HardenRootFileAsync(serial, "0500", module);
        await using var host = new KernelDbgAgentHost(NullLogger<KernelDbgAgentHost>.Instance);
        await host.InitializeAsync(Required("AKDBG_BRIDGE_PATH"), CancellationToken.None);
        await host.ConnectAsync(serial, CancellationToken.None);
        await host.LaunchProfileAsync(new(target, Arguments: ["0", "module", module], PauseAt: "user_entry"), TimeSpan.FromSeconds(20), CancellationToken.None);
        var pid = host.Process!.Pid;
        var startup = Node(host.GetStops())[0]!;
        await host.ContinueStopAsync(startup["stop_id"]!.GetValue<string>(), null, CancellationToken.None);
        await host.Session.LaunchRootTargetAsync(target, ["0", "module", module, "100000"]);
        var waited = Node(await host.AttachWaitModuleAsync(pid, null, Path.GetFileName(module),
            [new(Required("AKDBG_TRACE_MODULE_RVA"), AddressMode: "module_relative", AllThreads: false)],
            TimeSpan.FromSeconds(10), CancellationToken.None));
        Assert.Equal("load_stopped", waited["module_state"]!.GetValue<string>());
        Assert.Equal(pid, waited["stop"]!["pid"]!.GetValue<int>());
        Assert.True(waited["breakpoints"]!["results"]![0]!["installed"]!.GetValue<bool>(), waited.ToJsonString());
        var id = waited["breakpoints"]!["results"]![0]!["breakpoint_id"]!.GetValue<uint>();
        await host.ContinueStopAsync(waited["stop"]!["stop_id"]!.GetValue<string>(), null, CancellationToken.None);
        var hit = await host.WaitForStopAsync(id, null, TimeSpan.FromSeconds(10), CancellationToken.None);
        Assert.Equal(pid, hit.Pid);
        await File.WriteAllTextAsync(Path.Combine(Required("AKDBG_TEST_RESULTS"), "module-wait.json"), waited.ToJsonString());
        await host.CleanupVmTraceResourcesAsync(CancellationToken.None);
    }

    [DebugJobDeviceFact]
    public async Task User_entry_capacity_partial_batch_and_scoped_attach()
    {
        var serial = Required("AKDBG_DEVICE_SERIAL");
        var target = Required("AKDBG_TRACE_TARGET_REMOTE");
        var adb = await AdbClient.CreateAsync();
        await adb.PushAsync(serial, Required("AKDBG_TRACE_TARGET_LOCAL"), target);
        await adb.HardenRootFileAsync(serial, "0500", target);
        await using var host = new KernelDbgAgentHost(NullLogger<KernelDbgAgentHost>.Instance);
        await host.InitializeAsync(Required("AKDBG_BRIDGE_PATH"), CancellationToken.None);
        var connection = Node(await host.ConnectAsync(serial, CancellationToken.None));
        Assert.True(host.Connection!.Bridge.ExecuteHardwareSlots is > 0 and <= 16);
        Assert.True(host.Connection.Bridge.WatchpointHardwareSlots is > 0 and <= 16);
        var launch = Node(await host.LaunchProfileAsync(new(target, Arguments: ["1"], PauseAt: "user_entry"), TimeSpan.FromSeconds(20), CancellationToken.None));
        var entry = await host.Session.GetUserEntryAsync(CancellationToken.None);
        Assert.Equal(McpJson.Hex(entry), Node(host.GetStops())[0]!["pc"]!.GetValue<string>());
        var loaded = Node(await host.AttachWaitModuleAsync(host.Process!.Pid, null, "libc.so", null, TimeSpan.FromSeconds(5), CancellationToken.None));
        Assert.Equal("already_loaded", loaded["module_state"]!.GetValue<string>());
        Assert.False(loaded["paused_by_this_operation"]!.GetValue<bool>());
        var spec = new KernelDbgBreakpointSpec(Required("AKDBG_TRACE_TARGET_RVA"), AddressMode: "module_relative", Module: target, AllThreads: false);
        // A bad entry in the middle must not abort the remainder, and a 64-item
        // request must report physical allocation failures item by item.
        var specs = Enumerable.Repeat(spec, 64).ToArray(); specs[1] = spec with { Address = "invalid" };
        var batch = Node(await host.SetBreakpointBatchAsync(specs, CancellationToken.None));
        var rows = batch["results"]!.AsArray();
        Assert.Equal(64, rows.Count);
        Assert.True(rows[0]!["installed"]!.GetValue<bool>());
        Assert.False(rows[1]!["installed"]!.GetValue<bool>());
        Assert.True(rows[2]!["installed"]!.GetValue<bool>());
        Assert.Contains(rows, row => row?["error_code"]?.GetValue<string>() == "ENOSPC" && row["errno"]!.GetValue<int>() == 28);
        Assert.Equal((int)host.Connection.Bridge.ExecuteHardwareSlots!.Value, rows.Count(row => row!["installed"]!.GetValue<bool>()));
        var watchSpec = spec with { Address = Required("AKDBG_TRACE_COUNTER_RVA"), Type = "write", Length = 8 };
        var watchBatch = Node(await host.SetBreakpointBatchAsync(Enumerable.Repeat(watchSpec, 8).ToArray(), CancellationToken.None));
        var watchRows = watchBatch["results"]!.AsArray();
        Assert.Equal((int)host.Connection.Bridge.WatchpointHardwareSlots!.Value, watchRows.Count(row => row!["installed"]!.GetValue<bool>()));
        Assert.Contains(watchRows, row => row?["error_code"]?.GetValue<string>() == "ENOSPC");
        var output = Required("AKDBG_TEST_RESULTS");
        await File.WriteAllTextAsync(Path.Combine(output, "startup-capacity.json"), new JsonObject {
            ["connection"] = connection, ["launch"] = launch, ["module"] = loaded, ["batch"] = batch, ["watch_batch"] = watchBatch }.ToJsonString());
        foreach (var bp in await host.Session.ListBreakpointsAsync()) await host.ClearBreakpointAsync(bp.Id, CancellationToken.None);
        foreach (var watch in await host.ListWatchesAsync(CancellationToken.None)) await host.ClearWatchAsync(watch.Id, CancellationToken.None);
    }
}

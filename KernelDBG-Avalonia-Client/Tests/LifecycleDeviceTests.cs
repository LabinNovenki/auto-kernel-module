using System.Text.Json;
using System.Diagnostics;
using System.Threading.Channels;
using KernelDBG.Avalonia.Client.Infrastructure.Adb;
using KernelDBG.Avalonia.Client.Models;
using KernelDBG.Avalonia.Client.Services;

namespace KernelDBG.Avalonia.Client.Tests;

[Collection("Android device")]
public sealed class LifecycleDeviceTests
{
    [DeviceFact]
    public async Task Future_thread_rule_captures_new_TID_with_identity_and_cleanup()
    {
        await using var test = await TargetSession.CreateAsync();
        var startup = await test.LaunchAsync(["32", "future"]);
        var identity = Assert.Single(await test.Session.ListProcessesAsync(false), p => p.Pid == startup.Pid);
        await test.Session.OpenProcessAsync(identity.Pid, identity.StartTimeTicks);
        var regions = await test.Session.ListMemoryRegionsAsync();
        var moduleBase = regions.Where(r => r.Path == test.Remote).Min(r => checked(r.Start - r.Offset));
        var rva = Convert.ToUInt64(Required("AKDBG_TRACE_TARGET_RVA")[2..], 16);
        var bp = await test.Session.SetBreakpointAsync(moduleBase + rva, BreakpointType.Execute, 4, BreakpointThreadScope.AllCurrentAndFuture);
        var coverage = Assert.Single(await test.Session.BreakpointCoverageAsync());
        Assert.Equal(BreakpointThreadScope.AllCurrentAndFuture, coverage.ThreadScope);
        Assert.Empty(coverage.Failures);
        await test.Session.StartTraceSessionAsync(new TraceSessionConfig(64, 15000, true, true, [], [bp.Id], [], ""));
        await test.Session.ResumeBreakpointAsync(test.Watch.Id, startup.Tid, BreakpointResumeAction.Continue);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        TraceSessionStatus status;
        do { await Task.Delay(25, timeout.Token); status = await test.Session.TraceSessionStatusAsync(timeout.Token); } while (status.Active);
        Assert.Equal(64, status.EventCount);
        Assert.True(status.IntegrityComplete, JsonSerializer.Serialize(status));
        var page = await test.Session.TraceSessionEventsAsync(0, false, 100);
        Assert.Equal(2, page.Events.Select(e => e.Tid).Distinct().Count());
        Assert.All(page.Events, evt => Assert.NotEqual(0ul, evt.ThreadStartTimeTicks));
        Assert.Empty(await test.Session.BreakpointCoverageAsync());
        await test.Session.ClearWatchAsync(test.Watch.Id);
        Assert.Empty(await test.Session.ListBreakpointsAsync());
        Assert.Empty(await test.Session.ListWatchesAsync());
        await test.WaitForExitAsync(identity);
        await WriteReport("device-future-threads.json", new { status.EventCount, status.SequenceGap, status.DroppedEventsDelta,
            status.IntegrityComplete, tids = page.Events.Select(e => e.Tid).Distinct().ToArray(), cleanup_complete = true });
    }

    [DeviceFact]
    public async Task Abrupt_bridge_death_releases_parked_target_and_all_owner_resources()
    {
        await using var test = await TargetSession.CreateAsync();
        var startup = await test.LaunchAsync(["1"]);
        var identity = Assert.Single(await test.Session.ListProcessesAsync(false), p => p.Pid == startup.Pid);
        var lost = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        test.Session.ConnectionLost += message => lost.TrySetResult(message);
        // Read the authenticated session's live marker and check its executable
        // before injecting failure. This kills only this test's root bridge.
        var pidText = await test.Adb.ReadRootFileAsync(test.Serial, "/data/local/tmp/kerneldbg_pc_connected");
        Assert.True(int.TryParse(pidText, out var bridgePid) && bridgePid > 1);
        var cmdline = Assert.Single(await test.Session.ListProcessesAsync(false), p => p.Pid == bridgePid).CommandLine;
        Assert.StartsWith("/data/local/tmp/akdbg-bridge-", cmdline);
        var killInfo = new ProcessStartInfo(Required("AKDBG_ADB_PATH")) { UseShellExecute = false,
            CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var arg in new[] { "-s", test.Serial, "shell", "su", "-c", $"kill -9 {bridgePid}" }) killInfo.ArgumentList.Add(arg);
        using (var kill = Process.Start(killInfo)!)
        {
            await kill.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(10));
            Assert.Equal(0, kill.ExitCode);
        }
        await lost.Task.WaitAsync(TimeSpan.FromSeconds(10));
        await test.Session.DisconnectAsync();
        await test.Session.ConnectAsync(test.Serial);
        Assert.Empty(await test.Session.ListWatchesAsync());
        // ListBreakpoints requires a selected process. The finite target may
        // already have exited while bridge redeployment was in progress.
        if ((await test.Session.ListProcessesAsync(false)).Any(p => p.Pid == identity.Pid && p.StartTimeTicks == identity.StartTimeTicks))
        {
            await test.Session.OpenProcessAsync(identity.Pid, identity.StartTimeTicks);
            Assert.Empty(await test.Session.ListBreakpointsAsync());
        }
        await test.WaitForExitAsync(identity);
        await WriteReport("device-bridge-death.json", new { bridge_pid = bridgePid, target_pid = identity.Pid,
            connection_lost_observed = true, owner_reopened = true, target_exited = true, cleanup_complete = true });
    }

    private static string Required(string key) => Environment.GetEnvironmentVariable(key) ?? throw new InvalidOperationException(key);
    private static async Task WriteReport(string name, object report)
    {
        var output = Environment.GetEnvironmentVariable("AKDBG_TEST_RESULTS") ?? Path.GetTempPath();
        Directory.CreateDirectory(output);
        await File.WriteAllTextAsync(Path.Combine(output, name), JsonSerializer.Serialize(report, new JsonSerializerOptions { WriteIndented = true }));
    }

    private sealed class TargetSession(DebugSession session, AdbClient adb, string serial, string remote) : IAsyncDisposable
    {
        public DebugSession Session { get; } = session;
        public AdbClient Adb { get; } = adb;
        public string Serial { get; } = serial;
        public string Remote { get; } = remote;
        public EarlyAttachRule Watch { get; private set; } = null!;
        private readonly Channel<BreakpointHit> _hits = Channel.CreateUnbounded<BreakpointHit>();

        public static async Task<TargetSession> CreateAsync()
        {
            var session = await DebugSession.CreateAsync(Required("AKDBG_BRIDGE_PATH"));
            try
            {
                var devices = (await session.ListDevicesAsync()).Where(d => d.State == DeviceState.Device).ToArray();
                var serial = Environment.GetEnvironmentVariable("AKDBG_DEVICE_SERIAL");
                var device = serial is null ? Assert.Single(devices) : Assert.Single(devices, d => d.Serial == serial);
                var adb = await AdbClient.CreateAsync();
                var remote = Required("AKDBG_TRACE_TARGET_REMOTE");
                await adb.PushAsync(device.Serial, Required("AKDBG_TRACE_TARGET_LOCAL"), remote);
                await adb.HardenRootFileAsync(device.Serial, "0500", remote);
                await session.ConnectAsync(device.Serial);
                var result = new TargetSession(session, adb, device.Serial, remote);
                session.BreakpointHit += hit => result._hits.Writer.TryWrite(hit);
                return result;
            }
            catch { await session.DisposeAsync(); throw; }
        }

        public async Task<BreakpointHit> LaunchAsync(string[] arguments)
        {
            Watch = await Session.AddWatchAsync(EarlyAttachWatchType.NativeExec, uint.MaxValue, 30000, Path.GetFileName(Remote));
            await Session.LaunchRootTargetAsync(Remote, arguments);
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            BreakpointHit startup;
            do { startup = await _hits.Reader.ReadAsync(timeout.Token); } while (startup.LogicalId != Watch.Id || !startup.IsStopped);
            return startup;
        }

        public async Task WaitForExitAsync(ProcessSummary process)
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            while ((await Session.ListProcessesAsync(false, timeout.Token)).Any(p => p.Pid == process.Pid && p.StartTimeTicks == process.StartTimeTicks))
                await Task.Delay(100, timeout.Token);
        }
        public ValueTask DisposeAsync() => Session.DisposeAsync();
    }
}

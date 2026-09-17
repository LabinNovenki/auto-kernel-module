using System.Diagnostics;
using System.Text.Json;
using System.Threading.Channels;
using KernelDBG.Avalonia.Client.Infrastructure.Adb;
using KernelDBG.Avalonia.Client.Models;
using KernelDBG.Avalonia.Client.Services;

namespace KernelDBG.Avalonia.Client.Tests;

[Collection("Android device")]
public sealed class TraceDeviceTests
{
    [DeviceFact]
    public async Task Five_thousand_hits_repeat_pagination_and_cleanup_across_two_ASLR_runs()
    {
        var bridge = Required("AKDBG_BRIDGE_PATH");
        var targetLocal = Required("AKDBG_TRACE_TARGET_LOCAL");
        var targetRemote = Required("AKDBG_TRACE_TARGET_REMOTE");
        var rva = Convert.ToUInt64(Required("AKDBG_TRACE_TARGET_RVA")[2..], 16);
        await using var session = await DebugSession.CreateAsync(bridge);
        var devices = (await session.ListDevicesAsync()).Where(d => d.State == DeviceState.Device).ToArray();
        var requestedSerial = Environment.GetEnvironmentVariable("AKDBG_DEVICE_SERIAL");
        var device = requestedSerial is null ? Assert.Single(devices) : Assert.Single(devices, d => d.Serial == requestedSerial);
        var adb = await AdbClient.CreateAsync();
        await adb.PushAsync(device.Serial, targetLocal, targetRemote);
        await adb.HardenRootFileAsync(device.Serial, "0500", targetRemote);
        var connection = await session.ConnectAsync(device.Serial);
        Assert.Equal(256u, connection.Bridge.EventCapacity);
        Assert.Equal(64u, connection.Bridge.PerfHandleBudget);
        var hits = Channel.CreateUnbounded<BreakpointHit>();
        session.BreakpointHit += hit => hits.Writer.TryWrite(hit);
        var reports = new List<object>();
        for (var run = 0; run < 2; run++)
        {
            EarlyAttachRule? watch = null;
            BreakpointRecord? breakpoint = null;
            BreakpointHit? startup = null;
            ProcessMetadata? process = null;
            var elapsed = new Stopwatch();
            try
            {
                watch = await session.AddWatchAsync(EarlyAttachWatchType.NativeExec, uint.MaxValue, 30000, Path.GetFileName(targetRemote));
                await session.LaunchRootTargetAsync(targetRemote, ["5200"]);
                using var startupTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
                while (startup is null)
                {
                    var hit = await hits.Reader.ReadAsync(startupTimeout.Token);
                    if (hit.LogicalId == watch.Id && hit.IsStopped) startup = hit;
                }
                var identity = Assert.Single(await session.ListProcessesAsync(false), p => p.Pid == startup.Pid);
                process = await session.OpenProcessAsync(identity.Pid, identity.StartTimeTicks);
                var regions = await session.ListMemoryRegionsAsync();
                var moduleBase = regions.Where(r => r.Path == targetRemote).Min(r => checked(r.Start - r.Offset));
                breakpoint = await session.SetBreakpointAsync(checked(moduleBase + rva), BreakpointType.Execute, 4, false);
                await session.StartTraceSessionAsync(new TraceSessionConfig(5000, 120000, true, true, [], [breakpoint.Id], [], "",
                    RegisterIndices: [0, 1, 5, 29, 30]));
                elapsed.Start();
                await session.ResumeBreakpointAsync(watch.Id, startup.Tid, BreakpointResumeAction.Continue);
                TraceSessionStatus status;
                using var traceTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(130));
                do
                {
                    await Task.Delay(50, traceTimeout.Token);
                    status = await session.TraceSessionStatusAsync(traceTimeout.Token);
                } while (status.Active);
                elapsed.Stop();
                Assert.Equal(5000, status.EventCount);
                Assert.False(status.SequenceGap);
                Assert.Equal(0ul, status.DroppedEventsDelta);
                Assert.True(status.IntegrityComplete, JsonSerializer.Serialize(status));
                var first = await session.TraceSessionEventsAsync(0, false, 37);
                var repeated = await session.TraceSessionEventsAsync(0, false, 37);
                Assert.Equal(first.Events.Select(e => e.Sequence), repeated.Events.Select(e => e.Sequence));
                await session.TraceSessionEventsAsync(0, true, 37);
                var all = new List<TraceEvent>();
                while (all.Count < status.EventCount)
                {
                    var page = await session.TraceSessionEventsAsync(all.Count, false, 333);
                    Assert.NotEmpty(page.Events);
                    Assert.Equal(all.Count, page.StartCursor);
                    all.AddRange(page.Events);
                    Assert.Equal(all.Count, page.NextCursor);
                }
                Assert.Equal(status.EventCount, all.Count);
                Assert.Equal(5000, all.Select(e => e.Sequence).Distinct().Count());
                Assert.All(all, evt => Assert.Equal(identity.StartTimeTicks, evt.ProcessStartTime));
                reports.Add(new
                {
                    run, pid = identity.Pid, module_base = $"0x{moduleBase:x16}", event_count = all.Count,
                    elapsed_ms = elapsed.Elapsed.TotalMilliseconds, events_per_second = all.Count / elapsed.Elapsed.TotalSeconds,
                    status.SequenceGap, status.DroppedEventsDelta, status.ReaderLatencyNs, status.CaptureLatencyNs,
                    status.ResumeLatencyNs, status.QueueHighWatermark, status.MemoryBytes, status.DiskBytes
                });
            }
            finally
            {
                // Session teardown remains the fallback if a command fails; every
                // cleanup operation here is deliberately independent of test cancellation.
                try { await session.StopTraceSessionAsync(); } catch { }
                if (breakpoint is not null) try { await session.ClearBreakpointAsync(breakpoint.Id); } catch { }
                if (startup is not null) try { await session.ResumeBreakpointAsync(watch!.Id, startup.Tid, BreakpointResumeAction.Continue); } catch { }
                if (watch is not null) try { await session.ClearWatchAsync(watch.Id); } catch { }
            }
            Assert.Empty(await session.ListBreakpointsAsync());
            Assert.Empty(await session.ListWatchesAsync());
            // A finite target proves it was resumed, including the final captured stop.
            using var exitTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            while ((await session.ListProcessesAsync(false, exitTimeout.Token)).Any(p => p.Pid == process!.Pid && p.StartTimeTicks == process.StartTimeTicks))
                await Task.Delay(100, exitTimeout.Token);
        }
        var directory = Environment.GetEnvironmentVariable("AKDBG_TEST_RESULTS") ?? Path.GetTempPath();
        Directory.CreateDirectory(directory);
        await File.WriteAllTextAsync(Path.Combine(directory, "device-5000-hits.json"), JsonSerializer.Serialize(reports, new JsonSerializerOptions { WriteIndented = true }));
    }

    private static string Required(string key) => Environment.GetEnvironmentVariable(key)
        ?? throw new InvalidOperationException($"{key} is required; use the repository test.ps1 entry point");
}

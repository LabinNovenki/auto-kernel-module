using System.Text.Json;
using System.Threading.Channels;
using KernelDBG.Avalonia.Client.Infrastructure.Adb;
using KernelDBG.Avalonia.Client.Models;
using KernelDBG.Avalonia.Client.Services;

namespace KernelDBG.Avalonia.Client.Tests;

[Collection("Android device")]
public sealed class SnapshotDeviceTests
{
    [DeviceFact]
    public async Task Group_capture_SIMD_and_disk_retention_recover_all_threads()
    {
        static string Required(string key) => Environment.GetEnvironmentVariable(key) ?? throw new InvalidOperationException(key);
        var target = Required("AKDBG_TRACE_TARGET_REMOTE");
        var checkpointRva = Convert.ToUInt64(Required("AKDBG_TRACE_TARGET_RVA")[2..], 16);
        var counterRva = Convert.ToUInt64(Required("AKDBG_TRACE_COUNTER_RVA")[2..], 16);
        await using var session = await DebugSession.CreateAsync(Required("AKDBG_BRIDGE_PATH"));
        var devices = (await session.ListDevicesAsync()).Where(d => d.State == DeviceState.Device).ToArray();
        var serial = Environment.GetEnvironmentVariable("AKDBG_DEVICE_SERIAL");
        var device = serial is null ? Assert.Single(devices) : Assert.Single(devices, d => d.Serial == serial);
        var adb = await AdbClient.CreateAsync();
        await adb.PushAsync(device.Serial, Required("AKDBG_TRACE_TARGET_LOCAL"), target);
        await adb.HardenRootFileAsync(device.Serial, "0500", target);
        var connection = await session.ConnectAsync(device.Serial);
        Assert.NotEqual(0u, connection.Bridge.FeatureFlags & (1u << 9));
        Assert.NotEqual(0u, connection.Bridge.FeatureFlags & (1u << 11));
        var hits = Channel.CreateUnbounded<BreakpointHit>();
        session.BreakpointHit += hit => hits.Writer.TryWrite(hit);
        var reports = new List<object>();
        foreach (var retention in new[] { "stream", "hybrid" })
        {
            var watch = await session.AddWatchAsync(EarlyAttachWatchType.NativeExec, uint.MaxValue, 30000, Path.GetFileName(target));
            BreakpointRecord? breakpoint = null;
            ProcessMetadata? process = null;
            try
            {
                await session.LaunchRootTargetAsync(target, ["24", "snapshot"]);
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(40));
                BreakpointHit startup;
                do { startup = await hits.Reader.ReadAsync(timeout.Token); } while (startup.LogicalId != watch.Id || !startup.IsStopped);
                var identity = Assert.Single(await session.ListProcessesAsync(false), p => p.Pid == startup.Pid);
                process = await session.OpenProcessAsync(identity.Pid, identity.StartTimeTicks);
                var regions = await session.ListMemoryRegionsAsync();
                var moduleBase = regions.Where(r => r.Path == target).Min(r => checked(r.Start - r.Offset));
                breakpoint = await session.SetBreakpointAsync(moduleBase + checkpointRva, BreakpointType.Execute, 4, false);
                var capture = new TraceMemoryCapture(TraceCaptureKind.Absolute, moduleBase + counterRva, 0, 0, 0, 0, 8);
                await session.StartTraceSessionAsync(new TraceSessionConfig(16, 30000, true, true, [], [breakpoint.Id],
                    [capture, capture], "", RetentionPolicy: retention, RecentEventLimit: 2, CaptureSimd: true,
                    Consistency: "thread_group_best_effort", ConsistencyTimeoutMs: 500));
                await session.ResumeBreakpointAsync(watch.Id, startup.Tid, BreakpointResumeAction.Continue);
                TraceSessionStatus status;
                do
                {
                    await Task.Delay(25, timeout.Token);
                    status = await session.TraceSessionStatusAsync(timeout.Token);
                } while (status.Active);
                Assert.Equal(16, status.EventCount);
                Assert.True(status.IntegrityComplete, JsonSerializer.Serialize(status));
                Assert.True(status.DiskBytes > 0);
                var page = await session.TraceSessionEventsAsync(0, false, 32);
                var repeated = await session.TraceSessionEventsAsync(0, false, 32);
                var maps = await session.TraceSessionMapsAsync(0, 10);
                Assert.NotEmpty(maps.Revisions);
                Assert.Contains(maps.Revisions.SelectMany(r => r.Regions), region => region.Path == target);
                Assert.Equal(16, page.Events.Count);
                Assert.Equal(page.Events.Select(e => e.Sequence), repeated.Events.Select(e => e.Sequence));
                Assert.All(page.Events, evt =>
                {
                    Assert.Equal("thread_group_best_effort", evt.Consistency);
                    Assert.Empty(evt.ConsistencyReason);
                    Assert.NotNull(evt.Simd);
                    Assert.Equal(0, evt.Simd.Status);
                    Assert.Equal(512, evt.Simd.Registers.Length);
                    Assert.Equal(2, evt.Snapshots.Count);
                    Assert.Contains(maps.Revisions, revision => revision.Revision == evt.MapsRevision);
                    Assert.All(evt.Snapshots, snapshot => { Assert.Equal(0, snapshot.Status); Assert.Equal(8u, snapshot.BytesRead); });
                    Assert.Equal(evt.Snapshots[0].Data, evt.Snapshots[1].Data);
                });
                reports.Add(new { retention, status.EventCount, status.DroppedEventsDelta, status.SequenceGap,
                    status.IntegrityComplete, status.MemoryBytes, status.DiskBytes, status.CaptureLatencyNs,
                    status.ResumeLatencyNs, consistency = page.Events[0].Consistency, simd_bytes = page.Events[0].Simd!.Registers.Length });
            }
            finally
            {
                try { await session.StopTraceSessionAsync(); } catch { }
                if (breakpoint is not null) try { await session.ClearBreakpointAsync(breakpoint.Id); } catch { }
                try { await session.ClearWatchAsync(watch.Id); } catch { }
            }
            Assert.Empty(await session.ListBreakpointsAsync());
            Assert.Empty(await session.ListWatchesAsync());
            using var exit = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            while ((await session.ListProcessesAsync(false, exit.Token)).Any(p => p.Pid == process!.Pid && p.StartTimeTicks == process.StartTimeTicks))
                await Task.Delay(100, exit.Token);
        }
        var output = Environment.GetEnvironmentVariable("AKDBG_TEST_RESULTS") ?? Path.GetTempPath();
        Directory.CreateDirectory(output);
        await File.WriteAllTextAsync(Path.Combine(output, "device-snapshots.json"), JsonSerializer.Serialize(reports, new JsonSerializerOptions { WriteIndented = true }));
    }
}

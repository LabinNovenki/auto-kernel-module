using KernelDBG.Avalonia.Client.Models;
using KernelDBG.Avalonia.Client.Services;
using System.Threading.Channels;

namespace KernelDBG.Avalonia.Client.Tests;

[Collection("Android device")]
public sealed class DeviceIntegrationTests
{
    [DeviceFact("AKDBG_DEVICE_SMOKE")]
    public async Task Full_debug_session_round_trip_when_explicitly_enabled()
    {
        if (Environment.GetEnvironmentVariable("AKDBG_DEVICE_SMOKE") != "1") return;
        var bridge = Environment.GetEnvironmentVariable("AKDBG_BRIDGE_PATH")
            ?? throw new InvalidOperationException("AKDBG_BRIDGE_PATH is required for device smoke testing");

        await using var session = await DebugSession.CreateAsync(bridge);
        var device = (await session.ListDevicesAsync()).FirstOrDefault(value => value.State == DeviceState.Device)
            ?? throw new InvalidOperationException("No authorized ADB device is connected");

        var connection = await session.ConnectAsync(device.Serial);
        Assert.True(connection.Bridge.ProtocolVersion >= 1);
        Assert.True(connection.Bridge.MaxRead >= 64);

        var processes = await session.ListProcessesAsync(true);
        Assert.NotEmpty(processes);
        var target = processes.FirstOrDefault(value => value.Name.Contains("kerneldbg", StringComparison.OrdinalIgnoreCase))
            ?? processes.First();
        var metadata = await session.OpenProcessAsync(target.Pid, target.StartTimeTicks);
        Assert.Equal(target.Pid, metadata.Pid);
        Assert.Equal(target.StartTimeTicks, metadata.StartTimeTicks);

        var secondTarget = processes.FirstOrDefault(value => value.Pid != target.Pid);
        if (secondTarget is not null)
        {
            var secondMetadata = await session.OpenProcessAsync(secondTarget.Pid, secondTarget.StartTimeTicks);
            Assert.Equal(secondTarget.Pid, secondMetadata.Pid);
            Assert.NotEqual(metadata.MmCookie, secondMetadata.MmCookie);
            metadata = await session.OpenProcessAsync(target.Pid, target.StartTimeTicks);
        }

        var threads = await session.ListThreadsAsync();
        var regions = await session.ListMemoryRegionsAsync();
        Assert.NotEmpty(threads);
        Assert.NotEmpty(regions);

        var readable = regions.First(value => value.Permissions.StartsWith('r') && value.End - value.Start >= 64);
        var address = await session.QueryAddressAsync(readable.Start);
        Assert.True(address.Mapped);
        var memory = await session.ReadMemoryAsync(readable.Start, 64, MemoryReadMethod.Kernel);
        Assert.True(memory.BytesRead > 0);
        var processVmMemory = await session.ReadMemoryAsync(readable.Start, 64, MemoryReadMethod.ProcessVmRead);
        Assert.True(processVmMemory.BytesRead > 0);

        var executable = regions.First(value => value.Executable && value.End - value.Start >= 4);
        var code = await session.ReadMemoryAsync(executable.Start, 64, MemoryReadMethod.Kernel);
        var disassembly = new DisassemblyService().DisassembleArm64(code.Data, executable.Start);
        Assert.NotEmpty(disassembly);

        var breakpoint = await session.SetBreakpointAsync(executable.Start, BreakpointType.Execute, 4, false);
        Assert.Contains((await session.ListBreakpointsAsync()), value => value.Id == breakpoint.Id);
        await session.ClearBreakpointAsync(breakpoint.Id);
        Assert.DoesNotContain((await session.ListBreakpointsAsync()), value => value.Id == breakpoint.Id);
    }

    [DeviceFact("AKDBG_BREAKPOINT_SMOKE")]
    public async Task Breakpoint_hit_remains_debuggable_and_can_step_and_continue_when_explicitly_enabled()
    {
        if (Environment.GetEnvironmentVariable("AKDBG_BREAKPOINT_SMOKE") != "1") return;
        var bridge = Environment.GetEnvironmentVariable("AKDBG_BRIDGE_PATH")
            ?? throw new InvalidOperationException("AKDBG_BRIDGE_PATH is required for device breakpoint testing");
        var pid = int.Parse(Environment.GetEnvironmentVariable("AKDBG_TARGET_PID")
            ?? throw new InvalidOperationException("AKDBG_TARGET_PID is required"));
        var address = ParseAddress("AKDBG_TARGET_ADDRESS");
        var counterAddress = ParseAddress("AKDBG_TARGET_COUNTER");

        await using var session = await DebugSession.CreateAsync(bridge);
        var hits = Channel.CreateUnbounded<BreakpointHit>(new UnboundedChannelOptions
        {
            SingleReader = true,
            SingleWriter = false,
        });
        session.BreakpointHit += hit => hits.Writer.TryWrite(hit);

        var device = (await session.ListDevicesAsync()).Single(value => value.State == DeviceState.Device);
        await session.ConnectAsync(device.Serial);
        var target = (await session.ListProcessesAsync(false)).Single(value => value.Pid == pid);
        await session.OpenProcessAsync(target.Pid, target.StartTimeTicks);

        var breakpoint = await session.SetBreakpointAsync(address, BreakpointType.Execute, 4, false);
        var first = await ReadHitAsync(hits.Reader, breakpoint.Id, TimeSpan.FromSeconds(5));
        Assert.True(first.IsStopped);
        Assert.Equal(address, first.Pc);

        var stoppedCounter = await session.ReadMemoryAsync(counterAddress, sizeof(ulong), MemoryReadMethod.ProcessVmRead);
        Assert.Equal((uint)sizeof(ulong), stoppedCounter.BytesRead);
        var stoppedCode = await session.ReadMemoryAsync(address, 4, MemoryReadMethod.Kernel);
        Assert.Equal(4u, stoppedCode.BytesRead);

        await session.ClearBreakpointAsync(breakpoint.Id);
        Assert.DoesNotContain((await session.ListBreakpointsAsync()), value => value.Id == breakpoint.Id);
        await Task.Delay(160);
        var stillStoppedCounter = await session.ReadMemoryAsync(
            counterAddress, sizeof(ulong), MemoryReadMethod.ProcessVmRead);
        Assert.Equal(stoppedCounter.Data, stillStoppedCounter.Data);

        await session.ResumeBreakpointAsync(breakpoint.Id, first.Tid, BreakpointResumeAction.Continue);
        await Task.Delay(160);
        var runningCounter = await session.ReadMemoryAsync(counterAddress, sizeof(ulong), MemoryReadMethod.ProcessVmRead);
        Assert.Equal((uint)sizeof(ulong), runningCounter.BytesRead);
        Assert.True(BitConverter.ToUInt64(runningCounter.Data) > BitConverter.ToUInt64(stoppedCounter.Data));

        var steppingBreakpoint = await session.SetBreakpointAsync(address, BreakpointType.Execute, 4, false);
        var second = await ReadHitAsync(hits.Reader, steppingBreakpoint.Id, TimeSpan.FromSeconds(5));
        Assert.True(second.IsStopped);
        Assert.True(second.Sequence > first.Sequence);

        await session.ResumeBreakpointAsync(steppingBreakpoint.Id, second.Tid, BreakpointResumeAction.SingleStep);
        var stepped = await ReadHitAsync(hits.Reader, steppingBreakpoint.Id, TimeSpan.FromSeconds(5));
        Assert.True(stepped.IsStopped);
        Assert.True(stepped.EventFlags.HasFlag(BreakpointEventFlags.SingleStep));
        Assert.NotEqual(second.Pc, stepped.Pc);

        await session.ClearBreakpointAsync(steppingBreakpoint.Id);
        await Task.Delay(120);
        var stillSteppedCounter = await session.ReadMemoryAsync(counterAddress, sizeof(ulong), MemoryReadMethod.ProcessVmRead);
        await Task.Delay(120);
        var unchangedSteppedCounter = await session.ReadMemoryAsync(counterAddress, sizeof(ulong), MemoryReadMethod.ProcessVmRead);
        Assert.Equal(stillSteppedCounter.Data, unchangedSteppedCounter.Data);
        await session.ResumeBreakpointAsync(steppingBreakpoint.Id, stepped.Tid, BreakpointResumeAction.SingleStep);
        var removedStep = await ReadHitAsync(hits.Reader, steppingBreakpoint.Id, TimeSpan.FromSeconds(5));
        Assert.True(removedStep.IsStopped);
        Assert.True(removedStep.EventFlags.HasFlag(BreakpointEventFlags.SingleStep));
        Assert.True(removedStep.EventFlags.HasFlag(BreakpointEventFlags.BreakpointDisabled));
        Assert.NotEqual(stepped.Pc, removedStep.Pc);
        await session.ResumeBreakpointAsync(steppingBreakpoint.Id, removedStep.Tid, BreakpointResumeAction.Continue);
    }

    [DeviceFact("AKDBG_TRACE_SMOKE")]
    public async Task Hybrid_trace_uses_runtime_context_and_commits_result_when_explicitly_enabled()
    {
        if (Environment.GetEnvironmentVariable("AKDBG_TRACE_SMOKE") != "1") return;
        var bridge = Environment.GetEnvironmentVariable("AKDBG_BRIDGE_PATH")
            ?? throw new InvalidOperationException("AKDBG_BRIDGE_PATH is required for device Trace testing");
        var elfPath = Environment.GetEnvironmentVariable("AKDBG_TRACE_ELF")
            ?? throw new InvalidOperationException("AKDBG_TRACE_ELF is required");
        var pid = int.Parse(Environment.GetEnvironmentVariable("AKDBG_TARGET_PID")
            ?? throw new InvalidOperationException("AKDBG_TARGET_PID is required"));
        var address = ParseAddress("AKDBG_TARGET_ADDRESS");
        var counterAddress = ParseAddress("AKDBG_TARGET_COUNTER");
        var functionOffset = ParseAddress("AKDBG_TRACE_FUNCTION_OFFSET");
        var functionSize = ParseAddress("AKDBG_TRACE_FUNCTION_SIZE");
        var outputPath = Path.Combine(Path.GetTempPath(), $"akdbg-trace-{Guid.NewGuid():N}.log");

        await using var session = await DebugSession.CreateAsync(bridge);
        var hits = Channel.CreateUnbounded<BreakpointHit>();
        session.BreakpointHit += hit => hits.Writer.TryWrite(hit);
        var device = await RequireAuthorizedDeviceAsync(session);
        await session.ConnectAsync(device.Serial);
        var target = (await session.ListProcessesAsync(false)).Single(value => value.Pid == pid);
        await session.OpenProcessAsync(target.Pid, target.StartTimeTicks);
        var thread = (await session.ListThreadsAsync()).Single(value => value.Tid == pid);

        uint? stopId = null;
        try
        {
            var breakpoint = await session.SetThreadBreakpointAsync(
                thread.Tid, thread.StartTimeTicks, address);
            stopId = breakpoint.Id;
            var hit = await ReadHitAsync(hits.Reader, breakpoint.Id, TimeSpan.FromSeconds(5));
            Assert.True(hit.IsStopped);
            await session.ClearBreakpointAsync(breakpoint.Id);

            var beforeCounter = await session.ReadMemoryAsync(
                counterAddress, sizeof(ulong), MemoryReadMethod.Kernel);
            var service = new HybridTraceService(session);
            var result = await service.RunAsync(
                new HybridTraceRequest(
                    "python", elfPath, outputPath, Path.GetFileName(elfPath),
                    address - functionOffset, address, address + functionSize,
                    100, ReadTraceState(hit)),
                (_, _) => throw new InvalidOperationException("Controlled Trace function unexpectedly required a hardware barrier"),
                null,
                CancellationToken.None);

            Assert.Equal(6, result.InstructionCount);
            Assert.NotEmpty(result.Writes);
            foreach (var write in result.Writes)
            {
                var current = await session.ReadMemoryAsync(write.Address, write.Data.Length, MemoryReadMethod.Kernel);
                if (write.ExpectedData is not null)
                    Assert.Equal(write.ExpectedData, current.Data);
                await session.WriteMemoryAsync(write.Address, write.Data);
            }
            await session.ResumeStoppedWithRegistersAsync(
                breakpoint.Id, thread.Tid, BreakpointResumeAction.Continue,
                result.State.Registers, result.State.Pc, result.State.Sp, result.State.Pstate);
            stopId = null;

            var lines = await File.ReadAllLinesAsync(outputPath);
            Assert.Equal(6, lines.Count(line => line.StartsWith("[", StringComparison.Ordinal)));
            Assert.Contains(lines, line => line.Contains("mem_w=", StringComparison.Ordinal));
            await Task.Delay(100);
            var afterCounter = await session.ReadMemoryAsync(counterAddress, sizeof(ulong), MemoryReadMethod.Kernel);
            Assert.True(BitConverter.ToUInt64(afterCounter.Data) > BitConverter.ToUInt64(beforeCounter.Data));
        }
        finally
        {
            if (stopId is { } stopped)
            {
                try { await session.ResumeBreakpointAsync(stopped, thread.Tid, BreakpointResumeAction.Continue); }
                catch { }
            }
            try { File.Delete(outputPath); } catch { }
        }
    }

    [DeviceFact("AKDBG_EARLY_ATTACH_SMOKE")]
    public async Task Exec_watch_stops_before_user_code_and_remains_debuggable_when_handoff_is_disabled()
    {
        if (Environment.GetEnvironmentVariable("AKDBG_EARLY_ATTACH_SMOKE") != "1") return;
        var bridge = Environment.GetEnvironmentVariable("AKDBG_BRIDGE_PATH")
            ?? throw new InvalidOperationException("AKDBG_BRIDGE_PATH is required for device early-attach testing");

        await using var session = await DebugSession.CreateAsync(bridge);
        var hits = Channel.CreateUnbounded<BreakpointHit>();
        session.BreakpointHit += hit => hits.Writer.TryWrite(hit);
        var device = await RequireAuthorizedDeviceAsync(session);
        await session.ConnectAsync(device.Serial);

        var rule = await session.AddWatchAsync(
            EarlyAttachWatchType.NativeExec, uint.MaxValue, 1_000, "true");
        Assert.False(rule.AllowExternalDebuggerHandoff);
        Assert.Contains(await session.ListWatchesAsync(), value => value.Id == rule.Id);

        using var target = new System.Diagnostics.Process
        {
            StartInfo = new System.Diagnostics.ProcessStartInfo
            {
                FileName = "adb",
                UseShellExecute = false,
                CreateNoWindow = true,
            },
        };
        target.StartInfo.ArgumentList.Add("-s");
        target.StartInfo.ArgumentList.Add(device.Serial);
        target.StartInfo.ArgumentList.Add("shell");
        target.StartInfo.ArgumentList.Add("/system/bin/true");
        Assert.True(target.Start());

        var hit = await ReadHitAsync(hits.Reader, rule.Id, TimeSpan.FromSeconds(8));
        Assert.True(hit.IsStopped);
        Assert.True(hit.IsEarlyStop);
        Assert.Equal(EarlyStopReason.NativeExec, hit.StopReason);
        Assert.True(hit.ProcessStartTimeTicks > 0);

        // The timeout is only a deadline for matching. Once matched, the task
        // must remain stopped until an explicit resume even after that deadline.
        await Task.Delay(1_250);
        Assert.False(target.HasExited);

        var process = (await session.ListProcessesAsync(false)).Single(value =>
            value.Pid == hit.Pid && value.StartTimeTicks == hit.ProcessStartTimeTicks);
        await session.OpenProcessAsync(process.Pid, process.StartTimeTicks);
        Assert.NotEmpty(await session.ListMemoryRegionsAsync());
        await session.ResumeBreakpointAsync(rule.Id, hit.Tid, BreakpointResumeAction.Continue);
        await target.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(0, target.ExitCode);
        await session.ClearWatchAsync(rule.Id);
        Assert.DoesNotContain(await session.ListWatchesAsync(), value => value.Id == rule.Id);
    }

    [DeviceFact("AKDBG_EXTERNAL_HANDOFF_SMOKE")]
    public async Task Frida_attach_hands_an_early_stop_to_native_ptrace_when_explicitly_enabled()
    {
        if (Environment.GetEnvironmentVariable("AKDBG_EXTERNAL_HANDOFF_SMOKE") != "1") return;
        var bridge = Environment.GetEnvironmentVariable("AKDBG_BRIDGE_PATH")
            ?? throw new InvalidOperationException("AKDBG_BRIDGE_PATH is required for external-debugger handoff testing");
        var adb = Environment.GetEnvironmentVariable("AKDBG_ADB_PATH") ?? "adb";
        var frida = Environment.GetEnvironmentVariable("AKDBG_FRIDA_PATH") ?? "frida";

        await using var session = await DebugSession.CreateAsync(bridge);
        var hits = Channel.CreateUnbounded<BreakpointHit>();
        session.BreakpointHit += hit => hits.Writer.TryWrite(hit);
        var device = await RequireAuthorizedDeviceAsync(session);
        await session.ConnectAsync(device.Serial);

        const string packageName = "com.android.camera";
        await RunProcessCheckedAsync(
            adb, TimeSpan.FromSeconds(8), "-s", device.Serial, "shell",
            "am", "force-stop", packageName);

        var rule = await session.AddWatchAsync(
            EarlyAttachWatchType.ProcessName, uint.MaxValue, 10_000, packageName,
            allowExternalDebuggerHandoff: true);
        BreakpointHit? stopped = null;
        using var target = StartProcess(
            adb, "-s", device.Serial, "shell", "monkey", "-p", packageName, "1");
        try
        {
            stopped = await ReadHitAsync(hits.Reader, rule.Id, TimeSpan.FromSeconds(8));
            Assert.True(stopped.IsEarlyStop);
            Assert.True(stopped.IsStopped);

            using var attach = StartProcess(
                frida, "-U", "-p", stopped.Pid.ToString(), "-q", "-e", "Process.id");
            await attach.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(15));
            var attachOutput = await attach.StandardOutput.ReadToEndAsync();
            var attachError = await attach.StandardError.ReadToEndAsync();
            Assert.True(attach.ExitCode == 0,
                $"Frida attach failed with exit code {attach.ExitCode}: {attachError}{attachOutput}");

            var handoff = await ReadHitAsync(
                hits.Reader, rule.Id, TimeSpan.FromSeconds(8),
                hit => hit.IsExternalDebuggerHandoff);
            Assert.True(handoff.IsEarlyStop);
            Assert.True(handoff.IsExternalDebuggerHandoff);
            Assert.False(handoff.IsStopped);
            Assert.Equal(stopped.Pid, handoff.Pid);
            Assert.Equal(stopped.Tid, handoff.Tid);
        }
        finally
        {
            if (stopped is not null)
            {
                try
                {
                    await session.ResumeBreakpointAsync(
                        rule.Id, stopped.Tid, BreakpointResumeAction.Continue);
                }
                catch { }
            }
            try { await session.ClearWatchAsync(rule.Id); } catch { }
            try { await target.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5)); } catch { }
            try
            {
                await RunProcessCheckedAsync(
                    adb, TimeSpan.FromSeconds(5), "-s", device.Serial,
                    "shell", "am", "force-stop", packageName);
            }
            catch { }
        }
    }

    private static async Task<AdbDevice> RequireAuthorizedDeviceAsync(DebugSession session)
    {
        IReadOnlyList<AdbDevice> discovered = [];
        for (var attempt = 0; attempt < 5; attempt++)
        {
            discovered = await session.ListDevicesAsync();
            var authorized = discovered.Where(value => value.State == DeviceState.Device).ToArray();
            if (authorized.Length == 1) return authorized[0];
            if (authorized.Length > 1)
                throw new InvalidOperationException(
                    $"More than one authorized ADB device is connected: {string.Join(", ", authorized.Select(value => value.Serial))}");
            await Task.Delay(200);
        }

        var details = discovered.Count == 0
            ? "none"
            : string.Join(", ", discovered.Select(value => $"{value.Serial}={value.StateText}"));
        throw new InvalidOperationException(
            $"No authorized ADB device is connected (discovered: {details}; AKDBG_ADB_PATH={Environment.GetEnvironmentVariable("AKDBG_ADB_PATH") ?? "auto"})");
    }

    private static TraceMachineState ReadTraceState(BreakpointHit hit)
    {
        var values = hit.GeneralRegisterRows.ToDictionary(
            value => value.Name,
            value => Convert.ToUInt64(value.Value[2..], 16),
            StringComparer.OrdinalIgnoreCase);
        var registers = Enumerable.Range(0, 31).Select(index => values[$"X{index}"]).ToArray();
        return new TraceMachineState(registers, hit.Pc, hit.Sp, values["PSTATE"]);
    }

    private static ulong ParseAddress(string variable)
    {
        var text = Environment.GetEnvironmentVariable(variable)
            ?? throw new InvalidOperationException($"{variable} is required");
        return Convert.ToUInt64(text.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? text[2..] : text, 16);
    }

    private static async Task<BreakpointHit> ReadHitAsync(
        ChannelReader<BreakpointHit> reader,
        uint logicalId,
        TimeSpan timeout,
        Func<BreakpointHit, bool>? predicate = null)
    {
        using var cancellation = new CancellationTokenSource(timeout);
        while (await reader.WaitToReadAsync(cancellation.Token))
            while (reader.TryRead(out var hit))
                if (hit.LogicalId == logicalId && (predicate is null || predicate(hit)))
                    return hit;
        throw new TimeoutException("The hardware breakpoint was not hit");
    }

    private static System.Diagnostics.Process StartProcess(string fileName, params string[] arguments)
    {
        var process = new System.Diagnostics.Process
        {
            StartInfo = new System.Diagnostics.ProcessStartInfo
            {
                FileName = fileName,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            },
        };
        foreach (var argument in arguments) process.StartInfo.ArgumentList.Add(argument);
        Assert.True(process.Start(), $"Unable to start {fileName}");
        return process;
    }

    private static async Task RunProcessCheckedAsync(
        string fileName, TimeSpan timeout, params string[] arguments)
    {
        using var process = StartProcess(fileName, arguments);
        await process.WaitForExitAsync().WaitAsync(timeout);
        var stdout = await process.StandardOutput.ReadToEndAsync();
        var stderr = await process.StandardError.ReadToEndAsync();
        Assert.True(process.ExitCode == 0,
            $"{fileName} exited with code {process.ExitCode}: {stderr}{stdout}");
    }
}

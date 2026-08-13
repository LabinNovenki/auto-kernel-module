using KernelDBG.Avalonia.Client.Infrastructure.Adb;
using KernelDBG.Avalonia.Client.Infrastructure.Protocol;
using KernelDBG.Avalonia.Client.Models;

namespace KernelDBG.Avalonia.Client.Services;

internal sealed class DebugSession : IAsyncDisposable
{
    public const int MaximumMemoryReadLength = 256 * 1024;

    private readonly AdbClient _adb;
    private readonly string _bridgeBinary;
    private readonly SemaphoreSlim _lifecycle = new(1, 1);
    private BridgeClient? _bridge;
    private BridgeDeployment? _deployment;
    private AdbDevice? _connectedDevice;
    private ProcessMetadata? _selectedProcess;
    private ulong? _lastEventSequence;

    public event Action<BreakpointHit>? BreakpointHit;
    public event Action<uint>? WatchExpired;
    public event Action<string>? ConnectionLost;

    private DebugSession(AdbClient adb, string bridgeBinary) { _adb = adb; _bridgeBinary = bridgeBinary; }

    public static async Task<DebugSession> CreateAsync(string bridgeBinary, CancellationToken cancellationToken = default)
        => new(await AdbClient.CreateAsync(cancellationToken), bridgeBinary);

    public Task<IReadOnlyList<AdbDevice>> ListDevicesAsync(CancellationToken cancellationToken = default)
        => _adb.ListDevicesAsync(cancellationToken);

    public async Task<ConnectionInfo> ConnectAsync(string serial, CancellationToken cancellationToken = default)
    {
        await _lifecycle.WaitAsync(cancellationToken);
        try
        {
            await DisconnectExclusiveAsync();
            var device = (await _adb.ListDevicesAsync(cancellationToken)).FirstOrDefault(candidate => candidate.Serial == serial)
                ?? throw new InvalidOperationException($"ADB device {serial} is no longer connected");
            if (device.State != DeviceState.Device) throw new InvalidOperationException($"ADB device is {device.StateText}; authorize or reconnect it first");
            var deployment = await BridgeDeploymentService.DeployAsync(_adb, serial, _bridgeBinary, cancellationToken);
            BridgeClient? bridge = null;
            var adopted = false;
            Exception? earlyClose = null;
            try
            {
                bridge = await ConnectWithRetryAsync(deployment.LocalPort, cancellationToken);
                var candidate = bridge;
                bridge.EventReceived += frame => { if (ReferenceEquals(_bridge, candidate) && ReferenceEquals(_deployment, deployment)) OnBridgeEvent(frame); };
                bridge.Closed += error =>
                {
                    if (!adopted) { earlyClose = error ?? new IOException("Android bridge closed during authentication"); return; }
                    OnBridgeClosed(candidate, deployment, error);
                };
                var hello = await bridge.AuthenticateAsync(deployment.Token, cancellationToken);
                if (earlyClose is not null) throw earlyClose;
                var info = ParseBridgeInfo(hello);
                _bridge = bridge; _deployment = deployment; _connectedDevice = device;
                _selectedProcess = null; _lastEventSequence = null; adopted = true;
                return new ConnectionInfo(device, info, deployment.LocalPort);
            }
            catch (Exception error)
            {
                var diagnostics = await _adb.ReadRootFileAsync(serial, deployment.RemoteLog);
                if (bridge is not null) await bridge.DisposeAsync();
                await BridgeDeploymentService.CleanupAsync(_adb, deployment);
                throw new InvalidOperationException($"{error.Message}{(diagnostics.Length == 0 ? "" : $"\nBridge diagnostics:\n{diagnostics}")}", error);
            }
        }
        finally { _lifecycle.Release(); }
    }

    public async Task DisconnectAsync()
    {
        await _lifecycle.WaitAsync();
        try { await DisconnectExclusiveAsync(); }
        finally { _lifecycle.Release(); }
    }

    private async Task DisconnectExclusiveAsync()
    {
        var bridge = _bridge; var deployment = _deployment;
        _bridge = null; _deployment = null; _connectedDevice = null; _selectedProcess = null; _lastEventSequence = null;
        if (bridge is not null) await bridge.DisposeAsync();
        if (deployment is not null) await BridgeDeploymentService.CleanupAsync(_adb, deployment);
    }

    public async Task<IReadOnlyList<ProcessSummary>> ListProcessesAsync(bool appOnly, CancellationToken cancellationToken = default)
    {
        var payload = await RequireBridge().RequestAsync(WireCommand.ListProcesses, new WireWriter().U32(appOnly ? 1u : 0u).Build(), TimeSpan.FromSeconds(20), cancellationToken).ConfigureAwait(false);
        var reader = new WireReader(payload); var count = BoundedCount(reader.U32(), 100_000, "process");
        var result = new List<ProcessSummary>(count);
        for (var index = 0; index < count; index++) result.Add(ReadProcessSummary(reader));
        reader.Done(); return result;
    }

    public async Task<ProcessMetadata> OpenProcessAsync(int pid, ulong expectedStartTime, CancellationToken cancellationToken = default)
    {
        ValidatePid(pid);
        var payload = await RequireBridge().RequestAsync(WireCommand.OpenProcess, new WireWriter().I32(pid).U64(expectedStartTime).Build(), cancellationToken: cancellationToken).ConfigureAwait(false);
        var result = ReadProcessMetadata(new WireReader(payload));
        if (result.Pid != pid || result.StartTimeTicks != expectedStartTime)
            throw new WireProtocolException("Bridge returned metadata for a different process identity");
        _lastEventSequence = null;
        return _selectedProcess = result;
    }

    public async Task<ProcessMetadata> GetProcessMetadataAsync(CancellationToken cancellationToken = default)
    {
        var expected = RequireSelectedProcess();
        var payload = await RequireBridge().RequestAsync(WireCommand.QueryProcess, cancellationToken: cancellationToken).ConfigureAwait(false);
        var result = ReadProcessMetadata(new WireReader(payload));
        if (result.Pid != expected.Pid || result.StartTimeTicks != expected.StartTimeTicks)
            throw new WireProtocolException("Bridge changed the selected process identity");
        return _selectedProcess = result;
    }

    public async Task<IReadOnlyList<ThreadInfo>> ListThreadsAsync(CancellationToken cancellationToken = default)
    {
        RequireSelectedProcess(); var payload = await RequireBridge().RequestAsync(WireCommand.ListThreads, cancellationToken: cancellationToken).ConfigureAwait(false);
        var reader = new WireReader(payload); var count = BoundedCount(reader.U32(), 100_000, "thread");
        var result = new List<ThreadInfo>(count);
        for (var index = 0; index < count; index++) result.Add(new ThreadInfo(reader.I32(), reader.String(), reader.String()));
        reader.Done(); return result;
    }

    public async Task<IReadOnlyList<MemoryRegion>> ListMemoryRegionsAsync(CancellationToken cancellationToken = default)
    {
        RequireSelectedProcess(); var payload = await RequireBridge().RequestAsync(WireCommand.ListRegions, timeout: TimeSpan.FromSeconds(20), cancellationToken: cancellationToken).ConfigureAwait(false);
        var reader = new WireReader(payload); var count = BoundedCount(reader.U32(), 1_000_000, "memory region");
        var result = new List<MemoryRegion>(count);
        for (var index = 0; index < count; index++)
            result.Add(new MemoryRegion(reader.U64(), reader.U64(), reader.U64(), reader.U64(), reader.String(), reader.String(), reader.String()));
        reader.Done(); return result;
    }

    public async Task<MemoryReadResult> ReadMemoryAsync(
        ulong address,
        int length,
        MemoryReadMethod method = MemoryReadMethod.Kernel,
        CancellationToken cancellationToken = default)
    {
        RequireSelectedProcess();
        if (length is < 1 or > MaximumMemoryReadLength)
            throw new ArgumentOutOfRangeException(nameof(length), $"Memory read length must be between 1 and {MaximumMemoryReadLength} bytes");
        if (address > ulong.MaxValue - (ulong)(length - 1)) throw new ArgumentOutOfRangeException(nameof(address), "Memory read range overflows 64-bit address space");
        var payload = await RequireBridge().RequestAsync(
            WireCommand.ReadMemoryEx,
            new WireWriter().U64(address).U32((uint)length).U32((uint)method).Build(),
            TimeSpan.FromSeconds(20),
            cancellationToken).ConfigureAwait(false);
        var reader = new WireReader(payload); var resultAddress = reader.U64(); var bytesRead = reader.U32();
        if (resultAddress != address || bytesRead > length) throw new WireProtocolException("Bridge returned an invalid memory range");
        var data = reader.Bytes((int)bytesRead); reader.Done(); return new MemoryReadResult(address, bytesRead, data);
    }

    public async Task<AddressInfo> QueryAddressAsync(ulong address, CancellationToken cancellationToken = default)
    {
        RequireSelectedProcess(); var payload = await RequireBridge().RequestAsync(WireCommand.QueryAddress, new WireWriter().U64(address).Build(), cancellationToken: cancellationToken).ConfigureAwait(false);
        var reader = new WireReader(payload); var result = new AddressInfo(reader.U64(), reader.U32() != 0, reader.U64(), reader.U64(), reader.U64()); reader.Done();
        if (result.Address != address) throw new WireProtocolException("Bridge returned address metadata for a different address");
        return result;
    }

    public async Task<BreakpointRecord> SetBreakpointAsync(ulong address, BreakpointType type, uint length, bool allThreads, CancellationToken cancellationToken = default)
    {
        RequireSelectedProcess();
        if (length is not (1 or 2 or 4 or 8)) throw new ArgumentOutOfRangeException(nameof(length), "Hardware breakpoint length must be 1, 2, 4, or 8 bytes");
        var payload = await RequireBridge().RequestAsync(WireCommand.SetBreakpoint,
            new WireWriter().U64(address).U32((uint)type).U32(length).U32(allThreads ? 1u : 0u).Build(), TimeSpan.FromSeconds(20), cancellationToken).ConfigureAwait(false);
        var reader = new WireReader(payload); var result = ReadBreakpoint(reader); reader.Done(); return result;
    }

    public async Task ClearBreakpointAsync(uint id, CancellationToken cancellationToken = default)
    {
        RequireSelectedProcess(); if (id == 0) throw new ArgumentOutOfRangeException(nameof(id));
        await RequireBridge().RequestAsync(WireCommand.ClearBreakpoint, new WireWriter().U32(id).Build(), cancellationToken: cancellationToken).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<BreakpointRecord>> ListBreakpointsAsync(CancellationToken cancellationToken = default)
    {
        RequireSelectedProcess(); var payload = await RequireBridge().RequestAsync(WireCommand.ListBreakpoints, cancellationToken: cancellationToken).ConfigureAwait(false);
        var reader = new WireReader(payload); var count = BoundedCount(reader.U32(), 64, "breakpoint");
        var result = new List<BreakpointRecord>(count);
        for (var index = 0; index < count; index++) result.Add(ReadBreakpoint(reader));
        reader.Done(); return result;
    }

    public async Task ResumeBreakpointAsync(
        uint logicalId,
        int tid,
        BreakpointResumeAction action,
        CancellationToken cancellationToken = default)
    {
        RequireSelectedProcess();
        if (logicalId == 0) throw new ArgumentOutOfRangeException(nameof(logicalId));
        ValidatePid(tid);
        await RequireBridge().RequestAsync(
            WireCommand.ResumeBreakpoint,
            new WireWriter().U32(logicalId).I32(tid).U32((uint)action).Build(),
            TimeSpan.FromSeconds(8),
            cancellationToken).ConfigureAwait(false);
    }

    public async Task<EarlyAttachRule> AddWatchAsync(
        EarlyAttachWatchType type,
        uint uid,
        uint timeoutMs,
        string pattern,
        bool allowExternalDebuggerHandoff = false,
        CancellationToken cancellationToken = default)
    {
        if (timeoutMs is < 1_000 or > 300_000) throw new ArgumentOutOfRangeException(nameof(timeoutMs));
        if (string.IsNullOrWhiteSpace(pattern)) throw new ArgumentException("监听内容不能为空", nameof(pattern));
        var payload = await RequireBridge().RequestAsync(
            WireCommand.AddWatch,
            new WireWriter()
                .U32((uint)type)
                .U32(uid)
                .U32(timeoutMs)
                .U32(allowExternalDebuggerHandoff
                    ? (uint)EarlyAttachWatchFlags.AllowExternalDebuggerHandoff
                    : (uint)EarlyAttachWatchFlags.None)
                .String(pattern.Trim())
                .Build(),
            cancellationToken: cancellationToken).ConfigureAwait(false);
        var reader = new WireReader(payload);
        var result = ReadWatch(reader);
        reader.Done();
        return result;
    }

    public async Task ClearWatchAsync(uint id, CancellationToken cancellationToken = default)
    {
        if (id == 0) throw new ArgumentOutOfRangeException(nameof(id));
        await RequireBridge().RequestAsync(
            WireCommand.ClearWatch,
            new WireWriter().U32(id).Build(),
            cancellationToken: cancellationToken).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<EarlyAttachRule>> ListWatchesAsync(CancellationToken cancellationToken = default)
    {
        var payload = await RequireBridge().RequestAsync(WireCommand.ListWatches, cancellationToken: cancellationToken).ConfigureAwait(false);
        var reader = new WireReader(payload);
        var count = BoundedCount(reader.U32(), 32, "startup watch");
        var result = new List<EarlyAttachRule>(count);
        for (var index = 0; index < count; index++) result.Add(ReadWatch(reader));
        reader.Done();
        return result;
    }

    private static BridgeInfo ParseBridgeInfo(byte[] payload)
    {
        var reader = new WireReader(payload);
        var result = new BridgeInfo(reader.U32(), reader.U32(), reader.U32(), reader.U32(), reader.U32(), reader.U32(), reader.String(), reader.String());
        reader.Done(); return result;
    }

    private static ProcessSummary ReadProcessSummary(WireReader reader) => new(
        reader.I32(), reader.I32(), reader.I32(), reader.U32(), reader.U64(), reader.U64(), reader.String(), reader.String(), reader.String());

    private static ProcessMetadata ReadProcessMetadata(WireReader reader)
    {
        var summary = ReadProcessSummary(reader);
        var result = new ProcessMetadata(summary.Pid, summary.Tgid, summary.ParentPid, summary.Uid, summary.RssBytes,
            summary.StartTimeTicks, summary.State, summary.Name, summary.CommandLine, reader.U32(), reader.U64(), reader.U64(),
            reader.U64(), reader.U64(), reader.U64(), reader.U64(), reader.U64(), reader.U64(), reader.U64(), reader.String(), reader.String());
        reader.Done(); return result;
    }

    private static BreakpointRecord ReadBreakpoint(WireReader reader)
    {
        var id = reader.U32(); var address = reader.U64(); var type = ReadBreakpointType(reader.U32()); var length = reader.U32();
        var allThreads = reader.U32() != 0; var count = BoundedCount(reader.U32(), 64, "breakpoint thread");
        var tids = new List<int>(count); for (var index = 0; index < count; index++) tids.Add(reader.I32());
        return new BreakpointRecord(id, address, type, length, allThreads, tids);
    }

    private static EarlyAttachRule ReadWatch(WireReader reader) => new(
        reader.U32(),
        reader.U32() switch
        {
            1 => EarlyAttachWatchType.NativeExec,
            2 => EarlyAttachWatchType.ProcessName,
            3 => EarlyAttachWatchType.Library,
            var type => throw new WireProtocolException($"Unknown startup watch type {type}"),
        },
        reader.U32(),
        reader.U32(),
        (reader.U32() & (uint)EarlyAttachWatchFlags.AllowExternalDebuggerHandoff) != 0,
        reader.U32() != 0, reader.I32(), reader.I32(), reader.String());

    private static BreakpointType ReadBreakpointType(uint type) => type switch
    {
        1 => BreakpointType.Execute, 2 => BreakpointType.Write, 3 => BreakpointType.ReadWrite,
        _ => throw new WireProtocolException($"Unknown breakpoint type {type}"),
    };

    private void OnBridgeEvent(WireFrame frame)
    {
        if (frame.Command == WireCommand.WatchExpired)
        {
            try
            {
                var expiredReader = new WireReader(frame.Payload);
                var logicalId = expiredReader.U32();
                var sequence = expiredReader.U64();
                expiredReader.Done();
                _lastEventSequence = sequence;
                WatchExpired?.Invoke(logicalId);
            }
            catch { }
            return;
        }
        if (frame.Command != WireCommand.BreakpointHit) return;
        try
        {
            var reader = new WireReader(frame.Payload); var logicalId = reader.U32(); var sequence = reader.U64();
            var timestampNs = reader.U64();
            var address = reader.U64();
            var pc = reader.U64();
            var sp = reader.U64();
            var pid = reader.I32();
            var tid = reader.I32();
            var type = ReadBreakpointType(reader.U32());
            var eventFlags = (BreakpointEventFlags)reader.U32();
            var registers = ReadOptionalRegisters(reader);
            var ruleHandle = reader.U32();
            var stopReason = (EarlyStopReason)reader.U32();
            var processStartTime = reader.U64();
            var hit = new BreakpointHit(logicalId, sequence, timestampNs, address, pc, sp,
                pid, tid, type, eventFlags,
                _lastEventSequence is not null && sequence != _lastEventSequence + 1,
                registers.General, registers.Extended, ruleHandle, stopReason, processStartTime);
            reader.Done(); _lastEventSequence = sequence; BreakpointHit?.Invoke(hit);
        }
        catch { }
    }

    private static (IReadOnlyList<RegisterValue> General, IReadOnlyList<RegisterValue> Extended) ReadOptionalRegisters(WireReader reader)
    {
        if (reader.Remaining == 0) return ([], []);
        if (reader.Remaining < 8) throw new WireProtocolException("Truncated breakpoint register snapshot");

        var flags = reader.U32();
        var count = BoundedCount(reader.U32(), 128, "register");
        var general = new List<RegisterValue>(Math.Min(count, 32));
        var captureGeneral = (flags & 0x1u) != 0;
        for (var index = 0; index < count; index++)
        {
            var value = reader.U64();
            if (captureGeneral && index < 31)
                general.Add(new RegisterValue("通用", $"X{index}", Formatters.Hex(value), "pt_regs"));
        }

        if (reader.Remaining >= 8)
            general.Add(new RegisterValue("通用", "PSTATE", Formatters.Hex(reader.U64()), "processor state"));

        var extended = new List<RegisterValue>
        {
            new("浮点", "V0-V31/FPSR/FPCR", "未捕获", "需要后端在安全上下文保存 fpsimd"),
            new("系统", "EL0/线程系统寄存器", "未捕获", "需要后端显式读取并扩展事件协议"),
        };
        return (general, extended);
    }

    private void OnBridgeClosed(BridgeClient bridge, BridgeDeployment deployment, Exception? error)
    {
        if (!ReferenceEquals(_bridge, bridge) || !ReferenceEquals(_deployment, deployment)) return;
        _bridge = null; _deployment = null; _connectedDevice = null; _selectedProcess = null; _lastEventSequence = null;
        _ = Task.Run(async () => { await _lifecycle.WaitAsync(); try { await BridgeDeploymentService.CleanupAsync(_adb, deployment); } catch { } finally { _lifecycle.Release(); } });
        ConnectionLost?.Invoke(error?.Message ?? "Android bridge closed the connection");
    }

    private async Task<BridgeClient> ConnectWithRetryAsync(int port, CancellationToken cancellationToken)
    {
        Exception? last = null;
        for (var attempt = 0; attempt < 25; attempt++)
        {
            var client = new BridgeClient();
            try { await client.ConnectAsync(port, TimeSpan.FromSeconds(2), cancellationToken); return client; }
            catch (Exception error) { last = error; await client.DisposeAsync(); await Task.Delay(120, cancellationToken); }
        }
        throw last ?? new IOException("Android debug bridge did not start");
    }

    private BridgeClient RequireBridge() => _bridge is not null && _connectedDevice is not null ? _bridge : throw new InvalidOperationException("Connect an Android device first");
    private ProcessMetadata RequireSelectedProcess() => _selectedProcess ?? throw new InvalidOperationException("Open a process first");
    private static int BoundedCount(uint value, uint maximum, string label) => value <= maximum ? checked((int)value) : throw new WireProtocolException($"Bridge returned too many {label} records");
    private static void ValidatePid(int pid) { if (pid < 1) throw new ArgumentOutOfRangeException(nameof(pid)); }

    public async ValueTask DisposeAsync() { await DisconnectAsync(); _lifecycle.Dispose(); }
}

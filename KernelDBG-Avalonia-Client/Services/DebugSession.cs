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
    private readonly object _targetLock = new();
    private readonly CancellationTokenSource _heartbeatLifetime = new();
    private readonly Task _heartbeatTask;
    private BridgeClient? _bridge;
    private BridgeDeployment? _deployment;
    private AdbDevice? _connectedDevice;
    private ProcessMetadata? _selectedProcess;
    private long _targetGeneration;
    private ulong? _lastEventSequence;

    public ConnectionDiagnostic? LastConnectionDiagnostic { get; private set; }

    public event Action<BreakpointHit>? BreakpointHit;
    public event Action<uint>? WatchExpired;
    public event Action<LifecycleEvent>? LifecycleEvent;
    public event Action<string>? ConnectionLost;
    public event Action<ProcessMetadata, string>? TargetProcessLost;

    private DebugSession(AdbClient adb, string bridgeBinary)
    {
        _adb = adb;
        _bridgeBinary = bridgeBinary;
        _heartbeatTask = MonitorTargetProcessAsync(_heartbeatLifetime.Token);
    }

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
                ClearSelectedProcess();
                LastConnectionDiagnostic = null;
                _lastEventSequence = null; adopted = true;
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
        _bridge = null; _deployment = null; _connectedDevice = null; ClearSelectedProcess(); _lastEventSequence = null;
        if (bridge is not null) await bridge.DisposeAsync();
        if (deployment is not null) await BridgeDeploymentService.CleanupAsync(_adb, deployment);
    }

    public async Task<TargetLaunchResult> LaunchRootTargetAsync(string executable, IReadOnlyList<string> arguments, CancellationToken cancellationToken = default)
    {
        var deployment = _deployment ?? throw new InvalidOperationException("No Android device is connected");
        return await _adb.LaunchRootTargetAsync(deployment.Serial, executable, arguments, cancellationToken).ConfigureAwait(false);
    }

    public async Task<TargetLaunchResult> LaunchRootTargetAsync(string executable, IReadOnlyList<string> arguments,
        string? workingDirectory, IReadOnlyDictionary<string, string>? environment, bool useSetsid, bool useNohup,
        bool cleanupExisting, string? stdoutPath, string? stderrPath, CancellationToken cancellationToken = default)
    {
        var deployment = _deployment ?? throw new InvalidOperationException("No Android device is connected");
        return await _adb.LaunchRootTargetAsync(deployment.Serial, executable, arguments, workingDirectory, environment,
            useSetsid, useNohup, cleanupExisting, stdoutPath, stderrPath, cancellationToken).ConfigureAwait(false);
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
        SetSelectedProcess(result);
        return result;
    }

    public async Task<ProcessMetadata> GetProcessMetadataAsync(CancellationToken cancellationToken = default)
    {
        var (expected, generation) = RequireSelectedProcessSnapshot();
        byte[] payload;
        try
        {
            payload = await RequireBridge().RequestAsync(WireCommand.QueryProcess, cancellationToken: cancellationToken).ConfigureAwait(false);
        }
        catch (BridgeResponseException error) when (IsMissingTargetStatus(error.Status))
        {
            LoseSelectedProcess(expected, generation, "目标进程已经退出或 PID 已被复用");
            throw new InvalidOperationException($"目标进程 PID {expected.Pid} 已经退出或 PID 已被复用", error);
        }
        var result = ReadProcessMetadata(new WireReader(payload));
        if (result.Pid != expected.Pid || result.StartTimeTicks != expected.StartTimeTicks)
        {
            LoseSelectedProcess(expected, generation, "目标进程身份已经改变");
            throw new WireProtocolException("Bridge changed the selected process identity");
        }
        if (IsTerminalProcessState(result.State))
        {
            LoseSelectedProcess(expected, generation, $"目标进程已进入终止状态 {result.State}");
            throw new InvalidOperationException($"目标进程 PID {expected.Pid} 已进入终止状态 {result.State}");
        }
        UpdateSelectedProcess(result, generation);
        return result;
    }

    public async Task<IReadOnlyList<ThreadInfo>> ListThreadsAsync(CancellationToken cancellationToken = default)
    {
        RequireSelectedProcess(); var payload = await RequireBridge().RequestAsync(WireCommand.ListThreads, cancellationToken: cancellationToken).ConfigureAwait(false);
        var reader = new WireReader(payload); var count = BoundedCount(reader.U32(), 100_000, "thread");
        var result = new List<ThreadInfo>(count);
        for (var index = 0; index < count; index++) result.Add(new ThreadInfo(reader.I32(), reader.U64(), reader.String(), reader.String()));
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

    public async Task WriteMemoryAsync(
        ulong address,
        ReadOnlyMemory<byte> data,
        CancellationToken cancellationToken = default)
    {
        RequireSelectedProcess();
        if (data.Length is < 1 or > MaximumMemoryReadLength)
            throw new ArgumentOutOfRangeException(nameof(data));
        if (address > ulong.MaxValue - (ulong)(data.Length - 1))
            throw new ArgumentOutOfRangeException(nameof(address));
        var writer = new WireWriter().U64(address).U32((uint)data.Length);
        writer.Bytes(data.Span);
        var payload = await RequireBridge().RequestAsync(
            WireCommand.WriteMemory,
            writer.Build(),
            TimeSpan.FromSeconds(20),
            cancellationToken).ConfigureAwait(false);
        var reader = new WireReader(payload);
        var written = reader.U32();
        reader.Done();
        if (written != data.Length)
            throw new IOException($"Only {written} of {data.Length} bytes were written");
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

    public async Task<BreakpointRecord> SetThreadBreakpointAsync(
        int tid,
        ulong expectedStartTimeTicks,
        ulong address,
        CancellationToken cancellationToken = default)
    {
        RequireSelectedProcess();
        ValidatePid(tid);
        var payload = await RequireBridge().RequestAsync(
            WireCommand.SetThreadBreakpoint,
            new WireWriter().U32(checked((uint)tid)).U64(expectedStartTimeTicks).U64(address).Build(),
            TimeSpan.FromSeconds(20),
            cancellationToken).ConfigureAwait(false);
        var reader = new WireReader(payload);
        var result = ReadBreakpoint(reader);
        reader.Done();
        return result;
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

    public async Task StartTraceSessionAsync(TraceSessionConfig config, CancellationToken cancellationToken = default)
    {
        RequireSelectedProcess();
        if (config.MaxEvents is < 1 or > 100_000) throw new ArgumentOutOfRangeException(nameof(config), "max_events must be 1..100000");
        if (config.MaxDurationMs is < 1 or > 3_600_000) throw new ArgumentOutOfRangeException(nameof(config), "max_duration_ms must be 1..3600000");
        if (config.Memory.Count > 32) throw new ArgumentOutOfRangeException(nameof(config), "at most 32 memory captures are allowed");
        var writer = new WireWriter()
            .U32(config.MaxEvents).U32(config.MaxDurationMs)
            .U32(config.AutoContinue ? 1u : 0u).U32(config.StopOnProcessExit ? 1u : 0u)
            .U32((uint)config.Tids.Count);
        foreach (var tid in config.Tids) writer.I32(tid);
        writer.U32((uint)config.BreakpointIds.Count);
        foreach (var id in config.BreakpointIds) writer.U32(id);
        writer.U32((uint)config.Memory.Count);
        foreach (var capture in config.Memory)
            writer.U32((uint)capture.Kind).U64(capture.Address).U32(capture.RegIndex)
                  .U64(unchecked((ulong)capture.Offset)).U32(capture.Before).U32(capture.After).U32(capture.Length);
        writer.String(config.OutputPath ?? "");
        await RequireBridge().RequestAsync(WireCommand.StartTraceSession, writer.Build(), TimeSpan.FromSeconds(20), cancellationToken).ConfigureAwait(false);
    }

    public async Task<TraceSessionStatus> TraceSessionStatusAsync(CancellationToken cancellationToken = default)
    {
        var payload = await RequireBridge().RequestAsync(WireCommand.TraceSessionStatus, cancellationToken: cancellationToken).ConfigureAwait(false);
        var reader = new WireReader(payload);
        var result = new TraceSessionStatus(reader.U32() != 0, reader.U32() != 0, checked((int)reader.U32()),
            reader.U32() != 0, reader.U64(), reader.U64(), reader.String(), reader.U64());
        reader.Done(); return result;
    }

    public async Task<TraceEventPage> TraceSessionEventsAsync(bool unconsumed, int limit, CancellationToken cancellationToken = default)
    {
        if (limit is < 1 or > 10_000) throw new ArgumentOutOfRangeException(nameof(limit));
        var payload = await RequireBridge().RequestAsync(WireCommand.TraceSessionEvents,
            new WireWriter().U32(unconsumed ? 1u : 0u).U32((uint)limit).Build(),
            TimeSpan.FromSeconds(30), cancellationToken).ConfigureAwait(false);
        var reader = new WireReader(payload);
        var total = checked((int)reader.U32());
        var returned = checked((int)reader.U32());
        var nextCursor = checked((int)reader.U32());
        var events = new List<TraceEvent>(returned);
        for (var i = 0; i < returned; i++) events.Add(ReadTraceEvent(reader));
        reader.Done();
        return new TraceEventPage(total, nextCursor, events);
    }

    public async Task StopTraceSessionAsync(CancellationToken cancellationToken = default)
        => await RequireBridge().RequestAsync(WireCommand.TraceSessionStop, cancellationToken: cancellationToken).ConfigureAwait(false);

    private static TraceEvent ReadTraceEvent(WireReader reader)
    {
        var sequence = reader.U64();
        var timestamp = reader.U64();
        var pid = reader.I32();
        var tid = reader.I32();
        var processStart = reader.U64();
        var breakpointId = reader.U32();
        var address = reader.U64();
        var pc = reader.U64();
        var sp = reader.U64();
        var stopReason = reader.U32();
        var gap = reader.U32() != 0;
        var regCount = BoundedCount(reader.U32(), 64, "trace register");
        var registers = new ulong[regCount];
        for (var i = 0; i < regCount; i++) registers[i] = reader.U64();
        var pstate = reader.U64();
        var tpidrEl0 = reader.U64();
        var snapshotCount = BoundedCount(reader.U32(), 64, "trace snapshot");
        var snapshots = new List<TraceSnapshot>(snapshotCount);
        for (var i = 0; i < snapshotCount; i++)
        {
            var snapshotAddress = reader.U64();
            var vmaStart = reader.U64();
            var vmaEnd = reader.U64();
            var requested = reader.U32();
            var bytesRead = reader.U32();
            var status = reader.I32();
            var permissions = reader.String();
            var path = reader.String();
            var dataLength = BoundedCount(reader.U32(), 1024 * 1024, "trace snapshot data");
            snapshots.Add(new TraceSnapshot(snapshotAddress, vmaStart, vmaEnd, requested, bytesRead, status, permissions, path, reader.Bytes(dataLength)));
        }
        return new TraceEvent(sequence, timestamp, pid, tid, processStart, breakpointId, address, pc, sp, stopReason, gap, registers, pstate, tpidrEl0, snapshots);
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

    public async Task ResumeStoppedWithRegistersAsync(
        uint logicalId,
        int tid,
        BreakpointResumeAction action,
        IReadOnlyList<ulong> registers,
        ulong pc,
        ulong sp,
        ulong pstate,
        CancellationToken cancellationToken = default)
    {
        RequireSelectedProcess();
        if (logicalId == 0) throw new ArgumentOutOfRangeException(nameof(logicalId));
        ValidatePid(tid);
        if (registers.Count != 31)
            throw new ArgumentException("Exactly 31 ARM64 general registers are required", nameof(registers));

        var writer = new WireWriter()
            .U32(logicalId)
            .I32(tid)
            .U32((uint)action)
            .U64((1UL << 31) - 1)
            .U32(3)
            .U32(1);
        for (var index = 0; index < 31; index++) writer.U64(registers[index]);
        writer.U64(pc).U64(sp).U64(pstate);
        await RequireBridge().RequestAsync(
            WireCommand.ResumeStoppedWithRegs,
            writer.Build(),
            TimeSpan.FromSeconds(20),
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

    /// <summary>
    /// Inject a shared library into the selected process.
    /// The kernel opens the .so with root credentials (bypassing DAC + SELinux),
    /// copies it into an anonymous shmem file, and installs the fd in the target.
    /// The bridge then builds an ARM64 trampoline, maps it RWX, parks a thread
    /// via hardware breakpoint, and hijacks its PC to execute the trampoline,
    /// which calls __loader_dlopen_from_fd → constructor → resumes.
    ///
    /// Returns injection metadata.  The caller must wait for the BreakpointHit
    /// event with the returned handle, then call ResumeWithRegsAsync to redirect
    /// execution to the trampoline entry point.
    /// </summary>
    public async Task<LibraryInjectionResult> InjectLibraryAsync(
        string soPath, ulong knownPc = 0, CancellationToken cancellationToken = default)
    {
        RequireSelectedProcess();
        if (string.IsNullOrWhiteSpace(soPath))
            throw new ArgumentException("Dynamic library path cannot be empty", nameof(soPath));

        var payload = await RequireBridge().RequestAsync(
            WireCommand.InjectLibrary,
            new WireWriter().String(soPath.Trim()).U64(knownPc).Build(),
            TimeSpan.FromSeconds(30),
            cancellationToken).ConfigureAwait(false);

        var r = new WireReader(payload);
        var result = new LibraryInjectionResult(
            TrampolineVa:  r.U64(),
            DlopenVa:      r.U64(),
            BpHandle:      r.U32(),
            InjectFd:      r.U32(),
            LinkerBase:    r.U64(),
            FromFd:        r.U32() != 0,
            TrampolineEntry: r.U64(),
            LogicalId:     r.U32());
        r.Done();
        return result;
    }

    /// <summary>Resume a stopped breakpoint and overwrite PC to the trampoline entry.</summary>
    public async Task ResumeWithRegsAsync(
        uint handle, ulong newPc, CancellationToken cancellationToken = default)
    {
        var w = new WireWriter()
            .U32(handle)
            .U32(1)     // AKDBG_RESUME_CONTINUE
            .U64(0)     // reg_mask: no GP regs overwritten
            .U32(1)     // pc_mask: bit0 = overwrite PC
            .U32(0);    // pstate_mask: preserve PSTATE
        // regs[31] all zero
        for (var i = 0; i < 31; i++) w.U64(0);
        w.U64(newPc);   // new PC
        w.U64(0);       // sp unchanged
        w.U64(0);       // pstate unchanged

        await RequireBridge().RequestAsync(
            WireCommand.ResumeWithRegs,
            w.Build(),
            TimeSpan.FromSeconds(10),
            cancellationToken).ConfigureAwait(false);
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
        if (frame.Command == WireCommand.LifecycleEvent)
        {
            try
            {
                var reader = new WireReader(frame.Payload);
                var sequence = reader.U64();
                var timestampNs = reader.U64();
                var pid = reader.I32();
                var tid = reader.I32();
                var reason = (LifecycleReason)reader.U32();
                var processStart = reader.U64();
                reader.Done();
                _lastEventSequence = sequence;
                LifecycleEvent?.Invoke(new LifecycleEvent(sequence, timestampNs, pid, tid, reason, processStart));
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

        var extended = new List<RegisterValue>();

        // TPIDR_EL0 is read by the kernel and shipped since ABI v9. When a
        // mismatched older bridge omits it, report unavailable per-item.
        if ((flags & 0x2u) != 0 && reader.Remaining >= 8)
            extended.Add(new RegisterValue("系统", "TPIDR_EL0", Formatters.Hex(reader.U64()), "task_user_tls"));
        else
            extended.Add(new RegisterValue("系统", "TPIDR_EL0", "未捕获", "内核/桥接未提供 TPIDR_EL0"));

        extended.Add(new RegisterValue("系统", "TPIDRRO_EL0", "未捕获", "内核不维护用户 TPIDRRO_EL0"));
        extended.Add(new RegisterValue("浮点", "V0-V31/FPSR/FPCR", "未捕获", "需要后端在安全上下文保存 fpsimd"));

        return (general, extended);
    }

    private void OnBridgeClosed(BridgeClient bridge, BridgeDeployment deployment, Exception? error)
    {
        if (!ReferenceEquals(_bridge, bridge) || !ReferenceEquals(_deployment, deployment)) return;
        _bridge = null; _deployment = null; _connectedDevice = null; ClearSelectedProcess(); _lastEventSequence = null;
        var message = error?.Message ?? "Android bridge closed the connection";
        ConnectionLost?.Invoke(message);
        _ = Task.Run(async () =>
        {
            var logTail = await _adb.ReadRootFileAsync(deployment.Serial, deployment.RemoteLog).ConfigureAwait(false);
            LastConnectionDiagnostic = new ConnectionDiagnostic(DateTimeOffset.UtcNow, "runtime_bridge_closed", message,
                error?.GetType().FullName, string.IsNullOrWhiteSpace(logTail) ? null : logTail[^Math.Min(logTail.Length, 16 * 1024)..], true);
            await _lifecycle.WaitAsync().ConfigureAwait(false);
            try { await BridgeDeploymentService.CleanupAsync(_adb, deployment).ConfigureAwait(false); }
            catch { }
            finally { _lifecycle.Release(); }
        });
    }

    private async Task MonitorTargetProcessAsync(CancellationToken cancellationToken)
    {
        try
        {
            using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(750));
            while (await timer.WaitForNextTickAsync(cancellationToken).ConfigureAwait(false))
            {
                var bridge = _bridge;
                var snapshot = GetSelectedProcessSnapshot();
                if (bridge is null || snapshot.Process is null) continue;
                try
                {
                    var payload = await bridge.TryRequestIfIdleAsync(
                        WireCommand.QueryProcess, timeout: TimeSpan.FromSeconds(5), cancellationToken: cancellationToken).ConfigureAwait(false);
                    if (payload is null) continue;
                    var result = ReadProcessMetadata(new WireReader(payload));
                    if (result.Pid != snapshot.Process.Pid || result.StartTimeTicks != snapshot.Process.StartTimeTicks)
                    {
                        LoseSelectedProcess(snapshot.Process, snapshot.Generation, "目标进程身份已经改变");
                        continue;
                    }
                    if (IsTerminalProcessState(result.State))
                    {
                        LoseSelectedProcess(snapshot.Process, snapshot.Generation, $"目标进程已进入终止状态 {result.State}");
                        continue;
                    }
                    UpdateSelectedProcess(result, snapshot.Generation);
                }
                catch (BridgeResponseException error) when (IsMissingTargetStatus(error.Status))
                {
                    LoseSelectedProcess(snapshot.Process, snapshot.Generation, "目标进程已经退出或 PID 已被复用");
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { break; }
                catch
                {
                    // Transport failures are reported by OnBridgeClosed. A transient heartbeat
                    // failure must not discard a live target without a definitive identity result.
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { }
    }

    private (ProcessMetadata? Process, long Generation) GetSelectedProcessSnapshot()
    {
        lock (_targetLock) return (_selectedProcess, _targetGeneration);
    }

    private (ProcessMetadata Process, long Generation) RequireSelectedProcessSnapshot()
    {
        lock (_targetLock)
            return (_selectedProcess ?? throw new InvalidOperationException("Open a process first"), _targetGeneration);
    }

    private void SetSelectedProcess(ProcessMetadata process)
    {
        lock (_targetLock)
        {
            _selectedProcess = process;
            _targetGeneration++;
        }
    }

    private void UpdateSelectedProcess(ProcessMetadata process, long generation)
    {
        lock (_targetLock)
        {
            if (_targetGeneration == generation && _selectedProcess is { } current &&
                current.Pid == process.Pid && current.StartTimeTicks == process.StartTimeTicks)
                _selectedProcess = process;
        }
    }

    private void ClearSelectedProcess()
    {
        lock (_targetLock)
        {
            _selectedProcess = null;
            _targetGeneration++;
        }
    }

    private void LoseSelectedProcess(ProcessMetadata expected, long generation, string reason)
    {
        var lost = false;
        lock (_targetLock)
        {
            if (_targetGeneration == generation && _selectedProcess is { } current &&
                current.Pid == expected.Pid && current.StartTimeTicks == expected.StartTimeTicks)
            {
                _selectedProcess = null;
                _targetGeneration++;
                _lastEventSequence = null;
                lost = true;
            }
        }
        if (lost) TargetProcessLost?.Invoke(expected, reason);
    }

    private static bool IsMissingTargetStatus(int status) => status is -3 or -116;
    private static bool IsTerminalProcessState(string state) =>
        state.Equals("Z", StringComparison.OrdinalIgnoreCase) ||
        state.Equals("X", StringComparison.OrdinalIgnoreCase) ||
        state.StartsWith("zombie", StringComparison.OrdinalIgnoreCase) ||
        state.StartsWith("dead", StringComparison.OrdinalIgnoreCase);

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
    private ProcessMetadata RequireSelectedProcess() => RequireSelectedProcessSnapshot().Process;
    private static int BoundedCount(uint value, uint maximum, string label) => value <= maximum ? checked((int)value) : throw new WireProtocolException($"Bridge returned too many {label} records");
    private static void ValidatePid(int pid) { if (pid < 1) throw new ArgumentOutOfRangeException(nameof(pid)); }

    public async ValueTask DisposeAsync()
    {
        _heartbeatLifetime.Cancel();
        try { await _heartbeatTask.ConfigureAwait(false); } catch { }
        await DisconnectAsync();
        _heartbeatLifetime.Dispose();
        _lifecycle.Dispose();
    }
}

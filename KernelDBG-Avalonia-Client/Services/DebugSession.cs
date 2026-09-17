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
                if (info.ProtocolVersion >= 11 && info.KernelAbi >= 11)
                {
                    var caps = new WireReader(await bridge.RequestAsync(WireCommand.BreakpointCapacity, cancellationToken: cancellationToken));
                    var execute = caps.U32(); var watchpoint = caps.U32(); var budget = caps.U32(); caps.Done();
                    info = info with { ExecuteHardwareSlots = execute == 0 ? null : execute,
                        WatchpointHardwareSlots = watchpoint == 0 ? null : watchpoint, PerfHandleBudget = budget };
                }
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

    public async Task<BreakpointRecord> SetBreakpointAsync(ulong address, BreakpointType type, uint length,
        BreakpointThreadScope threadScope, CancellationToken cancellationToken = default)
    {
        RequireSelectedProcess();
        if (threadScope > BreakpointThreadScope.AllCurrentAndFuture || length is not (1 or 2 or 4 or 8))
            throw new ArgumentOutOfRangeException(nameof(threadScope));
        if (threadScope == BreakpointThreadScope.AllCurrentAndFuture && RequireBridge().ProtocolVersion < 10)
            throw new NotSupportedException("Future thread breakpoints require wire 10");
        var payload = await RequireBridge().RequestAsync(WireCommand.SetBreakpoint,
            new WireWriter().U64(address).U32((uint)type).U32(length).U32((uint)threadScope).Build(), TimeSpan.FromSeconds(20), cancellationToken).ConfigureAwait(false);
        var reader = new WireReader(payload); var result = ReadBreakpoint(reader); reader.Done(); return result;
    }

    public async Task<IReadOnlyList<BreakpointThreadCoverage>> BreakpointCoverageAsync(CancellationToken cancellationToken = default)
    {
        var payload = await RequireBridge().RequestAsync(WireCommand.BreakpointCoverage, cancellationToken: cancellationToken).ConfigureAwait(false);
        var reader = new WireReader(payload); var count = BoundedCount(reader.U32(), 64, "breakpoint coverage");
        var result = new List<BreakpointThreadCoverage>(count);
        for (var i = 0; i < count; i++)
        {
            var id = reader.U32(); var scope = (BreakpointThreadScope)reader.U32();
            var tids = BoundedCount(reader.U32(), 4096, "thread coverage"); var threads = new Dictionary<int, ulong>();
            for (var j = 0; j < tids; j++) threads.Add(reader.I32(), reader.U64());
            var errors = BoundedCount(reader.U32(), 4096, "thread failure"); var failures = new Dictionary<int, int>();
            for (var j = 0; j < errors; j++) failures.Add(reader.I32(), reader.I32());
            result.Add(new BreakpointThreadCoverage(id, scope, threads, failures));
        }
        reader.Done(); return result;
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
        ValidateTraceCaptureBudget(config.Memory);
        foreach (var binding in config.BreakpointCaptures ?? []) ValidateTraceCaptureBudget(binding.Memory);
        var writer = new WireWriter()
            .U32(config.MaxEvents).U32(config.MaxDurationMs)
            .U32(config.AutoContinue ? 1u : 0u).U32(config.StopOnProcessExit ? 1u : 0u)
            .U32((uint)config.Tids.Count);
        foreach (var tid in config.Tids) writer.I32(tid);
        writer.U32((uint)config.BreakpointIds.Count);
        foreach (var id in config.BreakpointIds) writer.U32(id);
        writer.U32((uint)config.Memory.Count);
        var modern = RequireBridge().ProtocolVersion >= 10;
        foreach (var capture in config.Memory) WriteCapture(writer, capture, modern);
        writer.String(config.OutputPath ?? "");
        if (modern)
        {
            if (config.RetentionPolicy is not ("memory" or "stream" or "hybrid"))
                throw new ArgumentException("retention_policy must be memory, stream, or hybrid");
            if (config.RegisterIndices?.Any(index => index > 30) == true)
                throw new ArgumentException("register index must be 0..30");
            var mask = config.Registers ? config.RegisterIndices is null ? 0x7fffffffu :
                config.RegisterIndices.Aggregate(0u, (value, index) => value | (1u << (int)index)) : 0;
            writer.U32(mask).U32(config.MapsOnStart ? 1u : 0u).String(config.RetentionPolicy)
                .U64(config.MemoryQuotaBytes).U32(config.RecentEventLimit);
            writer.U32((uint)(config.BreakpointCaptures?.Count ?? 0));
            foreach (var binding in config.BreakpointCaptures ?? [])
            {
                writer.U32(binding.BreakpointId).U32(binding.Registers ? binding.RegisterMask : 0).U32((uint)binding.Memory.Count);
                foreach (var capture in binding.Memory) WriteCapture(writer, capture, true);
            }
            if (config.Consistency is not ("thread_only" or "thread_group_best_effort") || config.ConsistencyTimeoutMs is < 10 or > 2000)
                throw new ArgumentException("Invalid snapshot consistency mode or timeout (10..2000 ms)");
            writer.U32(config.CaptureSimd ? 1u : 0u).String(config.Consistency).U32(config.ConsistencyTimeoutMs);
        }
        else if (config.Consistency != "thread_only" || config.CaptureSimd || !config.Registers || config.RegisterIndices is not null || config.RetentionPolicy != "memory" || config.BreakpointCaptures?.Count > 0)
            throw new NotSupportedException("Capture profiles and retention policies require wire 10");
        await RequireBridge().RequestAsync(WireCommand.StartTraceSession, writer.Build(), TimeSpan.FromSeconds(20), cancellationToken).ConfigureAwait(false);
    }

    internal static void ValidateTraceCaptureBudget(IReadOnlyList<TraceMemoryCapture> memory)
    {
        if (memory.Count > 32) throw new ArgumentException("at most 32 memory captures are allowed");
        var total = memory.Aggregate(0UL, (sum, capture) => sum +
            (capture.Length != 0 ? capture.Length : (ulong)capture.Before + capture.After) + (ulong)(capture.PointerOffsets?.Count ?? 0) * 8);
        if (total > 4UL * 1024 * 1024) throw new ArgumentException("capture profile exceeds the 4 MiB read budget");
    }

    public async Task<TraceMapsPage> TraceSessionMapsAsync(int cursor, int limit, CancellationToken cancellationToken = default)
    {
        if (cursor < 0) throw new ArgumentOutOfRangeException(nameof(cursor));
        if (limit is < 1 or > 64) throw new ArgumentOutOfRangeException(nameof(limit));
        if (RequireBridge().ProtocolVersion < 10) throw new NotSupportedException("Trace maps history requires wire 10");
        var payload = await RequireBridge().RequestAsync(WireCommand.TraceSessionMaps,
            new WireWriter().U32((uint)cursor).U32((uint)limit).Build(), TimeSpan.FromSeconds(30), cancellationToken).ConfigureAwait(false);
        return ParseTraceMapsPage(payload);
    }

    internal static TraceMapsPage ParseTraceMapsPage(byte[] payload)
    {
        var reader = new WireReader(payload);
        var total = BoundedCount(reader.U32(), 1024, "trace maps total");
        var returned = BoundedCount(reader.U32(), 64, "trace maps page");
        var next = BoundedCount(reader.U32(), 1024, "trace maps next cursor");
        var start = BoundedCount(reader.U32(), 1024, "trace maps start cursor");
        if (next > total || next < start || returned != next - start) throw new WireProtocolException("Invalid trace maps pagination bounds");
        var revisions = new List<TraceMapsRevision>(returned);
        ulong previous = 0;
        for (var i = 0; i < returned; i++)
        {
            var revision = reader.U64();
            if (revision == 0 || revision <= previous) throw new WireProtocolException("Invalid maps revision sequence");
            previous = revision;
            var count = BoundedCount(reader.U32(), 1_000_000, "trace memory region");
            var regions = new List<MemoryRegion>(count);
            for (var j = 0; j < count; j++)
            {
                var region = new MemoryRegion(reader.U64(), reader.U64(), reader.U64(), reader.U64(), reader.String(), reader.String(), reader.String());
                if (region.End <= region.Start) throw new WireProtocolException("Invalid retained VMA range");
                regions.Add(region);
            }
            revisions.Add(new TraceMapsRevision(revision, regions));
        }
        reader.Done(); return new TraceMapsPage(total, next, revisions, start);
    }

    private static void WriteCapture(WireWriter writer, TraceMemoryCapture capture, bool modern)
    {
        if (capture.Kind > TraceCaptureKind.TpidrEl0 || capture.RegIndex > 30 ||
            (ulong)capture.Before + capture.After > MaximumMemoryReadLength || capture.Length > MaximumMemoryReadLength ||
            capture.PointerOffsets?.Count > 4)
            throw new ArgumentException("Invalid capture address, length, or pointer chain (maximum depth 4)");
        if (!modern && (capture.Kind == TraceCaptureKind.TpidrEl0 || capture.PointerOffsets?.Count > 0))
            throw new NotSupportedException("TLS and pointer-chain capture require wire 10");
        writer.U32((uint)capture.Kind).U64(capture.Address).U32(capture.RegIndex)
            .U64(unchecked((ulong)capture.Offset)).U32(capture.Before).U32(capture.After).U32(capture.Length);
        if (modern)
        {
            writer.U32((uint)(capture.PointerOffsets?.Count ?? 0));
            foreach (var offset in capture.PointerOffsets ?? []) writer.U64(unchecked((ulong)offset));
        }
    }

    public async Task<TraceSessionStatus> TraceSessionStatusAsync(CancellationToken cancellationToken = default)
    {
        var payload = await RequireBridge().RequestAsync(WireCommand.TraceSessionStatus, cancellationToken: cancellationToken).ConfigureAwait(false);
        return ParseTraceStatus(payload);
    }

    internal static TraceSessionStatus ParseTraceStatus(byte[] payload)
    {
        var reader = new WireReader(payload);
        var result = new TraceSessionStatus(reader.U32() != 0, reader.U32() != 0, BoundedCount(reader.U32(), 100_000, "trace event"),
            reader.U32() != 0, reader.U64(), reader.U64(), reader.String(), reader.U64());
        if (reader.Remaining != 0)
            result = result with { DroppedEventsStart = reader.U64(), DroppedEventsEnd = reader.U64(),
                BridgeDroppedEvents = reader.U64(), WriterFailed = reader.U32() != 0, ReaderLatencyNs = reader.U64(),
                CaptureLatencyNs = reader.U64(), ResumeLatencyNs = reader.U64(), QueueHighWatermark = reader.U32(),
                MemoryBytes = reader.U64(), DiskBytes = reader.U64(), RetentionPolicy = reader.String(), StatsAvailable = reader.U32() != 0 };
        else result = result with { StatsAvailable = false }; // v9 exposes a global counter, not a session baseline.
        reader.Done(); return result;
    }

    public Task<TraceEventPage> TraceSessionEventsAsync(bool unconsumed, int limit, CancellationToken cancellationToken = default)
        => TraceSessionEventsAsync(0, false, limit, cancellationToken);

    public async Task<TraceEventPage> TraceSessionEventsAsync(int cursor, bool consume, int limit, CancellationToken cancellationToken = default)
    {
        if (cursor < 0) throw new ArgumentOutOfRangeException(nameof(cursor));
        if (limit is < 1 or > 10_000) throw new ArgumentOutOfRangeException(nameof(limit));
        var modern = RequireBridge().ProtocolVersion >= 10;
        if (!modern && consume) throw new NotSupportedException("Explicit consumption requires wire 10");
        var requestLimit = modern ? limit : checked(cursor + limit);
        if (requestLimit > 10_000) throw new NotSupportedException("Upgrade the bridge to wire 10 to paginate beyond 10000 events");
        var writer = new WireWriter().U32(0).U32((uint)requestLimit);
        if (modern) writer.U32((uint)cursor).U32(consume ? 1u : 0u);
        var payload = await RequireBridge().RequestAsync(WireCommand.TraceSessionEvents, writer.Build(),
            TimeSpan.FromSeconds(30), cancellationToken).ConfigureAwait(false);
        var page = ParseTracePage(payload, modern);
        return modern ? page : new TraceEventPage(page.Total, page.NextCursor, page.Events.Skip(cursor).Take(limit).ToArray(), cursor);
    }

    internal static TraceEventPage ParseTracePage(byte[] payload, bool modern)
    {
        var reader = new WireReader(payload);
        var total = BoundedCount(reader.U32(), 100_000, "trace total");
        var returned = BoundedCount(reader.U32(), 10_000, "trace page");
        var nextCursor = BoundedCount(reader.U32(), 100_000, "trace cursor");
        var startCursor = modern ? BoundedCount(reader.U32(), 100_000, "trace start cursor") : 0;
        if (nextCursor > total || nextCursor < startCursor || returned != nextCursor - startCursor)
            throw new WireProtocolException("Invalid trace pagination bounds");
        var events = new List<TraceEvent>(returned);
        for (var i = 0; i < returned; i++) events.Add(ReadTraceEvent(reader, modern));
        reader.Done();
        return new TraceEventPage(total, nextCursor, events, startCursor);
    }

    public async Task StopTraceSessionAsync(CancellationToken cancellationToken = default)
        => await RequireBridge().RequestAsync(WireCommand.TraceSessionStop, cancellationToken: cancellationToken).ConfigureAwait(false);

    private static TraceEvent ReadTraceEvent(WireReader reader, bool modern)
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
        var regMask = modern ? reader.U32() : 0x7fffffffu;
        var mapsRevision = modern ? reader.U64() : 0;
        var threadStartTime = modern ? reader.U64() : 0;
        var regCount = BoundedCount(reader.U32(), 31, "trace register");
        var registers = new ulong[31];
        var expectedCount = modern ? System.Numerics.BitOperations.PopCount(regMask & 0x7fffffffu) : regCount;
        if (regCount != expectedCount || (regMask & 0x80000000u) != 0) throw new WireProtocolException("Invalid register mask/count");
        for (var i = 0; i < 31; i++)
            if (modern ? (regMask & (1u << i)) != 0 : i < regCount) registers[i] = reader.U64();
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
            var snapshotRevision = modern ? reader.U64() : mapsRevision;
            var dataLength = BoundedCount(reader.U32(), 1024 * 1024, "trace snapshot data");
            if (bytesRead != dataLength || bytesRead > requested || requested > MaximumMemoryReadLength)
                throw new WireProtocolException("Invalid snapshot byte counts");
            snapshots.Add(new TraceSnapshot(snapshotAddress, vmaStart, vmaEnd, requested, bytesRead, status, permissions, path, reader.Bytes(dataLength), snapshotRevision));
        }
        SimdSnapshot? simd = null;
        if (modern && reader.U32() != 0)
        {
            var status = reader.I32();
            var bytes = BoundedCount(reader.U32(), 512, "SIMD register byte");
            if ((status == 0 && bytes != 512) || (status != 0 && bytes != 0))
                throw new WireProtocolException("Invalid SIMD snapshot size/status");
            simd = new SimdSnapshot(reader.Bytes(bytes), reader.U32(), reader.U32(), status);
        }
        var consistency = modern ? reader.String() : "thread_only";
        var consistencyReason = modern ? reader.String() : "";
        if (consistency is not ("thread_only" or "thread_group_best_effort" or "unknown")) throw new WireProtocolException("Invalid snapshot consistency value");
        snapshots = snapshots.Select(snapshot => snapshot with { Consistency = consistency, ConsistencyReason = consistencyReason }).ToList();
        return new TraceEvent(sequence, timestamp, pid, tid, processStart, breakpointId, address, pc, sp, stopReason, gap, registers, pstate, tpidrEl0, snapshots, mapsRevision, regMask, threadStartTime, simd, consistency, consistencyReason);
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

    public async Task<EarlyAttachRule> AddScopedModuleWatchAsync(int pid, ulong startTime, string module, uint timeoutMs, CancellationToken cancellationToken)
    {
        var bridge = RequireBridge();
        if (bridge.ProtocolVersion < 11) throw new NotSupportedException("Scoped module watches require Wire 11");
        var payload = new WireWriter().U32((uint)EarlyAttachWatchType.Library).U32(uint.MaxValue)
            .U32(timeoutMs).U32(0).String(module).I32(pid).U64(startTime).Build();
        var reader = new WireReader(await bridge.RequestAsync(WireCommand.AddScopedWatch, payload, cancellationToken: cancellationToken));
        var watch = ReadWatch(reader); reader.Done(); return watch;
    }

    public async Task ClearWatchAsync(uint id, CancellationToken cancellationToken = default)
    {
        if (id == 0) throw new ArgumentOutOfRangeException(nameof(id));
        await RequireBridge().RequestAsync(
            WireCommand.ClearWatch,
            new WireWriter().U32(id).Build(),
            cancellationToken: cancellationToken).ConfigureAwait(false);
    }

    public async Task<bool> ClearWatchStatusAsync(uint id, CancellationToken cancellationToken)
    {
        var reader = new WireReader(await RequireBridge().RequestAsync(WireCommand.ClearWatchStatus,
            new WireWriter().U32(id).Build(), cancellationToken: cancellationToken));
        var matched = reader.U32() != 0; reader.Done(); return matched;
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

    public async Task<ulong> GetUserEntryAsync(CancellationToken cancellationToken)
    {
        var bridge = RequireBridge();
        if (bridge.ProtocolVersion < 11) throw new NotSupportedException("user_entry requires Wire 11");
        var reader = new WireReader(await bridge.RequestAsync(WireCommand.UserEntry, cancellationToken: cancellationToken));
        var entry = reader.U64(); reader.Done(); return entry;
    }

    private static BridgeInfo ParseBridgeInfo(byte[] payload)
    {
        var reader = new WireReader(payload);
        var result = new BridgeInfo(reader.U32(), reader.U32(), reader.U32(), reader.U32(), reader.U32(), reader.U32(), reader.String(), reader.String());
        reader.Done();
        if (result.ProtocolVersion is not (WireProtocol.Version or 10 or WireProtocol.PreviousVersion))
            throw new WireProtocolException($"Unsupported bridge protocol {result.ProtocolVersion}");
        if (result.KernelAbi is not (9 or 10 or 11)) throw new WireProtocolException($"Unsupported kernel ABI {result.KernelAbi}; expected 9, 10 or 11");
        if (result.MaxRead == 0 || result.MaxRead > MaximumMemoryReadLength || result.PerfHandleBudget == 0 || result.EventCapacity == 0)
            throw new WireProtocolException("Bridge returned invalid capabilities");
        return result;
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

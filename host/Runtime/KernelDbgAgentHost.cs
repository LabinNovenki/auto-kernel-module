using System.Collections.Concurrent;
using KernelDBG.Infrastructure.Protocol;
using KernelDBG.Infrastructure.Adb;
using KernelDBG.Models;
using KernelDBG.Services;
using Microsoft.Extensions.Logging;

namespace KernelDBG.Cli.Runtime;

public sealed partial class KernelDbgAgentHost : IAsyncDisposable
{
    private const int MaximumBufferedEvents = 2048;
    private readonly ILogger<KernelDbgAgentHost> _logger;
    private readonly SemaphoreSlim _stateGate = new(1, 1);
    private int _exclusiveOperation;
    private readonly AsyncLocal<ExclusiveLease?> _operationLease = new();
    private readonly object _eventLock = new();
    private readonly List<BreakpointHit> _events = [];
    private readonly Dictionary<(uint LogicalId, int Tid), BreakpointHit> _stopped = [];
    private readonly HashSet<uint> _activeBreakpointIds = [];
    private readonly List<LifecycleEvent> _lifecycleEvents = [];
    private TaskCompletionSource<bool> _eventChanged = NewEventSignal();
    private readonly ConcurrentDictionary<string, MemorySearchSnapshot> _searches = new();
    private DebugSession? _session;
    private TemporaryAsset? _packagedBridge;
    private ConnectionInfo? _connection;
    private ProcessMetadata? _process;
    private Exception? _connectionError;
    private KernelDbgTraceJob? _traceJob;
    private string? _targetLossReason;
    private DateTimeOffset? _targetLossTime;
    private int _disposed;

    public KernelDbgAgentHost(ILogger<KernelDbgAgentHost> logger) => _logger = logger;

    public ConnectionInfo? Connection => _connection;
    public ProcessMetadata? Process => _process;
    internal DebugSession Session => _session ?? throw new InvalidOperationException("KernelDBG session is not initialized; call initialize first");
    public bool TraceRunning => _traceJob is { IsTerminal: false };

    public async Task<object> InitializeAsync(string? bridgeBinary, CancellationToken cancellationToken)
    {
        ThrowIfDisposed();
        await _stateGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_session is not null) return StatusObject();
            var path = string.IsNullOrWhiteSpace(bridgeBinary) ? ResolvePackagedBridge() : Path.GetFullPath(bridgeBinary);
            if (!File.Exists(path)) throw new FileNotFoundException("Android bridge binary was not found", path);
            _session = await DebugSession.CreateAsync(path, cancellationToken).ConfigureAwait(false);
            _session.BreakpointHit += OnBreakpointHit;
            _session.WatchExpired += OnWatchExpired;
            _session.LifecycleEvent += OnLifecycleEvent;
            _session.ConnectionLost += OnConnectionLost;
            _session.TargetProcessLost += OnTargetProcessLost;
            _connectionError = null;
            _logger.LogInformation("KernelDBG session initialized with bridge {Bridge}", path);
            return StatusObject();
        }
        finally { _stateGate.Release(); }
    }

    private string ResolvePackagedBridge()
        => (_packagedBridge ??= PackagedAssets.Extract("akdbg-bridge")
            ?? throw new FileNotFoundException("Android bridge is missing. Run make publish, or pass bridge_binary to initialize.")).Path;

    public object StatusObject(bool includeConnection = false, IEnumerable<string>? registerNames = null)
    {
        object[] stopped;
        lock (_eventLock) stopped = _stopped.Values.OrderBy(hit => hit.Sequence).Select(hit => ProjectHit(hit, registerNames)).ToArray();
        return new
        {
            state = _session is null ? "uninitialized"
                : _connectionError is not null ? "faulted"
                : TraceRunning ? "trace_running"
                : _process is not null ? "process_open"
                : _connection is not null ? "connected"
                : "adb_ready",
            alive = _process is not null,
            connection = includeConnection && _connection is not null ? ProjectConnection(_connection) : null,
            process = _process is null ? null : ProjectProcess(_process),
            stopped_threads = stopped,
            buffered_events = EventCount,
            active_trace = _traceJob?.Snapshot(),
            connection_error = _connectionError?.Message,
            connection_diagnostic = _session?.LastConnectionDiagnostic is { } diagnostic ? new
            {
                occurred_at = diagnostic.OccurredAt.ToString("O"), diagnostic.Stage, diagnostic.Message,
                exception_type = diagnostic.ExceptionType, bridge_log_tail = diagnostic.BridgeLogTail,
                stops_invalidated = diagnostic.StopsInvalidated,
            } : null,
            target_lost = _targetLossReason is null ? null : new
            {
                reason = _targetLossReason,
                detected_at = _targetLossTime?.ToString("O"),
            },
            memory_searches = _searches.Keys.Order().ToArray(),
        };
    }

    public async Task<IReadOnlyList<AdbDevice>> ListDevicesAsync(CancellationToken cancellationToken)
        => await (_session is { } session
            ? session.ListDevicesAsync(cancellationToken)
            : ListAdbDevicesAsync(cancellationToken)).ConfigureAwait(false);

    internal static async Task<IReadOnlyList<AdbDevice>> ListAdbDevicesAsync(CancellationToken cancellationToken)
        => await (await AdbClient.CreateAsync(cancellationToken)).ListDevicesAsync(cancellationToken).ConfigureAwait(false);

    internal async Task<T> RunModuleMutationAsync<T>(Func<Task<T>> operation, CancellationToken token)
    {
        await _stateGate.WaitAsync(token).ConfigureAwait(false);
        try
        {
            using var lease = EnterExclusiveOperation("kernel module operation");
            if (_connection is not null) throw new InvalidOperationException("Run device-disconnect before changing loaded modules.");
            return await operation().ConfigureAwait(false);
        }
        finally { _stateGate.Release(); }
    }

    public async Task<object> ConnectAsync(string serial, CancellationToken cancellationToken)
    {
        await EnsureInitializedAsync(cancellationToken).ConfigureAwait(false);
        await _stateGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            using var operation = EnterExclusiveOperation("device connect");
            ClearProcessState();
            _connection = null;
            _connectionError = null;
            _connection = await Session.ConnectAsync(serial, cancellationToken).ConfigureAwait(false);
            return ProjectConnection(_connection);
        }
        finally { _stateGate.Release(); }
    }

    public async Task<object> DisconnectAsync(CancellationToken cancellationToken)
    {
        await EnsureInitializedAsync(cancellationToken).ConfigureAwait(false);
        await CancelDebugJobForShutdownAsync().ConfigureAwait(false);
        await _stateGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_traceJob is { IsTerminal: false })
            {
                _traceJob.Cancel();
                if (!await _traceJob.WaitQuietlyAsync(TimeSpan.FromSeconds(10)).ConfigureAwait(false))
                {
                    await Session.DisconnectAsync().ConfigureAwait(false);
                    await _traceJob.WaitQuietlyAsync(TimeSpan.FromSeconds(10)).ConfigureAwait(false);
                }
            }
            await Session.DisconnectAsync().ConfigureAwait(false);
            _connection = null;
            _connectionError = null;
            ClearProcessState();
            return StatusObject();
        }
        finally { _stateGate.Release(); }
    }

    public async Task<IReadOnlyList<ProcessSummary>> ListProcessesAsync(bool appOnly, string? query, CancellationToken cancellationToken)
    {
        EnsureConnected();
        var processes = await Session.ListProcessesAsync(appOnly, cancellationToken).ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(query)) return processes;
        return processes.Where(process => $"{process.Pid} {process.Uid} {process.Name} {process.CommandLine}"
            .Contains(query.Trim(), StringComparison.OrdinalIgnoreCase)).ToArray();
    }

    public async Task<ProcessMetadata> OpenProcessAsync(int pid, ulong? startTimeTicks, CancellationToken cancellationToken)
    {
        EnsureConnected();
        await _stateGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            using var operation = EnterExclusiveOperation("process open");
            lock (_eventLock)
            {
                var foreignStop = _stopped.Values.FirstOrDefault(hit => hit.Pid != pid);
                if (foreignStop is not null)
                    throw new InvalidOperationException($"Cannot switch to PID {pid} while PID {foreignStop.Pid} / TID {foreignStop.Tid} is stopped; continue or disconnect first");
            }
            var expected = startTimeTicks;
            if (expected is null)
            {
                var process = (await Session.ListProcessesAsync(false, cancellationToken).ConfigureAwait(false))
                    .SingleOrDefault(value => value.Pid == pid)
                    ?? throw new InvalidOperationException($"PID {pid} does not exist");
                expected = process.StartTimeTicks;
            }
            var opened = await Session.OpenProcessAsync(pid, expected.Value, cancellationToken).ConfigureAwait(false);
            lock (_eventLock)
            {
                _process = opened;
                _targetLossReason = null;
                _targetLossTime = null;
                _events.RemoveAll(hit => !hit.IsStopped || hit.Pid != pid);
                _activeBreakpointIds.Clear();
            }
            _searches.Clear();
            return opened;
        }
        finally { _stateGate.Release(); }
    }

    public async Task<object> QueryProcessAsync(CancellationToken cancellationToken)
    {
        EnsureProcessOpen();
        var process = await Session.GetProcessMetadataAsync(cancellationToken).ConfigureAwait(false);
        lock (_eventLock)
            if (_process is { } current && current.Pid == process.Pid && current.StartTimeTicks == process.StartTimeTicks)
                _process = process;
        return new
        {
            process.Pid, process.Tgid, process.ParentPid, process.Uid,
            rss_bytes = process.RssBytes.ToString(),
            start_time_ticks = process.StartTimeTicks.ToString(),
            process.State, process.Name, process.CommandLine, process.ThreadCount,
            mm_cookie = process.MmCookie.ToString(),
            pgd_physical = DebugJson.Hex(process.PgdPhysical),
            start_code = DebugJson.Hex(process.StartCode), end_code = DebugJson.Hex(process.EndCode),
            start_data = DebugJson.Hex(process.StartData), end_data = DebugJson.Hex(process.EndData),
            start_brk = DebugJson.Hex(process.StartBrk), brk = DebugJson.Hex(process.Brk),
            start_stack = DebugJson.Hex(process.StartStack),
            process.Executable, process.SecurityContext,
        };
    }

    public Task<IReadOnlyList<ThreadInfo>> ListThreadsAsync(CancellationToken cancellationToken)
    {
        EnsureProcessOpen();
        return Session.ListThreadsAsync(cancellationToken);
    }

    public Task<IReadOnlyList<MemoryRegion>> ListRegionsAsync(CancellationToken cancellationToken)
    {
        EnsureProcessOpen();
        return Session.ListMemoryRegionsAsync(cancellationToken);
    }

    private int EventCount { get { lock (_eventLock) return _events.Count; } }

    private async Task EnsureInitializedAsync(CancellationToken cancellationToken)
    {
        if (_session is null) await InitializeAsync(null, cancellationToken).ConfigureAwait(false);
    }

    private void EnsureConnected()
    {
        ThrowIfDisposed();
        EnsureDebugJobAccess();
        if (_connectionError is not null) throw new InvalidOperationException($"KernelDBG connection was lost: {_connectionError.Message}");
        if (_session is null || _connection is null) throw new InvalidOperationException("No Android device is connected; call device-connect first");
    }

    private void EnsureProcessOpen()
    {
        EnsureConnected();
        if (_process is null) throw new InvalidOperationException("No process is open; call process-open first");
    }

    private void EnsureNoActiveTrace()
    {
        EnsureDebugJobAccess();
        if (_traceJob is { IsTerminal: false }) throw new InvalidOperationException("This operation is unavailable while a Trace job owns execution control");
    }

    private IDisposable EnterExclusiveOperation(string operation)
    {
        EnsureDebugJobAccess();
        if (_operationLease.Value is { Active: true }) return new NestedOperation();
        if (Interlocked.CompareExchange(ref _exclusiveOperation, 1, 0) != 0)
            throw new InvalidOperationException($"Cannot start {operation}: another target-mutating operation is active");
        if (_traceJob is { IsTerminal: false })
        {
            Volatile.Write(ref _exclusiveOperation, 0);
            throw new InvalidOperationException($"Cannot start {operation}: Trace owns execution control");
        }
        return _operationLease.Value = new ExclusiveLease(this);
    }

    private sealed class NestedOperation : IDisposable { public void Dispose() { } }

    private sealed class ExclusiveLease(KernelDbgAgentHost owner) : IDisposable
    {
        private KernelDbgAgentHost? _owner = owner;
        public bool Active => _owner is not null;
        public void Dispose()
        {
            var value = Interlocked.Exchange(ref _owner, null);
            if (value is not null) Volatile.Write(ref value._exclusiveOperation, 0);
        }
    }

    private void OnBreakpointHit(BreakpointHit hit)
        => BufferBreakpointEvent(hit);

    internal void BufferBreakpointEvent(BreakpointHit hit)
    {
        lock (_eventLock)
        {
            if (hit.IsStopped && _vmReleasedTraceBreakpoints.Contains(hit.LogicalId)) return;
            if (hit.IsStopped) _stopped[(hit.LogicalId, hit.Tid)] = hit;
            if (hit.IsAutoResumed || hit.IsExternalDebuggerHandoff)
            {
                _stopped.Remove((hit.LogicalId, hit.Tid));
                _events.RemoveAll(buffered => buffered.IsStopped &&
                    buffered.LogicalId == hit.LogicalId && buffered.Tid == hit.Tid &&
                    buffered.Sequence <= hit.Sequence);
            }
            _events.Add(hit);
            if (_events.Count > MaximumBufferedEvents) _events.RemoveRange(0, _events.Count - MaximumBufferedEvents);
        }
        SignalEventChanged();
    }

    private void OnWatchExpired(uint id)
    {
        _logger.LogInformation("KernelDBG startup watch {WatchId} expired", id);
        SignalEventChanged();
    }

    private void OnLifecycleEvent(LifecycleEvent lifecycle)
    {
        lock (_eventLock)
        {
            _lifecycleEvents.Add(lifecycle);
            if (_lifecycleEvents.Count > MaximumBufferedEvents)
                _lifecycleEvents.RemoveRange(0, _lifecycleEvents.Count - MaximumBufferedEvents);
        }
        _logger.LogInformation("KernelDBG lifecycle {Reason}: PID {Pid} / TID {Tid}", lifecycle.ReasonText, lifecycle.Pid, lifecycle.Tid);
        SignalEventChanged();
    }

    public IReadOnlyList<object> GetLifecycleEvents()
    {
        lock (_eventLock)
            return _lifecycleEvents.Select(evt => (object)new
            {
                sequence = evt.Sequence.ToString(),
                timestamp_ns = evt.TimestampNs.ToString(),
                evt.Pid,
                evt.Tid,
                reason = evt.Reason.ToString(),
                reason_text = evt.ReasonText,
                process_start_time_ticks = evt.ProcessStartTimeTicks.ToString(),
            }).ToArray();
    }

    private void OnConnectionLost(string message)
    {
        _activeDebugJob?.RecordDisconnectedStops(GetStops([]));
        _connectionError = new IOException(message);
        _activeDebugJob?.Cancellation.Cancel();
        _connection = null;
        _process = null;
        _traceJob?.Cancel();
        _searches.Clear();
        lock (_eventLock)
        {
            _events.Clear();
            _stopped.Clear();
            _activeBreakpointIds.Clear();
            _lifecycleEvents.Clear();
        }
        _targetLossReason = "调试桥连接已断开；目标执行状态未知，已使本地停止事件失效";
        _targetLossTime = DateTimeOffset.UtcNow;
        _logger.LogError("KernelDBG connection lost: {Message}", message);
        SignalEventChanged();
    }

    private void OnTargetProcessLost(ProcessMetadata process, string reason)
    {
        // A selected process can disappear while the next job is still acquiring its target.
        // Cancellation belongs to the job's bound PID/start-time, not whichever job is active now.
        _activeDebugJob?.RecordTargetLoss(process.Pid, process.StartTimeTicks, $"PID {process.Pid} ({process.Name}): {reason}");
        lock (_eventLock)
        {
            var current = _process;
            if (current is null || current.Pid != process.Pid || current.StartTimeTicks != process.StartTimeTicks) return;
            _process = null;
            _traceJob?.Cancel();
            _searches.Clear();
            bool BelongsToLostTarget(BreakpointHit hit) => hit.Pid == process.Pid &&
                (hit.ProcessStartTimeTicks == 0 || hit.ProcessStartTimeTicks == process.StartTimeTicks);
            _events.RemoveAll(hit => BelongsToLostTarget(hit));
            foreach (var key in _stopped.Where(item => BelongsToLostTarget(item.Value)).Select(item => item.Key).ToArray())
                _stopped.Remove(key);
            _activeBreakpointIds.Clear();
            _targetLossReason = $"PID {process.Pid} ({process.Name}): {reason}";
            _targetLossTime = DateTimeOffset.Now;
        }
        _logger.LogInformation("KernelDBG target process lost: {Reason}", _targetLossReason);
        SignalEventChanged();
    }

    private static TaskCompletionSource<bool> NewEventSignal()
        => new(TaskCreationOptions.RunContinuationsAsynchronously);

    private void SignalEventChanged()
    {
        TaskCompletionSource<bool> previous;
        lock (_eventLock)
        {
            previous = _eventChanged;
            _eventChanged = NewEventSignal();
        }
        previous.TrySetResult(true);
    }

    private void ClearProcessState()
    {
        _process = null;
        _targetLossReason = null;
        _targetLossTime = null;
        _searches.Clear();
        lock (_eventLock)
        {
            _events.Clear();
            _stopped.Clear();
            _activeBreakpointIds.Clear();
            _vmReleasedTraceBreakpoints.Clear();
            _lifecycleEvents.Clear();
        }
    }

    private void ThrowIfDisposed()
    {
        if (Volatile.Read(ref _disposed) != 0 && (_activeDebugJob is null || _debugJobOwner.Value != _activeDebugJob.Id))
            throw new ObjectDisposedException(nameof(KernelDbgAgentHost));
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        await CancelDebugJobForShutdownAsync().ConfigureAwait(false);
        if (_traceJob is { IsTerminal: false })
        {
            _traceJob.Cancel();
            if (!await _traceJob.WaitQuietlyAsync(TimeSpan.FromSeconds(10)).ConfigureAwait(false) && _session is not null)
            {
                await _session.DisconnectAsync().ConfigureAwait(false);
                await _traceJob.WaitQuietlyAsync(TimeSpan.FromSeconds(10)).ConfigureAwait(false);
            }
        }
        if (_session is not null)
        {
            _session.BreakpointHit -= OnBreakpointHit;
            _session.WatchExpired -= OnWatchExpired;
            _session.LifecycleEvent -= OnLifecycleEvent;
            _session.ConnectionLost -= OnConnectionLost;
            _session.TargetProcessLost -= OnTargetProcessLost;
            await _session.DisposeAsync().ConfigureAwait(false);
        }
        _packagedBridge?.Dispose();
        _stateGate.Dispose();
        SignalEventChanged();
    }
}

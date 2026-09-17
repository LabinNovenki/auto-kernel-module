using System.Text.Json;
using KernelDBG.Avalonia.Client.Infrastructure.Protocol;
using KernelDBG.Avalonia.Client.Models;

namespace KernelDBG.Mcp.Server.Runtime;

public sealed partial class KernelDbgAgentHost
{
    private string? _vmTraceSessionId;
    private TraceRunContext? _vmTraceRun;
    private KernelDbgTraceCapture? _vmTraceCapture;
    private IReadOnlyList<MemoryRegion> _vmTraceModules = [];
    private IReadOnlyDictionary<ulong, IReadOnlyList<MemoryRegion>> _vmMapsHistory = new Dictionary<ulong, IReadOnlyList<MemoryRegion>>();
    private bool _vmMapsHistoryUnavailable;
    private readonly Dictionary<uint, KernelDbgBreakpointSpec> _vmOwnedBreakpoints = [];
    private readonly Dictionary<uint, string> _vmTraceRoles = [];
    private readonly HashSet<uint> _vmOwnedWatches = [];
    private readonly Dictionary<string, BreakpointHit> _vmCleanupPendingStops = [];
    private readonly HashSet<uint> _vmReleasedTraceBreakpoints = [];
    private uint[] _vmNativeTraceBreakpoints = [];
    private bool _vmNativeTraceStopped = true;
    private KernelDbgTraceCleanupResult? _vmLastCleanup;
    private readonly SemaphoreSlim _vmCleanupGate = new(1, 1);
    private string? _vmClientWriteError;
    private int _vmLastStatusEventCount;

    public async Task<object> LaunchProfileAsync(KernelDbgLaunchProfile profile, TimeSpan timeout, CancellationToken cancellationToken)
    {
        EnsureConnected();
        using var operation = EnterExclusiveOperation("launch profile");
        if (profile.PauseAt is not ("exec" or "user_entry")) throw new ArgumentException("pauseAt must be exec or user_entry");
        if (profile.PauseAt == "user_entry" && (!profile.StartupStop || !profile.OpenProcess))
            throw new ArgumentException("user_entry requires startupStop=true and openProcess=true");
        if (string.IsNullOrWhiteSpace(profile.Executable)) throw new ArgumentException("executable is required", nameof(profile));
        EarlyAttachRule? watch = null;
        if (profile.StartupStop)
        {
            watch = await AddWatchAsync(EarlyAttachWatchType.NativeExec, profile.Uid, (uint)Math.Clamp((int)timeout.TotalSeconds, 1, 300),
                Path.GetFileName(profile.Executable), false, cancellationToken).ConfigureAwait(false);
            lock (_eventLock) _vmOwnedWatches.Add(watch.Id);
        }
        try
        {
            var launch = await Session.LaunchRootTargetAsync(profile.Executable, profile.Arguments ?? [], profile.WorkingDirectory,
                profile.Environment, profile.UseSetsid, profile.UseNohup, profile.CleanupExisting, profile.StdoutPath, profile.StderrPath, cancellationToken).ConfigureAwait(false);
            if (watch is null)
                return new { launch_profile = profile, launcher_pid = launch.LauncherPid, launch.Stdout, launch.Stderr, process_open = false };
            var stopped = await WaitForStartupStopAsync(watch.Id, profile.OpenProcess, timeout, ["x0", "x1", "pstate"], cancellationToken, launch.LauncherPid).ConfigureAwait(false);
            if (profile.PauseAt == "user_entry")
            {
                BreakpointHit execStop;
                lock (_eventLock) execStop = _stopped.Values.Single(hit => hit.LogicalId == watch.Id);
                stopped = await AdvanceToUserEntryAsync(execStop, timeout, cancellationToken).ConfigureAwait(false);
            }
            return new { launch_profile = profile, watch_id = watch.Id, launcher_pid = launch.LauncherPid, launch.Stdout, launch.Stderr, stopped };
        }
        catch
        {
            await CleanupVmTraceResourcesAsync(CancellationToken.None).ConfigureAwait(false);
            throw;
        }
    }

    public async Task<object> SetBreakpointBatchAsync(IReadOnlyList<KernelDbgBreakpointSpec> specs, CancellationToken cancellationToken)
    {
        EnsureProcessOpen();
        using var operationLease = EnterExclusiveOperation("batch breakpoint install");
        if (specs.Count is < 1 or > BreakpointLimits.BatchRequestSize) throw new ArgumentOutOfRangeException(nameof(specs), "breakpoints must contain 1..64 items (batch request size, independent of CPU slots)");
        var regions = await Session.ListMemoryRegionsAsync(cancellationToken).ConfigureAwait(false);
        var maximum = Connection!.Bridge.PerfHandleBudget;
        var result = new List<object>();
        foreach (var spec in specs)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                var runtime = ResolveBreakpointAddress(spec, regions, out var moduleBase, out var staticAddress);
                if (spec.CaptureProfile is not null) ResolveCaptureProfile(new(Profile: spec.CaptureProfile));
                var scope = spec.ThreadScope switch
                {
                    null => spec.AllThreads ? BreakpointThreadScope.AllCurrent : BreakpointThreadScope.Exact,
                    "exact" => BreakpointThreadScope.Exact,
                    "all_current" => BreakpointThreadScope.AllCurrent,
                    "all_current_and_future" => BreakpointThreadScope.AllCurrentAndFuture,
                    _ => throw new ArgumentException("thread_scope must be exact, all_current or all_current_and_future"),
                };
                if (spec.Tid is not null && scope != BreakpointThreadScope.Exact)
                    throw new ArgumentException("tid requires thread_scope=exact");
                BreakpointRecord record;
                if (scope == BreakpointThreadScope.AllCurrentAndFuture)
                {
                    using var operation = EnterExclusiveOperation("future thread breakpoint install");
                    record = await Session.SetBreakpointAsync(runtime, ParseBreakpointType(spec.Type), spec.Length, scope, CancellationToken.None).ConfigureAwait(false);
                    TrackActiveBreakpoint(record.Id);
                }
                else record = await SetBreakpointAsync(runtime, ParseBreakpointType(spec.Type), spec.Length,
                    scope == BreakpointThreadScope.AllCurrent, spec.Tid,
                    spec.ThreadStartTimeTicks is null ? null : McpJson.Address(spec.ThreadStartTimeTicks, "thread_start_time_ticks"), cancellationToken).ConfigureAwait(false);
                lock (_eventLock)
                {
                    _vmOwnedBreakpoints[record.Id] = spec;
                    if (!_vmNativeTraceStopped && spec.Role is not null) _vmTraceRoles[record.Id] = spec.Role;
                }
                result.Add(new { installed = true, index = result.Count, status = 0, errno = 0, breakpoint_id = record.Id, logical_id = record.Id, runtime_address = McpJson.Hex(runtime),
                    static_address = McpJson.Hex(staticAddress), module_base = moduleBase is null ? null : McpJson.Hex(moduleBase.Value),
                    type = record.Type.ToString(), length = record.Length, all_threads = record.AllThreads,
                    perf_handle_count = record.ThreadIds.Count, capture_profile = spec.CaptureProfile, role = spec.Role,
                    thread_scope = scope switch { BreakpointThreadScope.Exact => "exact", BreakpointThreadScope.AllCurrent => "all_current", _ => "all_current_and_future" } });
            }
            catch (OperationCanceledException) { throw; }
            catch (Exception error)
            {
                var status = error is BridgeResponseException response ? response.Status : error is ArgumentException or FormatException or OverflowException ? -22 : -5;
                result.Add(new { installed = false, index = result.Count, status, errno = -status,
                    error_code = status == -28 ? "ENOSPC" : status == -22 ? "EINVAL" : status == -3 ? "ESRCH" : status == -116 ? "ESTALE" : "INSTALL_FAILED",
                    error = error.Message, address = spec?.Address, address_mode = spec?.AddressMode, module = spec?.Module });
            }
        }
        var breakpoints = await Session.ListBreakpointsAsync(cancellationToken).ConfigureAwait(false);
        return new { results = result, breakpoint_resources = new {
            hardware_slots_known = Connection.Bridge.ExecuteHardwareSlots is not null && Connection.Bridge.WatchpointHardwareSlots is not null,
            execute_hardware_slots = Connection.Bridge.ExecuteHardwareSlots,
            watchpoint_hardware_slots = Connection.Bridge.WatchpointHardwareSlots,
            hardware_slots_scope = "per_cpu; perf enforces per_thread allocation; other perf users also consume slots",
            batch_request_limit = BreakpointLimits.BatchRequestSize, logical_breakpoint_limit = BreakpointLimits.LogicalBreakpoints, perf_handle_budget = maximum,
            logical_breakpoints = breakpoints.Count, perf_handles = breakpoints.Sum(item => item.ThreadIds.Count),
            perf_handles_remaining_upper_bound = Math.Max(0L, (long)maximum - breakpoints.Sum(item => item.ThreadIds.Count)) } };
    }

    public async Task<object> StartVmTraceAsync(KernelDbgTraceSessionOptions options, CancellationToken cancellationToken)
    {
        EnsureProcessOpen();
        EnsureNoActiveTrace();
        if (_vmTraceSessionId is not null && (await Session.TraceSessionStatusAsync(cancellationToken).ConfigureAwait(false)).Active)
            throw new InvalidOperationException("A trace session is already active; stop it before starting a new one");
        var config = await BuildTraceConfigAsync(options, cancellationToken).ConfigureAwait(false);
        var modules = options.Capture?.MapsOnStart != false ? await Session.ListMemoryRegionsAsync(cancellationToken).ConfigureAwait(false) : [];
        var runId = options.SessionId ?? Guid.NewGuid().ToString("N");
        _vmNativeTraceBreakpoints = options.BreakpointIds ?? (await Session.ListBreakpointsAsync(cancellationToken).ConfigureAwait(false)).Select(item => item.Id).ToArray();
        await Session.StartTraceSessionAsync(config, cancellationToken).ConfigureAwait(false);
        _vmNativeTraceStopped = false;
        _vmTraceSessionId = runId;
        _vmTraceRun = new(runId, Connection!.Device.Serial, Process!.Pid, Process.StartTimeTicks,
            Connection.Bridge.KernelAbi, Connection.Bridge.ProtocolVersion,
            new { executable = Process.Executable, command_line = Process.CommandLine });
        _vmTraceModules = modules;
        _vmMapsHistory = new Dictionary<ulong, IReadOnlyList<MemoryRegion>>();
        _vmMapsHistoryUnavailable = Connection.Bridge.ProtocolVersion < 10;
        _vmTraceCapture = ResolveCaptureProfile(options.Capture ?? new());
        _vmClientWriteError = null;
        _vmLastStatusEventCount = 0;
        _vmLastCleanup = null;
        lock (_eventLock)
        {
            _vmTraceRoles.Clear();
            foreach (var pair in _vmOwnedBreakpoints.Where(pair => pair.Value.Role is not null)) _vmTraceRoles[pair.Key] = pair.Value.Role!;
        }
        return ProjectTraceStatus(await Session.TraceSessionStatusAsync(cancellationToken).ConfigureAwait(false));
    }

    public async Task<object> VmTraceStatusAsync(CancellationToken cancellationToken)
    {
        EnsureConnected();
        return ProjectTraceStatus(await Session.TraceSessionStatusAsync(cancellationToken).ConfigureAwait(false));
    }

    public Task<object> VmTraceEventsAsync(bool unconsumedOnly, int limit, CancellationToken cancellationToken)
        => VmTraceEventsAsync(0, false, limit, false, null, cancellationToken);

    public async Task<object> VmTraceEventsAsync(int cursor, bool consume, int limit, bool includeSnapshots,
        string[]? fields, CancellationToken cancellationToken)
    {
        EnsureConnected();
        var page = await Session.TraceSessionEventsAsync(cursor, consume, limit, cancellationToken).ConfigureAwait(false);
        await RefreshVmTraceMapsAsync(page.Events, cancellationToken).ConfigureAwait(false);
        return new { session_id = _vmTraceSessionId, cursor = page.StartCursor, total = page.Total, next_cursor = page.NextCursor,
            has_more = page.HasMore, page_count = page.Events.Count,
            first_sequence = page.Events.FirstOrDefault()?.Sequence.ToString(), last_sequence = page.Events.LastOrDefault()?.Sequence.ToString(),
            events = page.Events.Select(evt => TraceSchema.ProjectEvent(evt, includeSnapshots, fields, mapsHistory: _vmMapsHistory)).ToArray() };
    }

    public async Task<object> StopVmTraceAsync(CancellationToken cancellationToken)
    {
        EnsureConnected();
        await Session.StopTraceSessionAsync(cancellationToken).ConfigureAwait(false);
        await RetireNativeTraceStopsAsync(cancellationToken).ConfigureAwait(false);
        await CleanupVmTraceResourcesAsync(CancellationToken.None).ConfigureAwait(false);
        return ProjectTraceStatus(await Session.TraceSessionStatusAsync(cancellationToken).ConfigureAwait(false));
    }

    private async Task RetireNativeTraceStopsAsync(CancellationToken token)
    {
        var live = (await Session.ListBreakpointsAsync(token).ConfigureAwait(false)).Select(item => item.Id).ToHashSet();
        RetireNativeTraceStops(live);
    }

    internal void RetireNativeTraceStops(IReadOnlySet<uint> liveBreakpoints)
    {
        lock (_eventLock)
        {
            // After successful StopTrace, the live list confirms which handles
            // were torn down: a newly installed stage might not have been
            // captured/owned by native trace yet. Its worker can still publish a previously
            // dequeued STOPPED event after that response. Keep the released
            // logical IDs until disconnect so that event cannot recreate a
            // stop, including after another job starts on the same connection.
            _vmNativeTraceStopped = true;
            _vmReleasedTraceBreakpoints.UnionWith(_vmNativeTraceBreakpoints.Where(id => !liveBreakpoints.Contains(id)));
            foreach (var key in _stopped.Where(item => _vmReleasedTraceBreakpoints.Contains(item.Value.LogicalId)).Select(item => item.Key).ToArray())
                _stopped.Remove(key);
            foreach (var key in _vmCleanupPendingStops.Where(item => _vmReleasedTraceBreakpoints.Contains(item.Value.LogicalId)).Select(item => item.Key).ToArray())
                _vmCleanupPendingStops.Remove(key);
            _events.RemoveAll(hit => hit.IsStopped && _vmReleasedTraceBreakpoints.Contains(hit.LogicalId));
        }
        SignalEventChanged();
    }

    public async Task<object> VmBreakpointCoverageAsync(CancellationToken cancellationToken)
    {
        EnsureProcessOpen();
        var items = await Session.BreakpointCoverageAsync(cancellationToken).ConfigureAwait(false);
        return new { breakpoints = items.Select(item => new { breakpoint_id = item.BreakpointId,
            thread_scope = item.ThreadScope switch { BreakpointThreadScope.Exact => "exact", BreakpointThreadScope.AllCurrent => "all_current", _ => "all_current_and_future" },
            covered_threads = item.Threads.Select(pair => new { tid = pair.Key, start_time_ticks = pair.Value.ToString() }).ToArray(),
            failures = item.Failures.Select(pair => new { tid = pair.Key, status = pair.Value }).ToArray() }).ToArray() };
    }

    public async Task<object> RunBatchTraceAsync(KernelDbgBatchRunOptions options, CancellationToken cancellationToken)
    {
        EnsureConnected();
        if (options.Runs is < 1 or > 1000) throw new ArgumentOutOfRangeException(nameof(options), "runs must be 1..1000");
        if (options.DelayBetweenRunsMs is < 0 or > 60000) throw new ArgumentOutOfRangeException(nameof(options));
        if (!options.LaunchProfile.StartupStop) throw new ArgumentException("Batch runs require startup_stop=true to establish a stable process identity");
        if (options.TargetPolicy != "retain") throw new ArgumentException("target_policy currently supports retain only");
        TraceAnalysis.RegisterStatistics([], options.StatisticsRegisters);
        var batchId = Guid.NewGuid().ToString("N");
        var output = options.OutputDirectory ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "KernelDBG", "traces");
        if (!Path.IsPathFullyQualified(output)) throw new ArgumentException("output_directory must be absolute");
        output = Path.Combine(output, $"batch-{batchId}");
        var results = new List<object>();
        var succeeded = 0;
        for (var run = 1; run <= options.Runs && !cancellationToken.IsCancellationRequested; run++)
        {
            var runId = $"{batchId}-{run:D4}";
            var runDirectory = Path.Combine(output, $"run-{run:D4}");
            object? summary = null;
            object? breakpointSummary = null;
            var transaction = await VmTraceTransaction.ExecuteAsync([
            async token =>
            {
                await LaunchProfileAsync(options.LaunchProfile with { OpenProcess = true },
                    TimeSpan.FromSeconds(Math.Clamp(options.StartupTimeoutSeconds, 1, 300)), token).ConfigureAwait(false);
            },
            async token =>
            {
                breakpointSummary = options.Breakpoints is { Length: > 0 }
                    ? await SetBreakpointBatchAsync(options.Breakpoints, token).ConfigureAwait(false) : null;
                if (breakpointSummary is not null)
                {
                    using var batch = JsonDocument.Parse(McpJson.Serialize(breakpointSummary));
                    if (!batch.RootElement.GetProperty("results").EnumerateArray().Any(item => item.GetProperty("installed").GetBoolean()))
                        throw new InvalidOperationException("No batch breakpoint could be installed");
                }
            },
            async token =>
            {
                await StartVmTraceAsync(new(MaxEvents: options.MaxEventsPerRun, MaxDurationMs: options.MaxDurationPerRunMs,
                    AutoContinue: true, Capture: options.Capture, SessionId: runId), token).ConfigureAwait(false);
            },
            ContinueVmTraceStartupStopsAsync,
            async token =>
            {
                var deadline = DateTime.UtcNow.AddMilliseconds(options.MaxDurationPerRunMs + 5000);
                TraceSessionStatus status;
                do
                {
                    await Task.Delay(100, token).ConfigureAwait(false);
                    status = await Session.TraceSessionStatusAsync(token).ConfigureAwait(false);
                } while (status.Active && DateTime.UtcNow < deadline);
                var timedOut = status.Active;
                await StopVmTraceAsync(token).ConfigureAwait(false);
                status = await Session.TraceSessionStatusAsync(token).ConfigureAwait(false);
                var events = await ReadAllVmTraceEventsAsync(status.EventCount, token).ConfigureAwait(false);
                await RefreshVmTraceMapsAsync(events, token, force: true).ConfigureAwait(false);
                var payload = TraceSchema.Build(events, status, _vmTraceRun, _vmTraceModules, _vmTraceCapture, true, _vmClientWriteError, VmBreakpointRoles(), _vmMapsHistory);
                await TraceSchema.WriteAtomicAsync(Path.Combine(runDirectory, "snapshot.json"), payload, token).ConfigureAwait(false);
                await WriteEventsAtomicAsync(Path.Combine(runDirectory, "events.jsonl"), events, token).ConfigureAwait(false);
                summary = new { event_count = events.Count, integrity = TraceSchema.Integrity(events, status, missingMapsRevisions: TraceSchema.MissingMapsRevisions(events, _vmMapsHistory)), breakpoints = breakpointSummary,
                    register_statistics = TraceAnalysis.RegisterStatistics(events, options.StatisticsRegisters),
                    snapshot_path = Path.Combine(runDirectory, "snapshot.json"), events_path = Path.Combine(runDirectory, "events.jsonl"),
                    target_policy = options.TargetPolicy, reason = status.Reason };
                if (timedOut) throw new TimeoutException("Trace did not complete before the run deadline");
            }], () => CleanupVmTraceResourcesAsync(CancellationToken.None), cancellationToken).ConfigureAwait(false);
            var failure = transaction.Error;
            var cleanup = transaction.Cleanup;
            var ok = failure is null && cleanup.Complete;
            string? resultWriteError = null;
            try
            {
                await TraceSchema.WriteAtomicAsync(Path.Combine(runDirectory, "result.json"),
                    new { run_id = runId, run_number = run, ok, error = failure?.Message, summary, cleanup }, CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception error) { resultWriteError = error.Message; ok = false; _vmClientWriteError = error.Message; }
            results.Add(new { run_id = runId, run_number = run, ok, error = failure?.Message, result_write_error = resultWriteError, summary, cleanup });
            if (ok) succeeded++;
            if (failure is OperationCanceledException || !cleanup.Complete) break;
            if (run < options.Runs && !cancellationToken.IsCancellationRequested)
                try { await Task.Delay(options.DelayBetweenRunsMs, cancellationToken).ConfigureAwait(false); }
                catch (OperationCanceledException) { break; }
        }
        return new { batch_id = batchId, runs = options.Runs, completed_runs = results.Count, succeeded,
            cancelled = cancellationToken.IsCancellationRequested, output_directory = output, results };
    }

    internal async Task ContinueVmTraceStartupStopsAsync(CancellationToken cancellationToken)
    {
        BreakpointHit[] stops;
        lock (_eventLock) stops = _stopped.Values.Where(hit => (hit.IsEarlyStop && _vmOwnedWatches.Contains(hit.LogicalId)) ||
            (_vmOwnedBreakpoints.TryGetValue(hit.LogicalId, out var spec) && spec.Role == "user_entry")).ToArray();
        foreach (var hit in stops)
        {
            await Session.ResumeBreakpointAsync(hit.LogicalId, hit.Tid, BreakpointResumeAction.Continue, cancellationToken).ConfigureAwait(false);
            RetireStopEvent(hit);
        }
    }

    public async Task<KernelDbgTraceCleanupResult> CleanupVmTraceResourcesAsync(CancellationToken cancellationToken)
    {
        await _vmCleanupGate.WaitAsync(CancellationToken.None).ConfigureAwait(false);
        try
        {
            var errors = new List<string>();
            uint[] breakpoints; uint[] watches;
            lock (_eventLock)
            {
                breakpoints = _vmOwnedBreakpoints.Keys.ToArray(); watches = _vmOwnedWatches.ToArray();
            }
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            var token = timeout.Token;
            if (_session is not null && _vmTraceSessionId is not null && !_vmNativeTraceStopped)
                try { await Session.StopTraceSessionAsync(token).ConfigureAwait(false); await RetireNativeTraceStopsAsync(token).ConfigureAwait(false); }
                catch (Exception error) { errors.Add($"trace_stop: {error.Message}"); }
            BreakpointHit[] stops;
            lock (_eventLock)
            {
                foreach (var hit in _stopped.Values.Where(hit => breakpoints.Contains(hit.LogicalId) || watches.Contains(hit.LogicalId)))
                    _vmCleanupPendingStops[StopId(hit)] = hit;
                stops = _vmCleanupPendingStops.Values.ToArray();
            }
            HashSet<uint>? liveBreakpoints = null; HashSet<uint>? liveWatches = null;
            if (breakpoints.Length != 0)
                try { liveBreakpoints = (await Session.ListBreakpointsAsync(token).ConfigureAwait(false)).Select(item => item.Id).ToHashSet(); }
                catch (Exception error) { errors.Add($"breakpoint_list: {error.Message}"); }
            if (watches.Length != 0)
                try { liveWatches = (await Session.ListWatchesAsync(token).ConfigureAwait(false)).Select(item => item.Id).ToHashSet(); }
                catch (Exception error) { errors.Add($"watch_list: {error.Message}"); }
            foreach (var id in breakpoints)
                try
                {
                    if (liveBreakpoints is null || liveBreakpoints.Contains(id)) await Session.ClearBreakpointAsync(id, token).ConfigureAwait(false);
                    UntrackActiveBreakpoint(id);
                    lock (_eventLock) _vmOwnedBreakpoints.Remove(id);
                }
                catch (Exception error) { errors.Add($"breakpoint {id}: {error.Message}"); }
            foreach (var id in watches)
                try
                {
                    if (liveWatches is null || liveWatches.Contains(id))
                    {
                        if (Connection?.Bridge.KernelAbi >= 11 && Connection.Bridge.ProtocolVersion >= 11)
                        {
                            var matched = await Session.ClearWatchStatusAsync(id, token).ConfigureAwait(false);
                            if (matched)
                            {
                                BreakpointHit? hit;
                                lock (_eventLock) hit = _stopped.Values.FirstOrDefault(hit => hit.LogicalId == id);
                                hit ??= await WaitForStopAsync(id, null, TimeSpan.FromSeconds(3), token).ConfigureAwait(false);
                                lock (_eventLock) _vmCleanupPendingStops[StopId(hit)] = hit;
                            }
                        }
                        else await Session.ClearWatchAsync(id, token).ConfigureAwait(false);
                    }
                    lock (_eventLock) _vmOwnedWatches.Remove(id);
                }
                catch (Exception error) { errors.Add($"watch {id}: {error.Message}"); }
            var remainingStops = new List<string>();
            lock (_eventLock) stops = _vmCleanupPendingStops.Values.ToArray();
            foreach (var stop in stops)
                try
                {
                    await Session.ResumeBreakpointAsync(stop.LogicalId, stop.Tid, BreakpointResumeAction.Continue, token).ConfigureAwait(false);
                    RetireStopEvent(stop);
                    lock (_eventLock) _vmCleanupPendingStops.Remove(StopId(stop));
                }
                catch (Exception error) { remainingStops.Add(StopId(stop)); errors.Add($"stop {StopId(stop)}: {error.Message}"); }
            lock (_eventLock)
                return _vmLastCleanup = new(errors.Count == 0, remainingStops.ToArray(), _vmOwnedBreakpoints.Keys.ToArray(), _vmOwnedWatches.ToArray(), errors.ToArray());
        }
        finally { _vmCleanupGate.Release(); }
    }

    public async Task<object> ExportVmTraceAsync(string outputPath, bool includeSnapshots, CancellationToken cancellationToken)
    {
        EnsureConnected();
        if (!Path.IsPathFullyQualified(outputPath)) throw new ArgumentException("output_path must be absolute");
        var status = await Session.TraceSessionStatusAsync(cancellationToken).ConfigureAwait(false);
        if (status.Active) throw new InvalidOperationException("Stop the trace before export to obtain an immutable, complete event set");
        var events = await ReadAllVmTraceEventsAsync(status.EventCount, cancellationToken).ConfigureAwait(false);
        await RefreshVmTraceMapsAsync(events, cancellationToken, force: true).ConfigureAwait(false);
        try
        {
            await TraceSchema.WriteAtomicAsync(outputPath, TraceSchema.Build(events, status, _vmTraceRun, _vmTraceModules,
                _vmTraceCapture, includeSnapshots, _vmClientWriteError, VmBreakpointRoles(), _vmMapsHistory), cancellationToken).ConfigureAwait(false);
        }
        catch (Exception error) { _vmClientWriteError = error.Message; throw; }
        return new { session_id = _vmTraceSessionId, output_path = outputPath, event_count = events.Count,
            format = "kerneldbg.trace", format_version = 2, integrity = TraceSchema.Integrity(events, status, _vmClientWriteError,
                missingMapsRevisions: TraceSchema.MissingMapsRevisions(events, _vmMapsHistory)) };
    }

    internal async Task<IReadOnlyDictionary<ulong, IReadOnlyList<MemoryRegion>>> RefreshVmTraceMapsAsync(
        IReadOnlyList<TraceEvent> events, CancellationToken cancellationToken, bool force = false)
    {
        if (_vmMapsHistoryUnavailable || !force && TraceSchema.MissingMapsRevisions(events, _vmMapsHistory).Length == 0) return _vmMapsHistory;
        var history = new Dictionary<ulong, IReadOnlyList<MemoryRegion>>(_vmMapsHistory);
        var cursor = history.Count;
        try
        {
            while (true)
            {
                var page = await Session.TraceSessionMapsAsync(cursor, 16, cancellationToken).ConfigureAwait(false);
                if (page.StartCursor != cursor || page.NextCursor != cursor + page.Revisions.Count || page.NextCursor > page.Total ||
                    page.Revisions.Count == 0 && cursor < page.Total)
                    throw new InvalidDataException("Invalid trace maps pagination");
                foreach (var revision in page.Revisions)
                    if (!history.TryAdd(revision.Revision, revision.Regions)) throw new InvalidDataException("Duplicate trace maps revision");
                cursor = page.NextCursor;
                if (cursor == page.Total) break;
            }
            lock (_eventLock)
            {
                foreach (var pair in _vmMapsHistory) history.TryAdd(pair.Key, pair.Value);
                _vmMapsHistory = history;
            }
        }
        catch (NotSupportedException) { _vmMapsHistoryUnavailable = true; }
        return _vmMapsHistory;
    }

    internal async Task<IReadOnlyList<TraceEvent>> ReadAllVmTraceEventsAsync(int expectedCount, CancellationToken cancellationToken)
        => await ReadAllTracePagesAsync(expectedCount, (cursor, limit, token) => Session.TraceSessionEventsAsync(cursor, false, limit, token), cancellationToken).ConfigureAwait(false);

    internal static async Task<IReadOnlyList<TraceEvent>> ReadAllTracePagesAsync(int expectedCount,
        Func<int, int, CancellationToken, Task<TraceEventPage>> read, CancellationToken cancellationToken)
    {
        var events = new List<TraceEvent>(expectedCount);
        var cursor = 0;
        ulong? previousSequence = null;
        while (events.Count < expectedCount)
        {
            var page = await read(cursor, Math.Min(1000, expectedCount - events.Count), cancellationToken).ConfigureAwait(false);
            if (page.Total != expectedCount || page.StartCursor != cursor || page.NextCursor != cursor + page.Events.Count || page.Events.Count == 0)
                throw new InvalidDataException("Trace pagination was truncated or changed during export");
            foreach (var evt in page.Events)
            {
                if (previousSequence is not null && evt.Sequence <= previousSequence)
                    throw new InvalidDataException("Trace pagination returned duplicate or reordered event sequences");
                previousSequence = evt.Sequence;
            }
            events.AddRange(page.Events); cursor = page.NextCursor;
        }
        if (events.Count != expectedCount) throw new InvalidDataException("Export event count does not match trace status");
        return events;
    }

    private IReadOnlyDictionary<uint, string> VmBreakpointRoles()
    {
        lock (_eventLock) return new Dictionary<uint, string>(_vmTraceRoles);
    }

    private async Task WriteEventsAtomicAsync(string path, IReadOnlyList<TraceEvent> events, CancellationToken token)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var temporary = path + "." + Guid.NewGuid().ToString("N") + ".partial";
        await using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 65536, FileOptions.Asynchronous))
        {
            await using (var writer = new StreamWriter(stream, leaveOpen: true))
                foreach (var evt in events)
                {
                    token.ThrowIfCancellationRequested();
                    await writer.WriteLineAsync(JsonSerializer.Serialize(TraceSchema.ProjectEvent(evt, true, mapsHistory: _vmMapsHistory))).ConfigureAwait(false);
                }
            await stream.FlushAsync(token).ConfigureAwait(false); stream.Flush(true);
        }
        File.Move(temporary, path, true);
    }

    private Task<TraceSessionConfig> BuildTraceConfigAsync(KernelDbgTraceSessionOptions options, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (options.MaxEvents is < 1 or > 100_000 || options.MaxDurationMs is < 1 or > 3_600_000)
            throw new ArgumentException("max_events must be 1..100000 and max_duration_ms 1..3600000");
        if (options.RetentionPolicy is not ("memory" or "stream" or "hybrid")) throw new ArgumentException("Invalid retention_policy");
        if (options.RecentEventLimit is < 1 or > 100_000 || options.MemoryQuotaBytes < 1024 * 1024)
            throw new ArgumentException("recent_event_limit must be 1..100000 and memory_quota_bytes at least 1 MiB");
        var capture = ResolveCaptureProfile(options.Capture ?? new());
        if (capture.Consistency is not ("thread_only" or "thread_group_best_effort") || capture.ConsistencyTimeoutMs is < 1 or > 5000)
            throw new ArgumentException("consistency must be thread_only or thread_group_best_effort and consistency_timeout_ms 1..5000");
        var registerIndices = ParseRegisterNames(capture.RegisterNames);
        var perBreakpoint = new List<TraceBreakpointCapture>();
        lock (_eventLock)
            foreach (var (id, spec) in _vmOwnedBreakpoints)
                if (spec.CaptureProfile is not null)
                {
                    var profile = ResolveCaptureProfile(new(Profile: spec.CaptureProfile));
                    var selected = ParseRegisterNames(profile.RegisterNames);
                    var mask = selected is null ? 0x7fffffffu : selected.Aggregate(0u, (value, index) => value | (1u << (int)index));
                    perBreakpoint.Add(new(id, profile.Registers, mask, BuildMemoryCapture(profile.Memory)));
                }
        return Task.FromResult(new TraceSessionConfig((uint)options.MaxEvents, (uint)options.MaxDurationMs, options.AutoContinue,
            true, options.Tids ?? [], options.BreakpointIds ?? [], BuildMemoryCapture(capture.Memory), options.DeviceOutputPath ?? "",
            capture.Registers, capture.MapsOnStart, registerIndices, options.RetentionPolicy, options.MemoryQuotaBytes,
            (uint)options.RecentEventLimit, perBreakpoint, CaptureSimd: capture.CaptureSimd,
            Consistency: capture.Consistency, ConsistencyTimeoutMs: capture.ConsistencyTimeoutMs));
    }

    internal static KernelDbgTraceCapture ResolveCaptureProfile(KernelDbgTraceCapture capture)
    {
        var profile = capture.Profile switch
        {
            null => capture,
            "dispatch-lite" => new KernelDbgTraceCapture(RegisterNames: ["x0", "x1", "x2", "x29", "x30"]),
            "entry-full" => new KernelDbgTraceCapture(Memory: [new(Base: "sp", Length: 4096), new(Base: "tpidr_el0", Length: 4096)]),
            "external-call" => new KernelDbgTraceCapture(RegisterNames: Enumerable.Range(0, 9).Select(index => $"x{index}").Concat(["x29", "x30"]).ToArray(), Memory: [new(Base: "sp", Length: 1024)]),
            "repair-page" => new KernelDbgTraceCapture(Registers: false),
            _ => throw new ArgumentException($"Unknown capture profile '{capture.Profile}'"),
        };
        return profile with { Profile = capture.Profile, Registers = capture.Registers && profile.Registers,
            MapsOnStart = capture.MapsOnStart, Memory = capture.Memory ?? profile.Memory,
            RegisterNames = capture.RegisterNames ?? profile.RegisterNames, CaptureSimd = capture.CaptureSimd,
            Consistency = capture.Consistency, ConsistencyTimeoutMs = capture.ConsistencyTimeoutMs };
    }

    private static uint[]? ParseRegisterNames(string[]? names)
        => names?.Select(name =>
        {
            if (name.Length < 2 || char.ToLowerInvariant(name[0]) != 'x' || !uint.TryParse(name[1..], out var index) || index > 30)
                throw new ArgumentException($"Register '{name}' must be x0..x30");
            return index;
        }).Distinct().ToArray();

    internal static IReadOnlyList<TraceMemoryCapture> BuildMemoryCapture(KernelDbgMemorySnapshotSpec[]? specs)
    {
        var result = new List<TraceMemoryCapture>();
        long total = 0;
        foreach (var spec in specs ?? [])
        {
            if ((spec.Address is null) == (spec.Base is null)) throw new ArgumentException("Specify exactly one memory base or address");
            if (spec.Before < 0 || spec.After < 0 || spec.Length < 0) throw new ArgumentException("Memory lengths must be non-negative");
            if (spec.PointerOffsets?.Length > 4) throw new ArgumentException("Pointer chains are limited to 4 dereferences");
            var kind = TraceCaptureKind.Absolute; ulong address = 0; uint regIndex = 0;
            if (spec.Address is not null) address = McpJson.Address(spec.Address, "address");
            else
            {
                var name = spec.Base!.Trim().ToLowerInvariant();
                if (name == "sp") kind = TraceCaptureKind.Sp;
                else if (name == "pc") kind = TraceCaptureKind.Pc;
                else if (name == "tpidr_el0") kind = TraceCaptureKind.TpidrEl0;
                else if (name.StartsWith('x') && uint.TryParse(name[1..], out regIndex) && regIndex <= 30) kind = TraceCaptureKind.GpRegister;
                else throw new ArgumentException($"Unsupported memory base '{spec.Base}'");
            }
            var window = (long)spec.Before + spec.After;
            var length = spec.Length ?? (window == 0 ? 4096 : 0);
            if (length > 0 && window > 0) throw new ArgumentException("Specify length or before/after, not both");
            var bytes = Math.Max(window, length);
            total += bytes + (spec.PointerOffsets?.Length ?? 0) * 8;
            if (bytes is < 1 or > 256 * 1024 || total > 4L * 1024 * 1024 || result.Count >= 32)
                throw new ArgumentException("Capture is limited to 32 windows, 256 KiB per window and 4 MiB total including pointer reads");
            result.Add(new(kind, address, regIndex, spec.Offset, (uint)spec.Before, (uint)spec.After, (uint)length, spec.PointerOffsets));
        }
        return result;
    }

    private object ProjectTraceStatus(TraceSessionStatus status)
    {
        if (_vmLastCleanup is { Complete: false }) status = status with { Reason = "cleanup_failed" };
        var added = Math.Max(0, status.EventCount - _vmLastStatusEventCount); _vmLastStatusEventCount = status.EventCount;
        return new { session_id = _vmTraceSessionId, state = status.Active ? "running" : status.Complete ? "completed" : "created",
            event_count = status.EventCount, new_event_count = added, sequence_gap = status.SequenceGap,
            statistics_available = status.StatsAvailable,
            dropped_events_start = status.StatsAvailable ? status.DroppedEventsStart.ToString() : null,
            dropped_events_end = status.StatsAvailable ? status.DroppedEventsEnd.ToString() : null,
            dropped_events_delta = status.StatsAvailable ? status.DroppedEventsDelta.ToString() : null,
            unscoped_dropped_counter = !status.StatsAvailable ? status.DroppedEvents.ToString() : null,
            bridge_worker_dropped_events = status.BridgeDroppedEvents.ToString(),
            bridge_writer_failed = status.WriterFailed, client_write_failed = _vmClientWriteError is not null,
            complete = status.IntegrityComplete && _vmClientWriteError is null,
            cleanup = _vmLastCleanup,
            integrity = TraceSchema.Integrity([], status, _vmClientWriteError, status.EventCount),
            next_action = status.Active ? "poll_status_or_read_events" : "export_or_start_next_run",
            first_sequence = status.FirstSequence.ToString(), last_sequence = status.LastSequence.ToString(), reason = status.Reason,
            performance = new { reader_latency_ns = status.ReaderLatencyNs.ToString(), capture_latency_ns = status.CaptureLatencyNs.ToString(),
                resume_latency_ns = status.ResumeLatencyNs.ToString(), queue_high_watermark = status.QueueHighWatermark },
            retention_policy = status.RetentionPolicy, memory_bytes = status.MemoryBytes.ToString(), disk_bytes = status.DiskBytes.ToString() };
    }

    private static object BuildUnicornDocument(IReadOnlyList<TraceEvent> events, bool includeSnapshots)
        => TraceSchema.Build(events, new(false, true, events.Count, events.Any(evt => evt.SequenceGap),
            events.FirstOrDefault()?.Sequence ?? 0, events.LastOrDefault()?.Sequence ?? 0, "", 0), includeSnapshots: includeSnapshots);

    private static BreakpointType ParseBreakpointType(string value) => value.Trim().ToLowerInvariant() switch
    {
        "execute" => BreakpointType.Execute, "write" => BreakpointType.Write, "read_write" => BreakpointType.ReadWrite,
        _ => throw new ArgumentException("type must be execute, write or read_write"),
    };

    private static ulong ResolveBreakpointAddress(KernelDbgBreakpointSpec spec, IReadOnlyList<MemoryRegion> regions, out ulong? moduleBase, out ulong staticAddress)
    {
        staticAddress = McpJson.Address(spec.Address, nameof(spec.Address)); moduleBase = null;
        if (spec.AddressMode.Equals("runtime_absolute", StringComparison.OrdinalIgnoreCase)) return staticAddress;
        if (!spec.AddressMode.Equals("module_relative", StringComparison.OrdinalIgnoreCase) && !spec.AddressMode.Equals("static", StringComparison.OrdinalIgnoreCase) && !spec.AddressMode.Equals("file_offset", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("address_mode must be runtime_absolute, module_relative, static or file_offset");
        var ordered = TraceAddressSelector.Select(spec, regions).ToArray();
        if (ordered.Length == 0 || ordered.All(region => region.Start < region.Offset))
            throw new InvalidOperationException($"Module '{spec.Module}' has no usable mapping");
        // Android PIE PT_LOAD segments may map the same file page at successive VMAs (all offset=0).
        // Use the same lowest image anchor as event and stack projections, including RELRO aliases.
        moduleBase = TraceAnalysis.ModuleLoadBias(ordered[0], ordered);
        if (spec.AddressMode.Equals("file_offset", StringComparison.OrdinalIgnoreCase))
        {
            var fileOffset = staticAddress;
            var candidates = ordered.Where(region => fileOffset >= region.Offset && fileOffset - region.Offset < region.End - region.Start &&
                (ParseBreakpointType(spec.Type) != BreakpointType.Execute || region.Executable)).ToArray();
            if (candidates.Length != 1) throw new InvalidOperationException("file_offset requires exactly one matching segment; refine region_alias");
            return checked(candidates[0].Start + fileOffset - candidates[0].Offset);
        }
        var imageBase = spec.AddressMode.Equals("static", StringComparison.OrdinalIgnoreCase) && spec.StaticImageBase is not null
            ? McpJson.Address(spec.StaticImageBase, "static_image_base") : 0;
        return checked(moduleBase.Value + checked(staticAddress - imageBase));
    }
}

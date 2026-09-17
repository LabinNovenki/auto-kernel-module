using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Nodes;
using KernelDBG.Avalonia.Client.Models;

namespace KernelDBG.Mcp.Server.Runtime;

public sealed partial class KernelDbgAgentHost
{
    private readonly ConcurrentDictionary<string, DebugRecipeJob> _debugJobs = new();
    private readonly object _debugJobGate = new();
    private readonly AsyncLocal<string?> _debugJobOwner = new();
    private DebugRecipeJob? _activeDebugJob;

    public object StartDebugJob(DebugRecipe recipe, bool confirmExecution, bool confirmTrace)
    {
        ThrowIfDisposed();
        DebugRecipeJson.Validate(recipe);
        if (!confirmExecution || !confirmTrace) throw new InvalidOperationException("Debug jobs require confirm_execution=true and confirm_trace=true");
        lock (_debugJobGate)
        {
            if (_activeDebugJob is { IsTerminal: false }) throw new InvalidOperationException("A debug job already owns this session; cancel it and wait for cleanup first");
            if (_traceJob is { IsTerminal: false } || Volatile.Read(ref _exclusiveOperation) != 0)
                throw new InvalidOperationException("Another target-mutating operation is active");
            lock (_eventLock)
                if (_stopped.Count != 0 || _activeBreakpointIds.Count != 0 || (_vmTraceSessionId is not null && !_vmNativeTraceStopped))
                    throw new InvalidOperationException("Debug recipe requires existing stops, breakpoints and trace sessions to be cleaned up first");
            if (_debugJobs.Count >= 100) throw new InvalidOperationException("This MCP session has reached its 100-job history limit; restart the MCP session after exporting artifacts");
            var job = new DebugRecipeJob(recipe);
            _debugJobs[job.Id] = job;
            _activeDebugJob = job;
            job.Completion = Task.Run(() => RunDebugRecipeAsync(job));
            return job.Snapshot();
        }
    }

    private DebugRecipeJob FindDebugJob(string id) => _debugJobs.TryGetValue(id, out var job)
        ? job : throw new KeyNotFoundException($"Unknown job_id '{id}'");
    public object DebugJobStatus(string id, int sinceCursor = 0) => FindDebugJob(id).Snapshot(sinceCursor, GetStops([]));
    public object DebugJobEvents(string id, int cursor, int limit, bool includeSnapshots, string[]? fields)
    {
        var job = FindDebugJob(id);
        if (job.Artifacts is null) return new { job_id = id, cursor = 0, next_cursor = 0, total = 0, has_more = false, events = Array.Empty<object>() };
        return job.Artifacts.Page(cursor, limit, includeSnapshots, fields);
    }
    public object DebugJobExport(string id)
    {
        var job = FindDebugJob(id);
        return new { job_id = id, run_id = job.RunId, ready = job.IsTerminal && job.Artifacts is { } files && File.Exists(files.ExportPath),
            output_path = job.Artifacts is { } artifacts && File.Exists(artifacts.ExportPath) ? artifacts.ExportPath : null,
            events_path = job.Artifacts?.EventsPath, manifest_path = job.Artifacts is null ? null : Path.Combine(job.Artifacts.DirectoryPath, "manifest.json"),
            format = "kerneldbg.trace", format_version = 2, snapshot_revision = job.Recipe.SnapshotRevision,
            next_action = job.IsTerminal ? "read output_path and relative page blobs" : "kerneldbg_job_status" };
    }
    public object CancelDebugJob(string id)
    {
        var job = FindDebugJob(id);
        job.RequestCancellation();
        return job.Snapshot(ownedStops: GetStops([]));
    }
    public object RepairDebugJob(string id, string requestsJson, bool confirmExecution, bool confirmTrace)
    {
        var previous = FindDebugJob(id);
        if (!previous.IsTerminal) throw new InvalidOperationException("Wait for the original job to finish before requesting a repair run");
        if (requestsJson.Length > 1024 * 1024) throw new ArgumentException("repair_requests_json exceeds 1 MiB");
        var requests = JsonSerializer.Deserialize<DebugRepairRequest[]>(requestsJson, DebugRecipeJson.Options)
            ?? throw new ArgumentException("repair_requests_json must be an array");
        if (requests.Length == 0) throw new ArgumentException("At least one repair request is required");
        return StartDebugJob(previous.Recipe with { Repairs = [.. previous.Recipe.Repairs ?? [], .. requests],
            ParentRunId = previous.RunId, SnapshotRevision = checked(previous.Recipe.SnapshotRevision + 1) }, confirmExecution, confirmTrace);
    }

    private void EnsureDebugJobAccess()
    {
        var active = _activeDebugJob;
        if (active is { IsTerminal: false } && _debugJobOwner.Value != active.Id)
            throw new InvalidOperationException($"Debug job {active.Id} owns this session; use kerneldbg_job_status/events/cancel");
    }
    private async Task CancelDebugJobForShutdownAsync()
    {
        if (_activeDebugJob is not { IsTerminal: false } job) return;
        job.RequestCancellation();
        try { await job.Completion.WaitAsync(TimeSpan.FromSeconds(15)).ConfigureAwait(false); }
        catch (TimeoutException)
        {
            if (_session is not null) await _session.DisconnectAsync().ConfigureAwait(false);
            try { await job.Completion.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false); } catch (TimeoutException) { }
        }
    }

    private async Task RunDebugRecipeAsync(DebugRecipeJob job)
    {
        _debugJobOwner.Value = job.Id;
        var recipe = job.Recipe;
        using var runDeadline = CancellationTokenSource.CreateLinkedTokenSource(job.Cancellation.Token);
        var token = runDeadline.Token;
        string outcome = "completed";
        string? error = null;
        object? cleanup = null;
        TraceSessionStatus? finalStatus = null;
        TraceRunContext? run = null;
        IReadOnlyList<MemoryRegion> maps = [];
        var installed = new Dictionary<uint, DebugRecipeBreakpoint>();
        var knownBreakpoints = new Dictionary<uint, (DebugRecipeBreakpoint Breakpoint, string Stage)>();
        var episodes = new Dictionary<(int Pid, ulong ProcessStart, int Tid, ulong ThreadStart), (ulong Sequence, ulong Timestamp)>();
        var ownedResources = false;
        var traceStarted = false;
        var mapsRevision = 1;
        ulong lifecycleSequence = 0;
        var skippedCaptures = 0;
        var partialCaptures = 0;
        try
        {
            job.Artifacts = new DebugRecipeArtifacts(recipe, job.RunId);
            job.Update("preparing");
            if (_connection is not null) await AssertDebugJobSessionAvailableAsync(token).ConfigureAwait(false);
            if (recipe.DeviceSerial is not null && _connection?.Device.Serial != recipe.DeviceSerial)
                await ConnectAsync(recipe.DeviceSerial, token).ConfigureAwait(false);
            EnsureConnected();
            if (_connection!.Bridge.KernelAbi < 9 || _connection.Bridge.ProtocolVersion < 9)
                throw new NotSupportedException("Debug recipe collection requires kernel ABI and wire protocol 9 or newer");
            await AssertDebugJobSessionAvailableAsync(token).ConfigureAwait(false);
            ownedResources = true;
            if (recipe.Target.Mode == "launch")
                await LaunchDebugRecipeTargetAsync(job, recipe.Target.Launch!, TimeSpan.FromSeconds(recipe.StartupTimeoutSeconds), token).ConfigureAwait(false);
            else
            {
                token.ThrowIfCancellationRequested();
                var targets = await Session.ListProcessesAsync(false, CancellationToken.None).ConfigureAwait(false);
                var target = targets.SingleOrDefault(process => recipe.Target.Pid is { } pid ? process.Pid == pid : process.Name == recipe.Target.ProcessName)
                    ?? throw new InvalidOperationException("Attach selector did not identify exactly one process");
                var identity = recipe.Target.ProcessStartTimeTicks is { } expected ? ulong.Parse(expected) : target.StartTimeTicks;
                job.BindTarget(target.Pid, identity);
                await OpenProcessAsync(target.Pid, identity, CancellationToken.None).ConfigureAwait(false);
            }
            token.ThrowIfCancellationRequested();
            maps = await Session.ListMemoryRegionsAsync(CancellationToken.None).ConfigureAwait(false);
            job.Artifacts.WriteMaps(mapsRevision, maps);
            run = new TraceRunContext(job.RunId, _connection.Device.Serial, _process!.Pid, _process.StartTimeTicks,
                _connection.Bridge.KernelAbi, _connection.Bridge.ProtocolVersion,
                new { recipe = recipe.Name, recipe.Target, parent_run_id = recipe.ParentRunId, snapshot_revision = recipe.SnapshotRevision });
            var scheduler = new DebugRecipeStageScheduler(recipe);
            await InstallDebugStageAsync(job, scheduler.Current, installed, token).ConfigureAwait(false);
            foreach (var item in installed) knownBreakpoints[item.Key] = (item.Value, scheduler.Current.Name);
            // The client deliberately owns resume. No next-stage instruction executes between clearing
            // the old breakpoints (PRESERVE_STOPPED), installing the next stage and explicit resume.
            await StartVmTraceAsync(new KernelDbgTraceSessionOptions(MaxEvents: 100000,
                MaxDurationMs: 3600000, AutoContinue: false,
                Capture: new KernelDbgTraceCapture(Registers: true, MapsOnStart: true), SessionId: job.RunId), CancellationToken.None).ConfigureAwait(false);
            traceStarted = true;
            runDeadline.CancelAfter(recipe.MaxDurationMs);
            await ResumeDebugJobStopsAsync(null, token).ConfigureAwait(false);
            job.Update("running", scheduler.Current.Name);
            var timer = Stopwatch.StartNew();
            var stageStarted = timer.Elapsed;
            var cursor = 0;
            var finished = false;
            while (!finished && timer.ElapsedMilliseconds < recipe.MaxDurationMs)
            {
                token.ThrowIfCancellationRequested();
                // Bridge cancellation closes the owner socket to guard partially sent mutations.
                // A job therefore cancels between bounded requests, preserving its cleanup channel.
                var page = await Session.TraceSessionEventsAsync(cursor, false, 100, CancellationToken.None).ConfigureAwait(false);
                foreach (var evt in page.Events)
                {
                    token.ThrowIfCancellationRequested();
                    if (!knownBreakpoints.TryGetValue(evt.BreakpointId, out var binding))
                        throw new InvalidDataException($"Unexpected breakpoint {evt.BreakpointId} in recipe event stream");
                    var breakpoint = binding.Breakpoint;
                    ulong currentLifecycle;
                    lock (_eventLock) currentLifecycle = _lifecycleEvents.LastOrDefault()?.Sequence ?? 0;
                    if (currentLifecycle != lifecycleSequence || !maps.Any(mapping => evt.Pc >= mapping.Start && evt.Pc < mapping.End))
                    {
                        maps = await Session.ListMemoryRegionsAsync(CancellationToken.None).ConfigureAwait(false);
                        lifecycleSequence = currentLifecycle;
                        mapsRevision++;
                        job.Artifacts.WriteMaps(mapsRevision, maps);
                    }
                    var captured = await CaptureDebugJobEventAsync(evt, breakpoint, recipe, maps, token).ConfigureAwait(false);
                    if (captured.Snapshots.Any(snapshot => snapshot.Status != 0 || snapshot.BytesRead != snapshot.Requested))
                    {
                        maps = await Session.ListMemoryRegionsAsync(CancellationToken.None).ConfigureAwait(false);
                        mapsRevision++;
                        job.Artifacts.WriteMaps(mapsRevision, maps);
                        captured = await CaptureDebugJobEventAsync(evt, breakpoint, recipe, maps, token).ConfigureAwait(false);
                    }
                    if (captured.Snapshots.Any(snapshot => snapshot.Status != 0 || snapshot.BytesRead != snapshot.Requested)) partialCaptures++;
                    var projected = JsonSerializer.SerializeToNode(TraceSchema.ProjectEvent(captured, true, null,
                        DebugJobRegisters(breakpoint), maps))!.AsObject();
                    projected["run_id"] = job.RunId;
                    projected["stage"] = binding.Stage;
                    projected["breakpoint_name"] = breakpoint.Name;
                    projected["capture_profile"] = breakpoint.CaptureProfile;
                    projected["snapshot_revision"] = recipe.SnapshotRevision;
                    projected["consistency"] = "thread_only";
                    projected["maps_revision"] = mapsRevision;
                    projected["maps_ref"] = $"maps/revision-{mapsRevision:D6}.json";
                    foreach (var snapshot in projected["snapshots"]?.AsArray().OfType<JsonObject>() ?? []) snapshot["maps_revision"] = mapsRevision;
                    projected["repair_failure_ids"] = JsonSerializer.SerializeToNode((recipe.Repairs ?? []).Where(repair => DebugRecipeJson.MatchesRepairTrigger(breakpoint, repair.Trigger)).Select(repair => repair.ReplayFailureId).ToArray());
                    var role = breakpoint.Role ?? (breakpoint.CaptureProfile == "external-call" ? "external-call" : null);
                    if (role == "external-call")
                    {
                        projected["lr"] = evt.Registers.Count > 30 ? McpJson.Hex(evt.Registers[30]) : null;
                        projected["fp"] = evt.Registers.Count > 29 ? McpJson.Hex(evt.Registers[29]) : null;
                    }
                    var identity = (evt.Pid, evt.ProcessStartTime, evt.Tid, evt.ThreadStartTimeTicks);
                    if (role == "external-call" && episodes.TryGetValue(identity, out var previous))
                        projected["episode"] = new JsonObject { ["sequence"] = previous.Sequence.ToString(), ["sequence_delta"] = (evt.Sequence - previous.Sequence).ToString(),
                            ["timestamp_delta_ns"] = evt.TimestampNs >= previous.Timestamp ? (evt.TimestampNs - previous.Timestamp).ToString() : null };
                    if (role is "dispatcher" or "handler") episodes[identity] = (evt.Sequence, evt.TimestampNs);
                    job.Artifacts.Append(projected);
                    cursor++;
                    if (job.Artifacts.Count >= recipe.MaxEvents) finished = true;
                    if (!finished && scheduler.Observe(breakpoint.Name))
                    {
                        if (!scheduler.Advance()) finished = true;
                        else
                        {
                            await InstallDebugStageAsync(job, scheduler.Current, installed, token).ConfigureAwait(false);
                            foreach (var item in installed) knownBreakpoints[item.Key] = (item.Value, scheduler.Current.Name);
                            maps = await Session.ListMemoryRegionsAsync(CancellationToken.None).ConfigureAwait(false);
                            mapsRevision++;
                            job.Artifacts.WriteMaps(mapsRevision, maps);
                            stageStarted = timer.Elapsed;
                            job.Update("running", scheduler.Current.Name);
                        }
                    }
                    if (!finished) await ResumeDebugJobStopsAsync(evt.Sequence, token).ConfigureAwait(false);
                }
                if (finished) break;
                finalStatus = await Session.TraceSessionStatusAsync(CancellationToken.None).ConfigureAwait(false);
                if (!finalStatus.Active) break;
                if (timer.Elapsed - stageStarted > TimeSpan.FromMilliseconds(scheduler.Current.MaxDurationMs))
                    throw new TimeoutException($"Stage '{scheduler.Current.Name}' did not reach its trigger before max_duration_ms");
                if (page.Events.Count == 0) await Task.Delay(20, token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
            (outcome, error) = job.CancellationOutcome(traceStarted,
                runDeadline.IsCancellationRequested && !job.Cancellation.IsCancellationRequested, _connectionError?.Message);
        }
        catch (Exception failure) { outcome = "failed"; error = failure.Message; }
        finally
        {
            job.Update("cleaning", error: error);
            using var cleanupTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(12));
            if (traceStarted)
            {
                try
                {
                    await StopVmTraceAsync(cleanupTimeout.Token).ConfigureAwait(false);
                    finalStatus = await Session.TraceSessionStatusAsync(cleanupTimeout.Token).ConfigureAwait(false);
                    // Preserve every bridge event, including in-flight events finalized during cancel/exit.
                    // Their optional client capture is explicitly unavailable after stops are released.
                    if (job.Artifacts is { } stored)
                        while (stored.Count < finalStatus.EventCount)
                        {
                            var remainder = await Session.TraceSessionEventsAsync(stored.Count, false, 100, cleanupTimeout.Token).ConfigureAwait(false);
                            if (remainder.Events.Count == 0) break;
                            foreach (var evt in remainder.Events)
                            {
                                var raw = JsonSerializer.SerializeToNode(TraceSchema.ProjectEvent(evt, true, modules: maps))!.AsObject();
                                raw["run_id"] = job.RunId;
                                raw["snapshot_revision"] = recipe.SnapshotRevision;
                                raw["capture_complete"] = false;
                                raw["capture_error"] = "Profile capture unavailable after trace finalization released the stop";
                                raw["consistency"] = "unknown";
                                stored.Append(raw);
                                skippedCaptures++;
                            }
                        }
                }
                catch (Exception failure) { error = CombineDebugJobError(error, "Trace finalization: " + failure.Message); outcome = "failed"; }
            }
            if (ownedResources)
            {
                try
                {
                    // Cancellation can win the startup wait before its process has been opened.
                    // Reopen only a stop belonging to this job's tracked watch and stable identity.
                    if (_process is null && _connection is not null)
                    {
                        BreakpointHit? startup;
                        lock (_eventLock) startup = _stopped.Values.FirstOrDefault(hit => _vmOwnedWatches.Contains(hit.LogicalId) && hit.IsEarlyStop && hit.ProcessStartTimeTicks != 0);
                        if (startup is not null)
                            try { await OpenProcessAsync(startup.Pid, startup.ProcessStartTimeTicks, CancellationToken.None).ConfigureAwait(false); }
                            catch (Exception failure) { outcome = "failed"; error = CombineDebugJobError(error, "Startup stop recovery: " + failure.Message); }
                    }
                    var result = await CleanupVmTraceResourcesAsync(cleanupTimeout.Token).ConfigureAwait(false);
                    cleanup = result;
                    if (!result.Complete) { outcome = "failed"; error = CombineDebugJobError(error, "Cleanup incomplete; inspect remaining owned resources"); }
                }
                catch (Exception failure) { outcome = "failed"; error = CombineDebugJobError(error, "Cleanup: " + failure.Message); cleanup = new { complete = false, error = failure.Message, remaining_stops = GetStops([]) }; }
            }
            else cleanup = new { complete = true, reason = "No job resources acquired" };
            try
            {
                if (job.Artifacts is { } files)
                {
                    var count = files.Count;
                    var integrity = new JsonObject
                    {
                        ["event_count"] = count, ["trace_event_count"] = finalStatus?.EventCount ?? 0,
                        ["sequence_gap"] = finalStatus?.SequenceGap ?? false,
                        ["complete"] = outcome == "completed" && skippedCaptures == 0 && partialCaptures == 0 && finalStatus is { } status && status.EventCount == count && !status.SequenceGap,
                        ["incomplete_profile_captures"] = skippedCaptures,
                        ["partial_or_failed_snapshot_events"] = partialCaptures,
                        ["reason"] = error,
                    };
                    var header = JsonSerializer.SerializeToNode(TraceSchema.Build([], finalStatus is { } actual ? actual with { EventCount = 0 } :
                        new TraceSessionStatus(false, false, 0, false, 0, 0, error ?? "no_trace", 0, StatsAvailable: false), run, maps))!.AsObject();
                    if (header["integrity"] is JsonObject original)
                    {
                        foreach (var item in original.Where(item => item.Key is not ("event_count" or "expected_event_count" or "complete" or "sequence_gap")))
                            integrity[item.Key] = item.Value?.DeepClone();
                        if (original["complete"]?.GetValue<bool>() != true) integrity["complete"] = false;
                    }
                    if (finalStatus is null) integrity["unscoped_dropped_counter"] = null;
                    if (integrity["dropped_events_delta"]?.ToString() is { } delta && delta != "0") integrity["complete"] = false;
                    var reasons = integrity["reasons"] as JsonArray ?? new JsonArray();
                    if (outcome != "completed") reasons.Add(outcome);
                    if (finalStatus is { } expectedStatus ? expectedStatus.EventCount != count : count != 0)
                        reasons.Add("event_count_mismatch");
                    if (skippedCaptures != 0) reasons.Add("profile_capture_unavailable_after_stop");
                    if (partialCaptures != 0) reasons.Add("snapshot_read_incomplete");
                    if (integrity["reasons"] is null) integrity["reasons"] = reasons;
                    header["integrity"] = integrity.DeepClone();
                    header["capture_profile"] = JsonSerializer.SerializeToNode(recipe.Stages, DebugRecipeJson.Options);
                    header["breakpoint_install_results"] = JsonSerializer.SerializeToNode(job.BreakpointInstallResults);
                    header["snapshot_revision"] = recipe.SnapshotRevision;
                    header["parent_run_id"] = recipe.ParentRunId;
                    header["page_encoding"] = "sha256-relative-binary";
                    header["maps_revision"] = mapsRevision;
                    header["maps_source"] = "client_capture";
                    header["maps_revision_refs"] = JsonSerializer.SerializeToNode(Enumerable.Range(1, mapsRevision)
                        .Select(revision => new { revision, maps_ref = $"maps/revision-{revision:D6}.json" })
                        .Where(item => File.Exists(Path.Combine(files.DirectoryPath, item.maps_ref))).ToArray());
                    job.Update("finalizing", error: error, cleanup: cleanup, integrity: integrity);
                    files.Complete(header, new { job_id = job.Id, run_id = job.RunId, state = outcome, error, cleanup,
                        integrity, snapshot_revision = recipe.SnapshotRevision, parent_run_id = recipe.ParentRunId });
                }
            }
            catch (Exception failure)
            {
                outcome = "failed"; error = CombineDebugJobError(error, "Artifact writer: " + failure.Message);
                job.Update("finalizing", integrity: new { complete = false, client_write_failed = true, client_write_error = failure.Message,
                    event_count = job.Artifacts?.Count ?? 0, reasons = new[] { "client_write_failed" } });
            }
            finally
            {
                if (job.Artifacts is { } artifacts)
                    try { await artifacts.DisposeAsync().ConfigureAwait(false); }
                    catch (Exception failure) { outcome = "failed"; error = CombineDebugJobError(error, "Artifact close: " + failure.Message); }
            }
            job.Update(outcome, error: error, cleanup: cleanup);
            _debugJobOwner.Value = null;
        }
    }

    private static string CombineDebugJobError(string? current, string next) => current is null ? next : current + "; " + next;

    private async Task AssertDebugJobSessionAvailableAsync(CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (GetStops([]).Count != 0 || (_process is not null && (await Session.ListBreakpointsAsync(CancellationToken.None).ConfigureAwait(false)).Count != 0) ||
            (await Session.ListWatchesAsync(CancellationToken.None).ConfigureAwait(false)).Count != 0 ||
            (await Session.TraceSessionStatusAsync(CancellationToken.None).ConfigureAwait(false)).Active)
            throw new InvalidOperationException("Debug recipe requires no pre-existing stops, breakpoints, watches or active trace");
    }

    private async Task LaunchDebugRecipeTargetAsync(DebugRecipeJob job, KernelDbgLaunchProfile profile, TimeSpan timeout, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var watch = await AddWatchAsync(EarlyAttachWatchType.NativeExec, profile.Uid, checked((uint)timeout.TotalSeconds),
            Path.GetFileName(profile.Executable), false, CancellationToken.None).ConfigureAwait(false);
        lock (_eventLock) _vmOwnedWatches.Add(watch.Id);
        token.ThrowIfCancellationRequested();
        await Session.LaunchRootTargetAsync(profile.Executable, profile.Arguments ?? [], profile.WorkingDirectory,
            profile.Environment, profile.UseSetsid, profile.UseNohup, false, profile.StdoutPath, profile.StderrPath, CancellationToken.None).ConfigureAwait(false);
        await WaitForStartupStopAsync(watch.Id, false, timeout, [], token).ConfigureAwait(false);
        BreakpointHit startup;
        lock (_eventLock) startup = _stopped.Values.Single(hit => hit.LogicalId == watch.Id && hit.IsEarlyStop);
        job.BindTarget(startup.Pid, startup.ProcessStartTimeTicks);
        await OpenProcessAsync(startup.Pid, startup.ProcessStartTimeTicks, CancellationToken.None).ConfigureAwait(false);
        if (profile.PauseAt == "user_entry") await AdvanceToUserEntryAsync(startup, timeout, token).ConfigureAwait(false);
    }

    private async Task InstallDebugStageAsync(DebugRecipeJob job, DebugRecipeStage stage, Dictionary<uint, DebugRecipeBreakpoint> installed, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (stage.ClearPrevious)
        {
            foreach (var id in installed.Keys.ToArray()) await ClearBreakpointAsync(id, CancellationToken.None).ConfigureAwait(false);
            installed.Clear();
        }
        var result = await SetBreakpointBatchAsync(stage.Breakpoints.Select(item => item.Location with { CaptureProfile = null, Role = item.Role }).ToArray(), CancellationToken.None).ConfigureAwait(false);
        job.RecordBreakpointInstall(stage.Name, result);
        using var json = JsonDocument.Parse(McpJson.Serialize(result));
        var rows = json.RootElement.GetProperty("results").EnumerateArray().ToArray();
        var errors = new List<string>();
        for (var index = 0; index < rows.Length; index++)
        {
            if (rows[index].GetProperty("installed").GetBoolean()) installed[rows[index].GetProperty("breakpoint_id").GetUInt32()] = stage.Breakpoints[index];
            else errors.Add($"{stage.Breakpoints[index].Name}: {rows[index].GetProperty("error").GetString()}");
        }
        if (installed.Count == 0) throw new InvalidOperationException("No stage breakpoint installed: " + string.Join("; ", errors));
        _vmNativeTraceBreakpoints = [.. _vmNativeTraceBreakpoints.Union(installed.Keys)];
    }

    private async Task ResumeDebugJobStopsAsync(ulong? sequence, CancellationToken token)
    {
        BreakpointHit[] stops;
        lock (_eventLock) stops = _stopped.Values.Where(stop => sequence is null || stop.Sequence == sequence).ToArray();
        foreach (var stop in stops)
        {
            token.ThrowIfCancellationRequested();
            await Session.ResumeBreakpointAsync(stop.LogicalId, stop.Tid, BreakpointResumeAction.Continue, CancellationToken.None).ConfigureAwait(false);
            RetireStopEvent(stop);
        }
    }

    private async Task<TraceEvent> CaptureDebugJobEventAsync(TraceEvent evt, DebugRecipeBreakpoint breakpoint,
        DebugRecipe recipe, IReadOnlyList<MemoryRegion> maps, CancellationToken token)
    {
        BreakpointHit? stopped = null;
        for (var attempt = 0; attempt < 50; attempt++)
        {
            lock (_eventLock) stopped = _stopped.Values.FirstOrDefault(stop => stop.Sequence == evt.Sequence && stop.Tid == evt.Tid && stop.Pid == evt.Pid);
            if (stopped is not null) break;
            await Task.Delay(20, token).ConfigureAwait(false);
        }
        if (stopped is null || _process is not { } process || process.Pid != evt.Pid || process.StartTimeTicks != evt.ProcessStartTime)
            throw new InvalidOperationException("Capture rejected: event does not own a stopped thread with the current process identity");
        if (evt.ThreadStartTimeTicks != 0)
        {
            token.ThrowIfCancellationRequested();
            var thread = (await Session.ListThreadsAsync(CancellationToken.None).ConfigureAwait(false)).SingleOrDefault(item => item.Tid == evt.Tid);
            if (thread is null || thread.StartTimeTicks != evt.ThreadStartTimeTicks)
                throw new InvalidOperationException("Capture rejected: stopped TID identity exited or was reused");
        }
        var specs = new List<KernelDbgMemorySnapshotSpec>();
        if (breakpoint.CaptureProfile == "entry-full") specs.AddRange([new(Base: "sp", Length: 4096), new(Base: "tpidr_el0", Length: 4096), new(Base: "pc", Length: 4096)]);
        if (breakpoint.CaptureProfile == "external-call") specs.Add(new(Base: "sp", Length: 4096));
        specs.AddRange(breakpoint.Memory ?? []);
        specs.AddRange((recipe.Repairs ?? []).Where(repair => DebugRecipeJson.MatchesRepairTrigger(breakpoint, repair.Trigger)).SelectMany(repair => repair.Requests));
        DebugRecipeJson.ValidateMemory(specs);
        var snapshots = new List<TraceSnapshot>(evt.Snapshots);
        foreach (var spec in specs.Distinct())
        {
            token.ThrowIfCancellationRequested();
            var basis = spec.Address is not null ? McpJson.Address(spec.Address, "address") : spec.Base switch
            {
                "sp" => evt.Sp, "pc" => evt.Pc, "tpidr_el0" => evt.TpidrEl0,
                { } register => evt.Registers[int.Parse(register[1..])], _ => throw new InvalidDataException("Missing memory capture base"),
            };
            var address = basis;
            var length = spec.Length ?? (spec.Before + spec.After == 0 ? 4096 : spec.Before + spec.After);
            MemoryRegion? region = null;
            try
            {
                address = AddDebugJobOffset(basis, spec.Offset);
                foreach (var pointerOffset in spec.PointerOffsets ?? [])
                {
                    token.ThrowIfCancellationRequested();
                    var pointer = await Session.ReadMemoryAsync(address, 8, MemoryReadMethod.Kernel, CancellationToken.None).ConfigureAwait(false);
                    if (pointer.BytesRead != 8) throw new IOException($"Partial pointer read at {McpJson.Hex(address)}");
                    address = AddDebugJobOffset(System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian(pointer.Data), pointerOffset);
                }
                address = checked(address - (ulong)spec.Before);
                region = maps.FirstOrDefault(mapping => address >= mapping.Start && address < mapping.End);
                token.ThrowIfCancellationRequested();
                var read = await Session.ReadMemoryAsync(address, length, MemoryReadMethod.Kernel, CancellationToken.None).ConfigureAwait(false);
                snapshots.Add(new TraceSnapshot(address, region?.Start ?? 0, region?.End ?? 0, (uint)length, read.BytesRead,
                    read.BytesRead == length ? 0 : -1, region?.Permissions ?? "", region?.Path ?? "", read.Data));
            }
            catch (Exception failure) when (failure is not OperationCanceledException && _connectionError is null)
            { snapshots.Add(new TraceSnapshot(address, region?.Start ?? 0, region?.End ?? 0, (uint)length, 0, -1, region?.Permissions ?? "", region?.Path ?? "", [])); }
        }
        return evt with { Snapshots = snapshots };
    }

    internal static ulong AddDebugJobOffset(ulong address, long offset) => offset >= 0
        ? checked(address + (ulong)offset) : checked(address - ((ulong)(-(offset + 1)) + 1));
    private static string[]? DebugJobRegisters(DebugRecipeBreakpoint breakpoint)
    {
        var requested = breakpoint.Registers ?? (breakpoint.CaptureProfile == "dispatch-lite" ? ["x0", "x1", "x2", "x29", "x30"] : (string[]?)null);
        return breakpoint.Role == "external-call" || breakpoint.CaptureProfile == "external-call"
            ? [.. (requested ?? []).Union(Enumerable.Range(0, 9).Select(index => $"x{index}").Concat(["x29", "x30"]))]
            : requested;
    }
}

using System.Text.Json.Nodes;

namespace KernelDBG.Mcp.Server.Runtime;

internal sealed class DebugRecipeJob
{
    private readonly object _gate = new();
    private string _state = "queued";
    private string? _stage;
    private string? _error;
    private readonly List<object> _breakpointInstallResults = [];
    internal void RecordBreakpointInstall(string stage, object result)
    { lock (_gate) _breakpointInstallResults.Add(new { stage, result }); }
    internal object[] BreakpointInstallResults { get { lock (_gate) return _breakpointInstallResults.ToArray(); } }
    private object? _cleanup;
    private object? _integrity;
    private object? _disconnectedStops;
    private int? _targetPid;
    private ulong _targetStartTime;
    private string? _targetLossReason;
    private bool _userCancellation;
    internal readonly CancellationTokenSource Cancellation = new();
    internal readonly DebugRecipe Recipe;
    internal readonly string Id = Guid.NewGuid().ToString("N");
    internal readonly string RunId = Guid.NewGuid().ToString("N");
    internal Task Completion = Task.CompletedTask;
    internal DebugRecipeArtifacts? Artifacts;
    internal bool IsTerminal { get { lock (_gate) return _state is "completed" or "failed" or "cancelled"; } }
    internal DebugRecipeJob(DebugRecipe recipe) => Recipe = recipe;
    internal void BindTarget(int pid, ulong startTime)
    {
        lock (_gate)
        {
            if (_targetPid is not null && (_targetPid != pid || _targetStartTime != startTime))
                throw new InvalidOperationException("A debug job cannot change its bound target identity");
            _targetPid = pid; _targetStartTime = startTime;
        }
    }
    internal bool RecordTargetLoss(int pid, ulong startTime, string reason)
    {
        lock (_gate)
        {
            if (IsTerminal || _targetPid != pid || _targetStartTime != startTime) return false;
            _targetLossReason ??= reason;
        }
        Cancellation.Cancel();
        return true;
    }
    internal void RequestCancellation()
    {
        lock (_gate)
        {
            if (IsTerminal) return;
            _userCancellation = true;
            _state = "cancelling";
        }
        Cancellation.Cancel();
    }
    internal (string Outcome, string? Error) CancellationOutcome(bool traceStarted, bool deadlineElapsed, string? connectionError)
    {
        lock (_gate)
        {
            if (connectionError is not null) return ("failed", connectionError);
            if (_userCancellation) return ("cancelled", "Cancellation requested");
            if (_targetLossReason is not null)
                return traceStarted && Recipe.TargetExitPolicy == "complete" ? ("completed", null) : ("failed", _targetLossReason);
            return deadlineElapsed && traceStarted ? ("completed", null) : ("cancelled", "Cancellation requested");
        }
    }
    internal void RecordDisconnectedStops(object stops) { lock (_gate) _disconnectedStops = stops; }
    internal void Update(string state, string? stage = null, string? error = null, object? cleanup = null, object? integrity = null)
    {
        lock (_gate)
        {
            _state = state; _stage = stage ?? _stage; _error = error ?? _error;
            _cleanup = cleanup ?? _cleanup; _integrity = integrity ?? _integrity;
        }
    }
    internal object Snapshot(int sinceCursor = 0, object? ownedStops = null)
    {
        lock (_gate)
        {
            var count = Artifacts?.Count ?? 0;
            return new { job_id = Id, run_id = RunId, recipe_name = Recipe.Name, state = _state, stage = _stage,
                event_count = count, new_events = Math.Max(0, count - Math.Max(0, sinceCursor)), next_cursor = count,
                snapshot_revision = Recipe.SnapshotRevision, parent_run_id = Recipe.ParentRunId,
                target = _targetPid is null ? null : new { pid = _targetPid.Value, process_start_time_ticks = _targetStartTime.ToString() },
                output_directory = Artifacts?.DirectoryPath, output_path = Artifacts is { } files && File.Exists(files.ExportPath) ? files.ExportPath : null,
                resources = new { disk_bytes = Artifacts?.BytesWritten ?? 0, disk_quota_bytes = Recipe.DiskQuotaBytes,
                    retention_policy = "stream", index_entries = count },
                integrity = _integrity, cleanup = _cleanup, error = _error, owned_stops = ownedStops,
                last_known_stops_at_disconnect = _disconnectedStops,
                breakpoint_install_results = _breakpointInstallResults.ToArray(),
                next_action = _state switch { "completed" => "kerneldbg_job_export", "failed" => "inspect error, cleanup and owned_stops; correct recipe and start a new run", "cancelled" => "inspect cleanup before starting a new run", _ => "kerneldbg_job_status or kerneldbg_job_cancel" } };
        }
    }
}

internal sealed class DebugRecipeStageScheduler(DebugRecipe recipe)
{
    internal int Index { get; private set; }
    private int _hits;
    internal DebugRecipeStage Current => recipe.Stages[Index];
    internal bool Observe(string breakpoint)
    {
        if (Current.Trigger is not null && Current.Trigger != breakpoint) return false;
        if (!Current.Breakpoints.Any(item => item.Name == breakpoint)) return false;
        return ++_hits >= Current.TriggerHits;
    }
    internal bool Advance()
    {
        if (Index + 1 == recipe.Stages.Length) return false;
        Index++; _hits = 0; return true;
    }
}

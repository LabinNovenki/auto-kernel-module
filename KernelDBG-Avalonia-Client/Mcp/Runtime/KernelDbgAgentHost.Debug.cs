using KernelDBG.Avalonia.Client.Models;

namespace KernelDBG.Mcp.Server.Runtime;

public sealed partial class KernelDbgAgentHost
{
    public async Task<BreakpointRecord> SetBreakpointAsync(
        ulong address, BreakpointType type, uint length, bool allThreads,
        int? tid, ulong? threadStartTime, CancellationToken cancellationToken)
    {
        EnsureProcessOpen();
        using var operation = EnterExclusiveOperation("breakpoint install");
        if (tid is null)
            return await Session.SetBreakpointAsync(address, type, length, allThreads, CancellationToken.None).ConfigureAwait(false);
        if (type != BreakpointType.Execute || length != 4 || allThreads)
            throw new InvalidOperationException("A TID-specific breakpoint currently supports only a 4-byte execute breakpoint");
        var identity = threadStartTime;
        if (identity is null)
            identity = (await Session.ListThreadsAsync(cancellationToken).ConfigureAwait(false))
                .SingleOrDefault(thread => thread.Tid == tid.Value)?.StartTimeTicks
                ?? throw new InvalidOperationException($"TID {tid} does not belong to the selected process");
        return await Session.SetThreadBreakpointAsync(tid.Value, identity.Value, address, CancellationToken.None).ConfigureAwait(false);
    }

    public Task<IReadOnlyList<BreakpointRecord>> ListBreakpointsAsync(CancellationToken cancellationToken)
    {
        EnsureProcessOpen();
        return Session.ListBreakpointsAsync(cancellationToken);
    }

    public async Task ClearBreakpointAsync(uint logicalId, CancellationToken cancellationToken)
    {
        EnsureProcessOpen();
        using var operation = EnterExclusiveOperation("breakpoint clear");
        await Session.ClearBreakpointAsync(logicalId, CancellationToken.None).ConfigureAwait(false);
    }

    public async Task ContinueAsync(uint? logicalId, int tid, CancellationToken cancellationToken)
    {
        EnsureProcessOpen();
        var stopId = ResolveStoppedLogicalId(logicalId, tid);
        using var operation = EnterExclusiveOperation("continue");
        await Session.ResumeBreakpointAsync(stopId, tid, BreakpointResumeAction.Continue, cancellationToken).ConfigureAwait(false);
        lock (_eventLock) _stopped.Remove((stopId, tid));
    }

    public async Task StepAsync(uint? logicalId, int tid, CancellationToken cancellationToken)
    {
        EnsureProcessOpen();
        var stopId = ResolveStoppedLogicalId(logicalId, tid);
        using var operation = EnterExclusiveOperation("single step");
        await Session.ResumeBreakpointAsync(stopId, tid, BreakpointResumeAction.SingleStep, cancellationToken).ConfigureAwait(false);
        lock (_eventLock) _stopped.Remove((stopId, tid));
    }

    public async Task<BreakpointHit> StepManyAsync(uint? logicalId, int tid, int count, ulong? untilAddress, CancellationToken cancellationToken)
    {
        EnsureProcessOpen();
        if (count is < 1 or > 1_000) throw new ArgumentOutOfRangeException(nameof(count), "count must be between 1 and 1000");
        var stopId = ResolveStoppedLogicalId(logicalId, tid);
        BreakpointHit? last = null;
        for (var index = 0; index < count; index++)
        {
            await StepAsync(stopId, tid, cancellationToken).ConfigureAwait(false);
            last = await WaitForStopAsync(stopId, tid, TimeSpan.FromSeconds(10), cancellationToken).ConfigureAwait(false);
            if (untilAddress is not null && last.Pc == untilAddress.Value) break;
        }
        return last ?? throw new InvalidOperationException("No instruction was stepped");
    }

    public async Task ResumeWithRegistersAsync(
        uint? logicalId, int tid, BreakpointResumeAction action,
        IReadOnlyList<ulong>? registers, ulong? pc, ulong? sp, ulong? pstate,
        IReadOnlyDictionary<string, ulong>? registerDelta,
        bool confirmed, CancellationToken cancellationToken)
    {
        EnsureProcessOpen();
        if (!confirmed) throw new InvalidOperationException("Register mutation requires confirm_register_write=true");
        var stopId = ResolveStoppedLogicalId(logicalId, tid);
        var values = registers?.ToArray();
        ulong? resolvedPc = pc, resolvedSp = sp, resolvedPstate = pstate;
        if (registerDelta is not null)
        {
            var stopped = GetStoppedHit(stopId, tid);
            var current = stopped.GeneralRegisterRows.ToDictionary(row => row.Name, row => McpJson.Address(row.Value, row.Name), StringComparer.OrdinalIgnoreCase);
            values ??= Enumerable.Range(0, 31).Select(index => current.TryGetValue($"X{index}", out var value) ? value : throw new InvalidOperationException("The stop event does not include a complete general-register snapshot")).ToArray();
            resolvedPc ??= stopped.Pc;
            resolvedSp ??= stopped.Sp;
            resolvedPstate ??= current.TryGetValue("PSTATE", out var state) ? state : throw new InvalidOperationException("The stop event does not include PSTATE");
            foreach (var (name, value) in registerDelta)
            {
                var normalized = name.Trim().ToLowerInvariant();
                if (normalized is "pc") { resolvedPc = value; continue; }
                if (normalized is "sp") { resolvedSp = value; continue; }
                if (normalized is "pstate" or "nzcv") { resolvedPstate = value; continue; }
                if (!normalized.StartsWith('x') || !int.TryParse(normalized[1..], out var index) || index is < 0 or > 30)
                    throw new ArgumentException($"Unsupported register delta '{name}'; use x0..x30, pc, sp or pstate", nameof(registerDelta));
                values[index] = value;
            }
        }
        if (values is null || values.Length != 31 || resolvedPc is null || resolvedSp is null || resolvedPstate is null)
            throw new ArgumentException("Provide all registers, pc, sp and pstate, or provide register_delta while the stop snapshot includes registers");
        using var operation = EnterExclusiveOperation("register resume");
        await Session.ResumeStoppedWithRegistersAsync(stopId, tid, action, values, resolvedPc.Value, resolvedSp.Value, resolvedPstate.Value, CancellationToken.None).ConfigureAwait(false);
        lock (_eventLock) _stopped.Remove((stopId, tid));
    }

    public IReadOnlyList<object> GetStops(IEnumerable<string>? registerNames = null)
    {
        lock (_eventLock) return _stopped.Values.OrderBy(value => value.Sequence).Select(value => ProjectHit(value, registerNames)).ToArray();
    }

    private uint ResolveStoppedLogicalId(uint? logicalId, int tid)
    {
        lock (_eventLock)
        {
            if (logicalId is { } specified)
            {
                if (_stopped.ContainsKey((specified, tid))) return specified;
                throw new InvalidOperationException($"TID {tid} is not stopped for logical_id {specified}");
            }
            var matches = _stopped.Values.Where(hit => hit.Tid == tid).Select(hit => hit.LogicalId).Distinct().ToArray();
            return matches.Length switch
            {
                1 => matches[0],
                0 => throw new InvalidOperationException($"TID {tid} is not currently stopped by KernelDBG"),
                _ => throw new InvalidOperationException($"TID {tid} has multiple stopped events; specify logical_id"),
            };
        }
    }

    private BreakpointHit GetStoppedHit(uint logicalId, int tid)
    {
        lock (_eventLock)
            return _stopped.TryGetValue((logicalId, tid), out var hit)
                ? hit
                : throw new InvalidOperationException($"TID {tid} is not stopped for logical_id {logicalId}");
    }

    public async Task<BreakpointHit> WaitForStopAsync(uint? logicalId, int? tid, TimeSpan timeout, CancellationToken cancellationToken)
    {
        EnsureConnected();
        var deadline = DateTime.UtcNow + timeout;
        while (true)
        {
            Task changed;
            lock (_eventLock)
            {
                var index = _events.FindIndex(hit => hit.IsStopped &&
                    (logicalId is null || hit.LogicalId == logicalId) &&
                    (tid is null || hit.Tid == tid));
                if (index >= 0)
                {
                    var hit = _events[index];
                    _events.RemoveAt(index);
                    return hit;
                }
                changed = _eventChanged.Task;
            }
            EnsureConnected();
            var remaining = deadline - DateTime.UtcNow;
            if (remaining <= TimeSpan.Zero) throw new TimeoutException("No matching KernelDBG stop event arrived before the timeout");
            await changed.WaitAsync(remaining, cancellationToken).ConfigureAwait(false);
        }
    }

    public async Task<EarlyAttachRule> AddWatchAsync(
        EarlyAttachWatchType type, uint? uid, uint timeoutSeconds, string pattern,
        bool allowExternalDebugger, CancellationToken cancellationToken)
    {
        EnsureConnected();
        using var operation = EnterExclusiveOperation("startup watch add");
        return await Session.AddWatchAsync(type, uid ?? uint.MaxValue, checked(timeoutSeconds * 1000), pattern,
            allowExternalDebugger, cancellationToken).ConfigureAwait(false);
    }

    public Task<IReadOnlyList<EarlyAttachRule>> ListWatchesAsync(CancellationToken cancellationToken)
    {
        EnsureConnected();
        return Session.ListWatchesAsync(cancellationToken);
    }

    public async Task ClearWatchAsync(uint id, CancellationToken cancellationToken)
    {
        EnsureConnected();
        using var operation = EnterExclusiveOperation("startup watch clear");
        await Session.ClearWatchAsync(id, cancellationToken).ConfigureAwait(false);
    }

    public async Task<object> WaitForStartupStopAsync(uint logicalId, bool openProcess, TimeSpan timeout, IEnumerable<string>? registerNames, CancellationToken cancellationToken)
    {
        var hit = await WaitForStopAsync(logicalId, null, timeout, cancellationToken).ConfigureAwait(false);
        if (!hit.IsEarlyStop) throw new InvalidOperationException($"Breakpoint {logicalId} stopped for a non-startup reason");
        var healthFailure = !hit.IsStopped || hit.IsAutoResumed || hit.IsExternalDebuggerHandoff
            ? "Startup watch did not retain execution control of the target thread"
            : hit.ProcessStartTimeTicks == 0
                ? "Startup watch did not include a stable process identity"
                : hit.SequenceGap ? "KernelDBG event stream has a sequence gap; refusing to trust the startup stop" : null;
        if (healthFailure is not null)
        {
            if (hit.IsStopped) await RecoverStartupStopAsync(hit).ConfigureAwait(false);
            throw new InvalidOperationException(healthFailure);
        }
        ProcessMetadata? process = null;
        if (openProcess)
        {
            try
            {
                process = await OpenProcessAsync(hit.Pid, hit.ProcessStartTimeTicks, cancellationToken).ConfigureAwait(false);
                process = await Session.GetProcessMetadataAsync(cancellationToken).ConfigureAwait(false);
                lock (_eventLock) _stopped[(hit.LogicalId, hit.Tid)] = hit;
            }
            catch
            {
                await RecoverStartupStopAsync(hit).ConfigureAwait(false);
                throw;
            }
        }
        return new
        {
            hit = ProjectHit(hit, registerNames),
            process = process is null ? null : ProjectProcess(process),
            exec_identity = process is null ? null : new
            {
                executable = process.Executable,
                process_start_time_ticks = process.StartTimeTicks.ToString(),
                process.Pid,
                process.CommandLine,
            },
        };
    }

    public async Task<object> LaunchAndWaitForStartupAsync(
        string executable, IReadOnlyList<string> arguments, uint? uid, TimeSpan timeout,
        IEnumerable<string>? registerNames, CancellationToken cancellationToken)
    {
        EnsureConnected();
        var pattern = Path.GetFileName(executable);
        if (string.IsNullOrWhiteSpace(pattern)) throw new ArgumentException("executable must have a basename", nameof(executable));
        var watch = await AddWatchAsync(EarlyAttachWatchType.NativeExec, uid,
            checked((uint)Math.Clamp((int)Math.Ceiling(timeout.TotalSeconds), 1, 300)), pattern, false, cancellationToken).ConfigureAwait(false);
        try
        {
            var launch = await Session.LaunchRootTargetAsync(executable, arguments, cancellationToken).ConfigureAwait(false);
            var stopped = await WaitForStartupStopAsync(watch.Id, true, timeout, registerNames, cancellationToken).ConfigureAwait(false);
            return new { watch = new { logical_id = watch.Id, pattern = watch.Pattern }, launch = new { launcher_pid = launch.LauncherPid, launch.Stdout, launch.Stderr }, stopped };
        }
        catch
        {
            try { await ClearWatchAsync(watch.Id, CancellationToken.None).ConfigureAwait(false); } catch { }
            throw;
        }
    }

    private async Task RecoverStartupStopAsync(BreakpointHit hit)
    {
        var recovered = false;
        var processes = await Session.ListProcessesAsync(false, CancellationToken.None).ConfigureAwait(false);
        var target = processes.SingleOrDefault(process => process.Pid == hit.Pid &&
            (hit.ProcessStartTimeTicks == 0 || process.StartTimeTicks == hit.ProcessStartTimeTicks));
        if (target is not null)
        {
            await Session.OpenProcessAsync(target.Pid, target.StartTimeTicks, CancellationToken.None).ConfigureAwait(false);
            await Session.ResumeBreakpointAsync(hit.LogicalId, hit.Tid,
                BreakpointResumeAction.Continue, CancellationToken.None).ConfigureAwait(false);
            recovered = true;
        }
        if (recovered)
            lock (_eventLock) _stopped.Remove((hit.LogicalId, hit.Tid));
    }

    public async Task<object> InjectLibraryAsync(string devicePath, ulong knownPc, bool confirmed, TimeSpan timeout, CancellationToken cancellationToken)
    {
        EnsureProcessOpen();
        if (!confirmed) throw new InvalidOperationException("Library injection requires confirm_injection=true");
        using var operation = EnterExclusiveOperation("library injection");
        if (knownPc != 0)
            throw new NotSupportedException("Injection from an already stopped PC is disabled because the existing bridge path would wait on a second breakpoint that cannot be hit. Use known_pc=0 with a running syscall-blocked main thread.");
        var result = await Session.InjectLibraryAsync(devicePath, 0, cancellationToken).ConfigureAwait(false);
        BreakpointHit? hit = null;
        try
        {
            hit = await WaitForStopAsync(result.LogicalId, null, timeout, cancellationToken).ConfigureAwait(false);
            await Session.ClearBreakpointAsync(result.LogicalId, CancellationToken.None).ConfigureAwait(false);
            await Session.ResumeWithRegsAsync(result.BpHandle, result.TrampolineEntry, CancellationToken.None).ConfigureAwait(false);
            lock (_eventLock) _stopped.Remove((result.LogicalId, hit.Tid));
            return new
            {
                injection = new
                {
                    trampoline_va = McpJson.Hex(result.TrampolineVa),
                    dlopen_va = McpJson.Hex(result.DlopenVa),
                    bp_handle = result.BpHandle,
                    inject_fd = result.InjectFd,
                    linker_base = McpJson.Hex(result.LinkerBase),
                    from_fd = result.FromFd,
                    trampoline_entry = McpJson.Hex(result.TrampolineEntry),
                    logical_id = result.LogicalId,
                },
                stop = ProjectHit(hit),
                warning = "The existing injection path is experimental; verify target logs and loaded maps.",
            };
        }
        catch
        {
            try { await Session.ClearBreakpointAsync(result.LogicalId, CancellationToken.None).ConfigureAwait(false); } catch { }
            if (hit is not null) await ReleaseStopAsync(result.LogicalId, hit.Tid).ConfigureAwait(false);
            throw;
        }
    }
}

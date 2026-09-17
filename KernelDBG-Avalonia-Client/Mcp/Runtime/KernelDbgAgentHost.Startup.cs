using KernelDBG.Avalonia.Client.Models;
using KernelDBG.Avalonia.Client.Infrastructure.Protocol;

namespace KernelDBG.Mcp.Server.Runtime;

public sealed partial class KernelDbgAgentHost
{
    private async Task<object> AdvanceToUserEntryAsync(BreakpointHit execStop, TimeSpan timeout, CancellationToken token)
    {
        using var operation = EnterExclusiveOperation("pause at user entry");
        var entry = await Session.GetUserEntryAsync(token).ConfigureAwait(false);
        var entryStop = execStop;
        if (execStop.Pc != entry)
        {
            var bp = await SetBreakpointAsync(entry, BreakpointType.Execute, 4, false, execStop.Tid, null, token).ConfigureAwait(false);
            lock (_eventLock) _vmOwnedBreakpoints[bp.Id] = new(McpJson.Hex(entry), AllThreads: false, Role: "user_entry");
            await ContinueStopAsync(StopId(execStop), execStop.Tid, token).ConfigureAwait(false);
            try { entryStop = await WaitForStopAsync(bp.Id, execStop.Tid, timeout, token).ConfigureAwait(false); }
            catch (TimeoutException error) { throw new TimeoutException($"Target did not reach ELF AT_ENTRY {McpJson.Hex(entry)} before timeout; use pauseAt=exec and a scoped module-load wait to inspect earlier initialization", error); }
            if (!entryStop.IsStopped || entryStop.Pc != entry || entryStop.ProcessStartTimeTicks != Process!.StartTimeTicks)
                throw new InvalidOperationException("User entry did not retain a matching process stop");
            await ClearBreakpointAsync(bp.Id, CancellationToken.None).ConfigureAwait(false);
        }
        return new { hit = ProjectHit(entryStop, ["x0", "x1", "pstate"]), user_entry = McpJson.Hex(entry), process = ProjectProcess(Process!) };
    }

    public async Task<object> AttachWaitModuleAsync(int? pid, string? processName, string module,
        KernelDbgBreakpointSpec[]? breakpoints, TimeSpan timeout, CancellationToken token, bool resumeStartupStop = false)
    {
        EnsureConnected();
        if ((pid is null) == string.IsNullOrWhiteSpace(processName))
            throw new ArgumentException("Specify exactly one of pid or process_name");
        if (string.IsNullOrWhiteSpace(module) || module.Contains('/') || module.Length >= 128)
            throw new ArgumentException("module must be a module basename (for example libfoo.so)");
        if (breakpoints is { Length: > BreakpointLimits.BatchRequestSize }) throw new ArgumentException("Maximum batch request size is 64");
        using var operation = EnterExclusiveOperation("attach and wait for module");
        var deadline = DateTime.UtcNow + timeout;
        ProcessSummary target;
        while (true)
        {
            var processes = await Session.ListProcessesAsync(false, token).ConfigureAwait(false);
            var matches = processes.Where(p => pid is not null ? p.Pid == pid :
                p.Name == processName || p.CommandLine.Split('\0', ' ')[0].Split('/').Last() == processName).ToArray();
            if (matches.Length > 1) throw new InvalidOperationException("Process name is ambiguous; specify pid");
            if (matches.Length == 1) { target = matches[0]; break; }
            if (DateTime.UtcNow >= deadline) throw new TimeoutException("Process did not appear before timeout");
            await Task.Delay(25, token).ConfigureAwait(false);
        }
        await OpenProcessAsync(target.Pid, target.StartTimeTicks, token).ConfigureAwait(false);
        var watch = await Session.AddScopedModuleWatchAsync(target.Pid, target.StartTimeTicks, module,
            checked((uint)Math.Clamp((deadline - DateTime.UtcNow).TotalMilliseconds, 1000, 300000)), token).ConfigureAwait(false);
        lock (_eventLock) _vmOwnedWatches.Add(watch.Id);
        var cleared = false;
        var completed = false;
        var matched = false;
        try
        {
            // Register first, then inspect maps: loading between these steps is still caught.
            var regions = await Session.ListMemoryRegionsAsync(token).ConfigureAwait(false);
            var loaded = regions.Any(region => region.Path.Split('/').Last() == module);
            if (loaded)
            {
                matched = await Session.ClearWatchStatusAsync(watch.Id, CancellationToken.None).ConfigureAwait(false);
                cleared = true;
            }
            BreakpointHit? stop;
            lock (_eventLock) stop = _stopped.Values.FirstOrDefault(hit => hit.LogicalId == watch.Id);
            if (!loaded || matched || stop is not null)
            {
                if (!loaded && stop is null && resumeStartupStop)
                {
                    BreakpointHit[] startupStops;
                    lock (_eventLock) startupStops = _stopped.Values.Where(hit => hit.Pid == target.Pid &&
                        (hit.IsEarlyStop || (_vmOwnedBreakpoints.TryGetValue(hit.LogicalId, out var spec) && spec.Role == "user_entry"))).ToArray();
                    foreach (var startup in startupStops)
                        await ContinueStopAsync(StopId(startup), startup.Tid, token).ConfigureAwait(false);
                }
                stop ??= await WaitForStopAsync(watch.Id, null, deadline - DateTime.UtcNow, token).ConfigureAwait(false);
                if (!stop.IsStopped || stop.Pid != target.Pid || stop.ProcessStartTimeTicks != target.StartTimeTicks)
                    throw new InvalidOperationException("Module load did not retain a matching process stop");
            }
            object? result = breakpoints is { Length: > 0 }
                ? await SetBreakpointBatchAsync(breakpoints.Select(bp => bp with { Module = bp.Module ?? module }).ToArray(), token).ConfigureAwait(false) : null;
            completed = true;
            return new { process = ProjectProcess(Process!), module, module_state = stop is null ? "already_loaded" : "load_stopped",
                paused_by_this_operation = stop is not null, stop = stop is null ? null : ProjectHit(stop), current_stops = GetStops(), breakpoints = result,
                guarantee = "watch-before-maps-check; already_loaded does not imply a startup pause" };
        }
        finally
        {
            // Clearing the rule preserves an already reported stop until explicit continue.
            try
            {
                if (!cleared) matched = await Session.ClearWatchStatusAsync(watch.Id, CancellationToken.None).ConfigureAwait(false);
                if (!completed && matched)
                {
                    BreakpointHit? stop;
                    lock (_eventLock) stop = _stopped.Values.FirstOrDefault(hit => hit.LogicalId == watch.Id);
                    stop ??= await WaitForStopAsync(watch.Id, null, TimeSpan.FromSeconds(3), CancellationToken.None).ConfigureAwait(false);
                    await RecoverStartupStopAsync(stop).ConfigureAwait(false);
                }
            }
            catch (BridgeResponseException error) when (error.Status == -2) { } // expired rule already retired
            lock (_eventLock) _vmOwnedWatches.Remove(watch.Id);
        }
    }
}

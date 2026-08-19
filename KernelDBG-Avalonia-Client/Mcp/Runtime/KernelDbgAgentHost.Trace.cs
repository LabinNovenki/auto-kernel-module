using KernelDBG.Avalonia.Client.Infrastructure.Adb;
using KernelDBG.Avalonia.Client.Models;
using KernelDBG.Avalonia.Client.Services;

namespace KernelDBG.Mcp.Server.Runtime;

public sealed partial class KernelDbgAgentHost
{
    public async Task<object> StartTraceAsync(KernelDbgTraceOptions options, CancellationToken cancellationToken)
    {
        EnsureProcessOpen();
        await _stateGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_traceJob is { IsTerminal: false }) throw new InvalidOperationException("A KernelDBG Trace job is already running");
            if (Interlocked.CompareExchange(ref _exclusiveOperation, 1, 0) != 0)
                throw new InvalidOperationException("Another target-mutating operation is active");
            try
            {
                lock (_eventLock)
                {
                    if (_stopped.Count != 0)
                        throw new InvalidOperationException("Trace requires no pre-existing stopped threads; continue them first");
                }
                if ((await Session.ListBreakpointsAsync(cancellationToken).ConfigureAwait(false)).Count != 0)
                    throw new InvalidOperationException("Trace requires all user breakpoints to be cleared first");
                if ((await Session.ListWatchesAsync(cancellationToken).ConfigureAwait(false)).Count != 0)
                    throw new InvalidOperationException("Trace requires all startup watches to be cleared first");
                _traceJob = new KernelDbgTraceJob(this, options, _logger, () => Volatile.Write(ref _exclusiveOperation, 0));
                _traceJob.Start();
                return _traceJob.Snapshot();
            }
            catch
            {
                Volatile.Write(ref _exclusiveOperation, 0);
                throw;
            }
        }
        finally { _stateGate.Release(); }
    }

    public object TraceStatus(string? jobId)
    {
        var job = _traceJob ?? throw new InvalidOperationException("No Trace job exists");
        if (jobId is not null && !job.Id.Equals(jobId, StringComparison.OrdinalIgnoreCase))
            throw new KeyNotFoundException($"Trace job {jobId} does not exist");
        return job.Snapshot();
    }

    public async Task<object> WaitTraceAsync(string jobId, TimeSpan timeout, CancellationToken cancellationToken)
    {
        var job = _traceJob ?? throw new InvalidOperationException("No Trace job exists");
        if (!job.Id.Equals(jobId, StringComparison.OrdinalIgnoreCase)) throw new KeyNotFoundException($"Trace job {jobId} does not exist");
        await job.WaitAsync(timeout, cancellationToken).ConfigureAwait(false);
        return job.Snapshot();
    }

    public object CancelTrace(string jobId)
    {
        var job = _traceJob ?? throw new InvalidOperationException("No Trace job exists");
        if (!job.Id.Equals(jobId, StringComparison.OrdinalIgnoreCase)) throw new KeyNotFoundException($"Trace job {jobId} does not exist");
        job.Cancel();
        return job.Snapshot();
    }

    internal async Task CommitTraceStateAndResumeAsync(
        uint logicalId, int tid, BreakpointResumeAction action,
        TraceMachineState state, IReadOnlyList<TraceMemoryWrite> writes,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var originals = new List<TraceMemoryWrite>(writes.Count);
        foreach (var write in writes)
        {
            var original = await Session.ReadMemoryAsync(write.Address, write.Data.Length,
                MemoryReadMethod.Kernel, cancellationToken).ConfigureAwait(false);
            if (original.BytesRead != (uint)write.Data.Length) throw new IOException($"Short read at {McpJson.Hex(write.Address)} before Trace commit");
            if (write.ExpectedData is not null && !original.Data.AsSpan().SequenceEqual(write.ExpectedData))
                throw new InvalidOperationException($"Memory at {McpJson.Hex(write.Address)} changed concurrently; Trace commit was rejected");
            originals.Add(new TraceMemoryWrite(write.Address, original.Data));
        }
        var written = 0;
        try
        {
            for (; written < writes.Count; written++)
                await Session.WriteMemoryAsync(writes[written].Address, writes[written].Data, CancellationToken.None).ConfigureAwait(false);
            await Session.ResumeStoppedWithRegistersAsync(logicalId, tid, action,
                state.Registers, state.Pc, state.Sp, state.Pstate, CancellationToken.None).ConfigureAwait(false);
            lock (_eventLock) _stopped.Remove((logicalId, tid));
        }
        catch
        {
            for (var index = written - 1; index >= 0; index--)
            {
                try { await Session.WriteMemoryAsync(originals[index].Address, originals[index].Data, CancellationToken.None).ConfigureAwait(false); }
                catch { }
            }
            throw;
        }
    }

    internal static TraceMachineState ToMachineState(BreakpointHit hit)
    {
        var values = hit.GeneralRegisterRows.ToDictionary(value => value.Name,
            value => McpJson.Address(value.Value, value.Name), StringComparer.OrdinalIgnoreCase);
        var registers = Enumerable.Range(0, 31).Select(index =>
            values.TryGetValue($"X{index}", out var value) ? value : throw new InvalidDataException($"Stop event does not contain X{index}")).ToArray();
        if (!values.TryGetValue("PSTATE", out var pstate)) throw new InvalidDataException("Stop event does not contain PSTATE");
        return new TraceMachineState(registers, hit.Pc, hit.Sp, pstate);
    }

    internal async Task UploadFileAsync(string localPath, string devicePath, CancellationToken cancellationToken)
    {
        var connection = _connection ?? throw new InvalidOperationException("No device is connected");
        var adb = await AdbClient.CreateAsync(cancellationToken).ConfigureAwait(false);
        await adb.PushAsync(connection.Device.Serial, localPath, devicePath, cancellationToken).ConfigureAwait(false);
    }

    internal async Task ReleaseStopAsync(uint logicalId, int tid)
    {
        for (var attempt = 0; attempt < 50; attempt++)
        {
            try
            {
                await Session.ResumeBreakpointAsync(logicalId, tid, BreakpointResumeAction.Continue).ConfigureAwait(false);
                lock (_eventLock) _stopped.Remove((logicalId, tid));
                return;
            }
            catch when (attempt < 49) { await Task.Delay(100).ConfigureAwait(false); }
            catch { return; }
        }
    }
}

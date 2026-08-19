using KernelDBG.Avalonia.Client.Models;
using KernelDBG.Avalonia.Client.Services;
using Microsoft.Extensions.Logging;

namespace KernelDBG.Mcp.Server.Runtime;

public sealed record KernelDbgTraceOptions(
    string ElfPath,
    string OutputPath,
    string? DeviceOutputPath,
    string PythonExecutable,
    string StartAddress,
    string EndAddress,
    string LoadBias,
    int Tid,
    ulong? ThreadStartTimeTicks,
    long MaximumInstructions,
    bool ConfirmExecution,
    bool ConfirmLargeOutput);

internal sealed class KernelDbgTraceJob
{
    private const long ConfirmationThresholdBytes = 256L * 1024 * 1024;
    private readonly KernelDbgAgentHost _host;
    private readonly KernelDbgTraceOptions _options;
    private readonly ILogger _logger;
    private readonly Action _releaseExecutionControl;
    private readonly CancellationTokenSource _cancellation = new();
    private readonly object _sync = new();
    private Task? _task;
    private string _state = "created";
    private string _status = "Trace job created";
    private string? _error;
    private string? _reason;
    private long _instructionCount;
    private long _bytesWritten;
    private DateTimeOffset? _startedAt;
    private DateTimeOffset? _finishedAt;

    public KernelDbgTraceJob(KernelDbgAgentHost host, KernelDbgTraceOptions options, ILogger logger, Action releaseExecutionControl)
    {
        _host = host;
        _options = options;
        _logger = logger;
        _releaseExecutionControl = releaseExecutionControl;
    }

    public string Id { get; } = Guid.NewGuid().ToString("N");
    public bool IsTerminal { get { lock (_sync) return _state is "completed" or "failed" or "cancelled"; } }

    public void Start()
    {
        lock (_sync)
        {
            if (_task is not null) throw new InvalidOperationException("Trace job is already started");
            _state = "running";
            _startedAt = DateTimeOffset.UtcNow;
            _task = Task.Run(RunAsync);
        }
    }

    public void Cancel()
    {
        lock (_sync)
        {
            if (_state is "completed" or "failed" or "cancelled") return;
            _status = "Cancellation requested; recovering target execution control";
        }
        _cancellation.Cancel();
    }

    public object Snapshot()
    {
        lock (_sync)
        {
            return new
            {
                job_id = Id,
                state = _state,
                status = _status,
                error = _error,
                reason = _reason,
                instruction_count = _instructionCount,
                bytes_written = _bytesWritten,
                output_path = _options.OutputPath,
                device_output_path = _options.DeviceOutputPath,
                estimated_max_bytes = Math.Max(0, _options.MaximumInstructions) * 512L,
                started_at = _startedAt,
                finished_at = _finishedAt,
            };
        }
    }

    public async Task WaitAsync(TimeSpan timeout, CancellationToken cancellationToken)
    {
        Task task;
        lock (_sync) task = _task ?? throw new InvalidOperationException("Trace job has not started");
        await task.WaitAsync(timeout, cancellationToken).ConfigureAwait(false);
    }

    public async Task<bool> WaitQuietlyAsync(TimeSpan timeout)
    {
        try
        {
            await WaitAsync(timeout, CancellationToken.None).ConfigureAwait(false);
            return true;
        }
        catch { return false; }
    }

    private async Task RunAsync()
    {
        string terminalState = "completed";
        string terminalStatus = "Trace completed";
        string? terminalError = null;
        uint? armedBreakpointId = null;
        uint? activeStopId = null;
        ThreadInfo? thread = null;
        try
        {
            if (!_options.ConfirmExecution)
                throw new InvalidOperationException("Trace changes the real target state and requires confirm_execution=true");
            var elfPath = Path.GetFullPath(_options.ElfPath);
            if (!File.Exists(elfPath)) throw new FileNotFoundException("Trace ELF was not found", elfPath);
            var outputPath = Path.GetFullPath(_options.OutputPath);
            var outputDirectory = Path.GetDirectoryName(outputPath);
            if (string.IsNullOrWhiteSpace(outputDirectory)) throw new InvalidOperationException("Trace output directory is invalid");
            Directory.CreateDirectory(outputDirectory);
            if (_options.MaximumInstructions is < 1 or > 100_000_000)
                throw new ArgumentOutOfRangeException(nameof(_options.MaximumInstructions), "Maximum instructions must be 1..100000000");
            var estimate = checked(_options.MaximumInstructions * 512L);
            if (estimate >= ConfirmationThresholdBytes && !_options.ConfirmLargeOutput)
                throw new InvalidOperationException($"Estimated Trace output is {estimate} bytes; retry with confirm_large_output=true");
            var drive = new DriveInfo(Path.GetPathRoot(outputPath)!);
            if (drive.AvailableFreeSpace < estimate)
                throw new IOException($"Insufficient local disk space: estimated {estimate}, available {drive.AvailableFreeSpace}");

            var start = McpJson.Address(_options.StartAddress, "start_address");
            var end = McpJson.Address(_options.EndAddress, "end_address");
            var loadBias = McpJson.Address(_options.LoadBias, "load_bias");
            if (start >= end) throw new ArgumentException("end_address must be greater than start_address");
            if ((start & 3) != 0 || (end & 3) != 0) throw new ArgumentException("ARM64 Trace addresses must be 4-byte aligned");
            if (start < loadBias) throw new ArgumentException("start_address must not be below load_bias");

            thread = (await _host.Session.ListThreadsAsync(_cancellation.Token).ConfigureAwait(false))
                .SingleOrDefault(value => value.Tid == _options.Tid)
                ?? throw new InvalidOperationException($"TID {_options.Tid} does not belong to the selected process");
            if (_options.ThreadStartTimeTicks is { } identity && identity != thread.StartTimeTicks)
                throw new InvalidOperationException("Selected thread identity is stale; list threads again");

            Update("waiting_for_entry", $"Waiting for TID {thread.Tid} at {McpJson.Hex(start)}");
            var entryBreakpoint = await _host.Session.SetThreadBreakpointAsync(
                thread.Tid, thread.StartTimeTicks, start, CancellationToken.None).ConfigureAwait(false);
            armedBreakpointId = entryBreakpoint.Id;
            var entryHit = await _host.WaitForStopAsync(entryBreakpoint.Id, thread.Tid, TimeSpan.FromMinutes(5), _cancellation.Token).ConfigureAwait(false);
            await _host.Session.ClearBreakpointAsync(entryBreakpoint.Id, CancellationToken.None).ConfigureAwait(false);
            armedBreakpointId = null;
            activeStopId = entryBreakpoint.Id;

            var service = new HybridTraceService(_host.Session);
            var result = await service.RunAsync(
                new HybridTraceRequest(
                    string.IsNullOrWhiteSpace(_options.PythonExecutable) ? "python" : _options.PythonExecutable,
                    elfPath,
                    outputPath,
                    Path.GetFileName(elfPath),
                    loadBias,
                    start,
                    end,
                    _options.MaximumInstructions,
                    KernelDbgAgentHost.ToMachineState(entryHit)),
                async (barrier, token) =>
                {
                    if (activeStopId is null) throw new InvalidOperationException("Trace lost target stop ownership");
                    if (barrier.Kind == "external_call")
                    {
                        if (barrier.ReturnAddress == 0) throw new InvalidOperationException("External call return address is unavailable");
                        var returnBreakpoint = await _host.Session.SetThreadBreakpointAsync(
                            thread.Tid, thread.StartTimeTicks, barrier.ReturnAddress, CancellationToken.None).ConfigureAwait(false);
                        armedBreakpointId = returnBreakpoint.Id;
                        await _host.CommitTraceStateAndResumeAsync(activeStopId.Value, thread.Tid,
                            BreakpointResumeAction.Continue, barrier.State, barrier.Writes, token).ConfigureAwait(false);
                        activeStopId = null;
                        var hit = await _host.WaitForStopAsync(returnBreakpoint.Id, thread.Tid, TimeSpan.FromMinutes(2), token).ConfigureAwait(false);
                        await _host.Session.ClearBreakpointAsync(returnBreakpoint.Id, CancellationToken.None).ConfigureAwait(false);
                        armedBreakpointId = null;
                        activeStopId = returnBreakpoint.Id;
                        UpdateProgress(barrier.InstructionCount + 1, $"Returned from external call at {McpJson.Hex(hit.Pc)}");
                        return KernelDbgAgentHost.ToMachineState(hit);
                    }

                    var stopId = activeStopId.Value;
                    await _host.CommitTraceStateAndResumeAsync(stopId, thread.Tid,
                        BreakpointResumeAction.SingleStep, barrier.State, barrier.Writes, token).ConfigureAwait(false);
                    var stepped = await _host.WaitForStopAsync(stopId, thread.Tid, TimeSpan.FromMinutes(2), token).ConfigureAwait(false);
                    UpdateProgress(barrier.InstructionCount + 1,
                        barrier.Kind == "synchronize" ? "Runtime context synchronized" : $"Hardware fallback at {McpJson.Hex(barrier.Address)}");
                    return KernelDbgAgentHost.ToMachineState(stepped);
                },
                status => UpdateProgress(_instructionCount, status),
                _cancellation.Token).ConfigureAwait(false);

            if (activeStopId is null) throw new InvalidOperationException("Trace completed without owning a stopped target thread");
            await _host.CommitTraceStateAndResumeAsync(activeStopId.Value, thread.Tid,
                BreakpointResumeAction.Continue, result.State, result.Writes, _cancellation.Token).ConfigureAwait(false);
            activeStopId = null;
            if (!string.IsNullOrWhiteSpace(_options.DeviceOutputPath))
            {
                if (!_options.DeviceOutputPath.StartsWith('/')) throw new ArgumentException("device_output_path must be absolute");
                Update("uploading", "Uploading Trace log to the Android device");
                await _host.UploadFileAsync(outputPath, _options.DeviceOutputPath, _cancellation.Token).ConfigureAwait(false);
            }
            lock (_sync)
            {
                _state = "recovering";
                _status = "Trace completed; finalizing execution ownership";
                _reason = result.Reason;
                _instructionCount = result.InstructionCount;
                _bytesWritten = result.BytesWritten;
            }
        }
        catch (OperationCanceledException)
        {
            terminalState = "cancelled";
            terminalStatus = "Trace cancelled; target recovery completed";
            lock (_sync)
            {
                _state = "recovering";
                _status = "Trace cancelled; recovering target execution control";
            }
        }
        catch (Exception error)
        {
            _logger.LogError(error, "KernelDBG Trace job {JobId} failed", Id);
            terminalState = "failed";
            terminalStatus = "Trace failed; target recovery completed";
            terminalError = error.Message;
            lock (_sync)
            {
                _state = "recovering";
                _status = "Trace failed; recovering target execution control";
            }
        }
        finally
        {
            if (thread is not null)
            {
                if (armedBreakpointId is { } armed)
                {
                    try { await _host.Session.ClearBreakpointAsync(armed, CancellationToken.None).ConfigureAwait(false); } catch { }
                    await _host.ReleaseStopAsync(armed, thread.Tid).ConfigureAwait(false);
                }
                if (activeStopId is { } stopped)
                    await _host.ReleaseStopAsync(stopped, thread.Tid).ConfigureAwait(false);
            }
            _releaseExecutionControl();
            lock (_sync)
            {
                _state = terminalState;
                _status = terminalStatus;
                _error = terminalError;
                _finishedAt = DateTimeOffset.UtcNow;
            }
        }
    }

    private void Update(string state, string status)
    {
        lock (_sync)
        {
            _state = state;
            _status = status;
        }
    }

    private void UpdateProgress(long instructionCount, string status)
    {
        lock (_sync)
        {
            _instructionCount = Math.Max(_instructionCount, instructionCount);
            _status = status;
        }
    }
}

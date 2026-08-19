using System.Text.Json;
using KernelDBG.Avalonia.Client.Models;

namespace KernelDBG.Mcp.Server.Runtime;

public sealed partial class KernelDbgAgentHost
{
    private string? _vmTraceSessionId;

    public async Task<object> LaunchProfileAsync(KernelDbgLaunchProfile profile, TimeSpan timeout, CancellationToken cancellationToken)
    {
        EnsureConnected();
        if (string.IsNullOrWhiteSpace(profile.Executable)) throw new ArgumentException("executable is required", nameof(profile));
        EarlyAttachRule? watch = null;
        if (profile.StartupStop)
            watch = await AddWatchAsync(EarlyAttachWatchType.NativeExec, profile.Uid, (uint)Math.Clamp((int)timeout.TotalSeconds, 1, 300),
                Path.GetFileName(profile.Executable), false, cancellationToken).ConfigureAwait(false);
        try
        {
            var launch = await Session.LaunchRootTargetAsync(profile.Executable, profile.Arguments ?? [], profile.WorkingDirectory,
                profile.Environment, profile.UseSetsid, profile.UseNohup, profile.CleanupExisting, profile.StdoutPath, profile.StderrPath, cancellationToken).ConfigureAwait(false);
            if (watch is null) return new { launch_profile = profile, launcher_pid = launch.LauncherPid, launch.Stdout, launch.Stderr };
            var stopped = await WaitForStartupStopAsync(watch.Id, profile.OpenProcess, timeout, ["x0", "x1", "x5", "x27", "pstate"], cancellationToken).ConfigureAwait(false);
            return new { launch_profile = profile, watch_id = watch.Id, launcher_pid = launch.LauncherPid, launch.Stdout, launch.Stderr, stopped };
        }
        catch { if (watch is not null) try { await ClearWatchAsync(watch.Id, CancellationToken.None).ConfigureAwait(false); } catch { } throw; }
    }

    public async Task<object> SetBreakpointBatchAsync(IReadOnlyList<KernelDbgBreakpointSpec> specs, CancellationToken cancellationToken)
    {
        EnsureProcessOpen();
        if (specs.Count is < 1 or > 32) throw new ArgumentOutOfRangeException(nameof(specs), "breakpoints must contain 1..32 items");
        var regions = await Session.ListMemoryRegionsAsync(cancellationToken).ConfigureAwait(false);
        var result = new List<object>();
        foreach (var spec in specs)
        {
            try
            {
                var runtime = ResolveBreakpointAddress(spec, regions, out var moduleBase, out var staticAddress);
                var record = await SetBreakpointAsync(runtime, ParseBreakpointType(spec.Type), spec.Length, spec.AllThreads, null, null, cancellationToken).ConfigureAwait(false);
                result.Add(new { installed = true, logical_id = record.Id, runtime_address = McpJson.Hex(runtime), static_address = McpJson.Hex(staticAddress), module_base = moduleBase is null ? null : McpJson.Hex(moduleBase.Value), type = record.Type.ToString(), record.Length, all_threads = record.AllThreads });
            }
            catch (Exception error) { result.Add(new { installed = false, error = error.Message, address = spec.Address, address_mode = spec.AddressMode, module = spec.Module }); }
        }
        var breakpoints = await Session.ListBreakpointsAsync(cancellationToken).ConfigureAwait(false);
        return new { results = result, hardware_resources = new { max_breakpoints = breakpoints.Count, installed = breakpoints.Count } };
    }

    public async Task<object> StartVmTraceAsync(KernelDbgTraceSessionOptions options, CancellationToken cancellationToken)
    {
        EnsureProcessOpen();
        if (_vmTraceSessionId is not null)
            throw new InvalidOperationException("A trace session is already active; stop it before starting a new one");
        var config = await BuildTraceConfigAsync(options, cancellationToken).ConfigureAwait(false);
        await Session.StartTraceSessionAsync(config, cancellationToken).ConfigureAwait(false);
        _vmTraceSessionId = options.SessionId ?? Guid.NewGuid().ToString("N");
        var status = await Session.TraceSessionStatusAsync(cancellationToken).ConfigureAwait(false);
        return ProjectTraceStatus(status);
    }

    public async Task<object> VmTraceStatusAsync(CancellationToken cancellationToken)
    {
        EnsureProcessOpen();
        var status = await Session.TraceSessionStatusAsync(cancellationToken).ConfigureAwait(false);
        return ProjectTraceStatus(status);
    }

    public async Task<object> VmTraceEventsAsync(bool unconsumedOnly, int limit, CancellationToken cancellationToken)
    {
        EnsureProcessOpen();
        var page = await Session.TraceSessionEventsAsync(unconsumedOnly, limit, cancellationToken).ConfigureAwait(false);
        return new
        {
            session_id = _vmTraceSessionId,
            unconsumed_only = unconsumedOnly,
            total = page.Total,
            next_cursor = page.NextCursor,
            events = page.Events.Select(ProjectTraceEvent),
        };
    }

    public async Task<object> StopVmTraceAsync(CancellationToken cancellationToken)
    {
        EnsureProcessOpen();
        await Session.StopTraceSessionAsync(cancellationToken).ConfigureAwait(false);
        _vmTraceSessionId = null;
        var status = await Session.TraceSessionStatusAsync(cancellationToken).ConfigureAwait(false);
        return ProjectTraceStatus(status);
    }

    public async Task<object> ExportVmTraceAsync(string outputPath, bool includeSnapshots, CancellationToken cancellationToken)
    {
        EnsureProcessOpen();
        if (!Path.IsPathRooted(outputPath)) throw new ArgumentException("output_path must be absolute");
        var status = await Session.TraceSessionStatusAsync(cancellationToken).ConfigureAwait(false);
        var events = new List<TraceEvent>();
        while (events.Count < status.EventCount)
        {
            var page = await Session.TraceSessionEventsAsync(true, Math.Min(1000, status.EventCount - events.Count), cancellationToken).ConfigureAwait(false);
            events.AddRange(page.Events);
            if (page.Events.Count == 0) break;
        }
        var directory = Path.GetDirectoryName(outputPath)!;
        Directory.CreateDirectory(directory);
        var payload = BuildUnicornDocument(events, includeSnapshots);
        await File.WriteAllTextAsync(outputPath, JsonSerializer.Serialize(payload, new JsonSerializerOptions { WriteIndented = true }), cancellationToken).ConfigureAwait(false);
        return new { session_id = _vmTraceSessionId, output_path = outputPath, event_count = events.Count, format = "unicorn_snapshot_json" };
    }

    private async Task<TraceSessionConfig> BuildTraceConfigAsync(KernelDbgTraceSessionOptions options, CancellationToken cancellationToken)
    {
        var memory = new List<TraceMemoryCapture>();
        if (options.Capture?.Memory is { Length: > 0 })
        {
            foreach (var spec in options.Capture.Memory)
            {
                var kind = TraceCaptureKind.Absolute;
                ulong address = 0;
                uint regIndex = 0;
                if (spec.Address is not null)
                {
                    kind = TraceCaptureKind.Absolute;
                    address = McpJson.Address(spec.Address, "address");
                }
                else if (spec.Base is not null)
                {
                    var name = spec.Base.Trim().ToLowerInvariant();
                    if (name == "sp") kind = TraceCaptureKind.Sp;
                    else if (name == "pc") kind = TraceCaptureKind.Pc;
                    else if (name.Length == 2 && name[0] == 'x' && char.IsDigit(name[1]) ||
                             name.Length == 3 && name[0] == 'x' && char.IsDigit(name[1]) && char.IsDigit(name[2]))
                    {
                        var index = int.Parse(name[1..]);
                        if (index is < 0 or > 30) throw new ArgumentException($"Unsupported register base '{spec.Base}'");
                        kind = TraceCaptureKind.GpRegister;
                        regIndex = (uint)index;
                    }
                    else throw new ArgumentException($"Memory base '{spec.Base}' is unavailable: the kernel bridge only exposes x0-x30, sp and pc");
                }
                else throw new ArgumentException("memory base or address is required");
                var before = Math.Max(0, spec.Before);
                var after = Math.Max(0, spec.After);
                var length = spec.Length ?? 0;
                if (length == 0 && before + after == 0) length = 4096;
                if (before + after > 256 * 1024) throw new ArgumentException("memory capture window exceeds 256 KiB");
                memory.Add(new TraceMemoryCapture(kind, address, regIndex, spec.Offset, (uint)before, (uint)after, (uint)Math.Max(0, length)));
            }
        }
        return new TraceSessionConfig(
            (uint)Math.Clamp(options.MaxEvents, 1, 100_000),
            (uint)Math.Clamp(options.MaxDurationMs, 1, 3_600_000),
            options.AutoContinue,
            true,
            options.Tids ?? [],
            options.BreakpointIds ?? [],
            memory,
            options.DeviceOutputPath ?? "");
    }

    private object ProjectTraceStatus(TraceSessionStatus status) => new
    {
        session_id = _vmTraceSessionId,
        state = status.Active ? "running" : status.Complete ? "completed" : "created",
        event_count = status.EventCount,
        sequence_gap = status.SequenceGap,
        first_sequence = status.FirstSequence.ToString(),
        last_sequence = status.LastSequence.ToString(),
        reason = string.IsNullOrEmpty(status.Reason) ? null : status.Reason,
    };

    private static object ProjectTraceEvent(TraceEvent evt) => new
    {
        sequence = evt.Sequence.ToString(),
        timestamp_ns = evt.TimestampNs.ToString(),
        pid = evt.Pid,
        tid = evt.Tid,
        process_start_time_ticks = evt.ProcessStartTime.ToString(),
        breakpoint_id = evt.BreakpointId,
        runtime_pc = McpJson.Hex(evt.Pc),
        sp = McpJson.Hex(evt.Sp),
        stop_reason = evt.StopReason,
        sequence_gap = evt.SequenceGap,
        registers = evt.Registers.Select((value, index) => new { name = $"x{index}", value = McpJson.Hex(value) }).ToArray(),
        snapshots = evt.Snapshots.Select(snapshot => new
        {
            address = McpJson.Hex(snapshot.Address),
            vma_start = McpJson.Hex(snapshot.VmaStart),
            vma_end = McpJson.Hex(snapshot.VmaEnd),
            requested = snapshot.Requested,
            bytes_read = snapshot.BytesRead,
            status = snapshot.Status,
            permissions = snapshot.Permissions,
            path = snapshot.Path,
            data_base64 = Convert.ToBase64String(snapshot.Data),
        }).ToArray(),
    };

    private static object BuildUnicornDocument(IReadOnlyList<TraceEvent> events, bool includeSnapshots) => new
    {
        format_version = 1,
        architecture = "aarch64",
        event_count = events.Count,
        events = events.Select(evt => new
        {
            sequence = evt.Sequence.ToString(),
            pid = evt.Pid,
            tid = evt.Tid,
            process_start_time_ticks = evt.ProcessStartTime.ToString(),
            breakpoint_id = evt.BreakpointId,
            pc = McpJson.Hex(evt.Pc),
            sp = McpJson.Hex(evt.Sp),
            registers = evt.Registers.Select((value, index) => new { name = $"x{index}", value = McpJson.Hex(value) }).ToArray(),
            memory_pages = !includeSnapshots ? null : evt.Snapshots.Select(snapshot => new
            {
                start = McpJson.Hex(snapshot.Address),
                permissions = snapshot.Permissions,
                path = snapshot.Path,
                bytes_read = snapshot.BytesRead,
                status = snapshot.Status,
                data_base64 = Convert.ToBase64String(snapshot.Data),
            }).ToArray(),
        }).ToArray(),
    };

    private static BreakpointType ParseBreakpointType(string value) => value.Trim().ToLowerInvariant() switch
    {
        "execute" => BreakpointType.Execute,
        "write" => BreakpointType.Write,
        "read_write" => BreakpointType.ReadWrite,
        _ => throw new ArgumentException("type must be execute, write or read_write"),
    };

    private static ulong ResolveBreakpointAddress(KernelDbgBreakpointSpec spec, IReadOnlyList<MemoryRegion> regions, out ulong? moduleBase, out ulong staticAddress)
    {
        staticAddress = McpJson.Address(spec.Address, nameof(spec.Address)); moduleBase = null;
        if (spec.AddressMode.Equals("runtime_absolute", StringComparison.OrdinalIgnoreCase)) return staticAddress;
        if (!spec.AddressMode.Equals("module_relative", StringComparison.OrdinalIgnoreCase) && !spec.AddressMode.Equals("static", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("address_mode must be runtime_absolute, module_relative or static");
        if (string.IsNullOrWhiteSpace(spec.Module)) throw new ArgumentException("module is required for module_relative/static address mode");
        var mapping = regions.Where(region => region.Path.Equals(spec.Module, StringComparison.Ordinal) && region.Offset == 0)
            .OrderBy(region => region.Start).FirstOrDefault()
            ?? throw new InvalidOperationException($"Module '{spec.Module}' has no offset-zero mapping in /proc/maps");
        moduleBase = mapping.Start;
        return checked(mapping.Start + staticAddress);
    }
}

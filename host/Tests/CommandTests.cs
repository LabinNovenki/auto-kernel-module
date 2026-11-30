using System.Diagnostics;
using System.Text.Json;
using KernelDBG.Models;
using KernelDBG.Cli.Runtime;
using Microsoft.Extensions.Logging.Abstractions;

namespace KernelDBG.Cli.Tests;

public sealed class CommandTests
{
    [Theory]
    [InlineData("0", 0ul)]
    [InlineData("4096", 4096ul)]
    [InlineData("0x1234abcd", 0x1234abcdul)]
    public void Address_parser_preserves_64_bit_values(string input, ulong expected)
        => Assert.Equal(expected, DebugJson.Address(input, "address"));

    [Theory]
    [InlineData("")]
    [InlineData("0xzz")]
    [InlineData("-1")]
    public void Address_parser_rejects_invalid_values(string input)
        => Assert.Throws<ArgumentException>(() => DebugJson.Address(input, "address"));

    [Fact]
    public void Hex_parser_accepts_common_agent_formats()
        => Assert.Equal([0xde, 0xad, 0xbe, 0xef], DebugJson.HexBytes("de ad-be:ef", "data"));

    [Fact]
    public void Memory_search_keeps_matches_that_cross_chunk_boundaries()
    {
        var pattern = KernelDBG.Services.MemorySearchPattern.Parse(
            "de ad be ef", KernelDBG.Models.MemorySearchValueType.ByteArray, false);
        byte[] tail = [0x11, 0xde, 0xad];
        byte[] combined = [0x11, 0xde, 0xad, 0xbe, 0xef, 0x22];

        var matches = KernelDbgAgentHost.FindNewChunkMatches(pattern, tail, combined, 0x1000, 1);

        Assert.Equal([1], matches);
    }

    [Fact]
    public void Json_projection_keeps_large_addresses_as_strings()
    {
        var hit = new KernelDBG.Models.BreakpointHit(
            1, 2, 3, 0x0020000000000001, 0xffffffffffffffff, 0x7fff000000001234,
            10, 10, KernelDBG.Models.BreakpointType.Execute,
            KernelDBG.Models.BreakpointEventFlags.Stopped, false);

        using var document = JsonDocument.Parse(DebugJson.Serialize(KernelDbgAgentHost.ProjectHit(hit)));

        Assert.Equal(JsonValueKind.String, document.RootElement.GetProperty("address").ValueKind);
        Assert.Equal("0x0020000000000001", document.RootElement.GetProperty("address").GetString());
        Assert.Equal("0xffffffffffffffff", document.RootElement.GetProperty("pc").GetString());
        Assert.False(document.RootElement.TryGetProperty("registers", out _));
    }

    [Fact]
    public void Stop_projection_returns_only_requested_registers()
    {
        var registers = Enumerable.Range(0, 31)
            .Select(index => new KernelDBG.Models.RegisterValue("general", $"X{index}", $"0x{index:x16}", "test"))
            .Append(new KernelDBG.Models.RegisterValue("general", "PSTATE", "0x0000000060000000", "test"))
            .ToArray();
        var hit = new KernelDBG.Models.BreakpointHit(
            1, 2, 3, 4, 5, 6, 7, 7,
            KernelDBG.Models.BreakpointType.Execute,
            KernelDBG.Models.BreakpointEventFlags.Stopped, false, registers);

        using var document = JsonDocument.Parse(DebugJson.Serialize(KernelDbgAgentHost.ProjectHit(hit, ["x0", "PSTATE"])));

        var selected = document.RootElement.GetProperty("registers");
        Assert.Equal(2, selected.EnumerateObject().Count());
        Assert.Equal("0x0000000000000000", selected.GetProperty("x0").GetString());
        Assert.Equal("0x0000000060000000", selected.GetProperty("pstate").GetString());
    }

    [Fact]
    public async Task Wait_stop_rejects_unknown_breakpoint_without_waiting()
    {
        await using var host = CreateHost();
        var elapsed = Stopwatch.StartNew();

        var error = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            host.WaitForExecutionStopCoreAsync(404, null, TimeSpan.FromSeconds(30), CancellationToken.None));

        Assert.Contains("Unknown breakpoint id 404", error.Message);
        Assert.True(elapsed.Elapsed < TimeSpan.FromSeconds(1), $"Unknown ID waited for {elapsed.Elapsed}");
    }

    [Fact]
    public async Task Wait_stop_without_breakpoint_returns_any_buffered_stop_with_full_snapshot()
    {
        await using var host = CreateHost();
        var hit = CreateStoppedHit(11, 100, 301);
        host.TrackActiveBreakpoint(11);
        host.BufferBreakpointEvent(hit);

        var result = await host.WaitForExecutionStopCoreAsync(
            null, null, TimeSpan.FromSeconds(30), CancellationToken.None);
        using var document = JsonDocument.Parse(DebugJson.Serialize(KernelDbgAgentHost.ProjectExecutionWait(result)));

        Assert.Equal("stopped", document.RootElement.GetProperty("outcome").GetString());
        Assert.True(document.RootElement.GetProperty("matched").GetBoolean());
        var stop = document.RootElement.GetProperty("stop");
        Assert.Equal("stop:100", stop.GetProperty("stop_id").GetString());
        Assert.Equal(11u, stop.GetProperty("breakpoint_id").GetUInt32());
        Assert.Equal("0x0000000000002000", stop.GetProperty("pc").GetString());
        Assert.Equal("0x0000000000003000", stop.GetProperty("sp").GetString());
        Assert.Equal("hardware_breakpoint", stop.GetProperty("stop_reason").GetString());
        Assert.Equal("0x0000000000001234", stop.GetProperty("registers").GetProperty("x0").GetString());
    }

    [Fact]
    public async Task Exact_wait_returns_matching_buffered_stop_immediately()
    {
        await using var host = CreateHost();
        host.TrackActiveBreakpoint(12);
        host.BufferBreakpointEvent(CreateStoppedHit(12, 101, 302));
        var elapsed = Stopwatch.StartNew();

        var result = await host.WaitForExecutionStopCoreAsync(
            12, 302, TimeSpan.FromSeconds(30), CancellationToken.None);

        Assert.Equal("stopped", result.Outcome);
        Assert.Equal(101ul, result.Stop!.Sequence);
        Assert.True(elapsed.Elapsed < TimeSpan.FromSeconds(1), $"Buffered stop waited for {elapsed.Elapsed}");
    }

    [Fact]
    public async Task Exact_wait_returns_non_matching_stop_and_buffer_instead_of_empty_wait()
    {
        await using var host = CreateHost();
        host.TrackActiveBreakpoint(20);
        host.TrackActiveBreakpoint(21);
        host.BufferBreakpointEvent(CreateStoppedHit(20, 110, 310));
        var elapsed = Stopwatch.StartNew();

        var result = await host.WaitForExecutionStopCoreAsync(
            21, null, TimeSpan.FromSeconds(30), CancellationToken.None);

        Assert.Equal("non_matching_stop", result.Outcome);
        Assert.False(result.Matched);
        Assert.Single(result.BufferedStops);
        Assert.Equal(20u, result.BufferedStops[0].LogicalId);
        Assert.True(elapsed.Elapsed < TimeSpan.FromSeconds(1), $"Mismatch waited for {elapsed.Elapsed}");
    }

    [Fact]
    public async Task Wait_timeout_is_structured_and_clear_makes_exact_id_unknown()
    {
        await using var host = CreateHost();
        host.TrackActiveBreakpoint(30);
        var timeout = await host.WaitForExecutionStopCoreAsync(
            30, null, TimeSpan.FromMilliseconds(20), CancellationToken.None);
        Assert.Equal("timeout", timeout.Outcome);
        Assert.Empty(timeout.BufferedStops);

        host.BufferBreakpointEvent(CreateStoppedHit(30, 120, 320));
        host.UntrackActiveBreakpoint(30);
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            host.WaitForExecutionStopCoreAsync(30, null, TimeSpan.FromSeconds(30), CancellationToken.None));

        var retained = await host.WaitForExecutionStopCoreAsync(
            null, null, TimeSpan.FromSeconds(30), CancellationToken.None);
        Assert.Equal("stopped", retained.Outcome);
        Assert.Equal(120ul, retained.Stop!.Sequence);
    }

    [Fact]
    public async Task Retired_stop_is_not_redelivered_and_stop_ids_are_event_unique()
    {
        await using var host = CreateHost();
        host.TrackActiveBreakpoint(40);
        var first = CreateStoppedHit(40, 130, 330);
        var second = CreateStoppedHit(40, 131, 331);
        host.BufferBreakpointEvent(first);
        host.BufferBreakpointEvent(second);
        Assert.NotEqual(KernelDbgAgentHost.StopId(first), KernelDbgAgentHost.StopId(second));

        host.RetireStopEvent(first);
        var remaining = await host.WaitForExecutionStopCoreAsync(
            null, null, TimeSpan.FromSeconds(30), CancellationToken.None);
        Assert.Equal(131ul, remaining.Stop!.Sequence);

        host.RetireStopEvent(second);
        var timeout = await host.WaitForExecutionStopCoreAsync(
            40, null, TimeSpan.FromMilliseconds(20), CancellationToken.None);
        Assert.Equal("timeout", timeout.Outcome);
    }

    [Fact]
    public async Task Cli_lists_commands_and_describes_nested_input()
    {
        await using var cli = new CliFixture();
        var commands = await cli.RunAsync("commands");
        string[] expectedNames =
        [
            "attach-wait-module", "batch-trace-run", "breakpoint-batch-set", "breakpoint-clear",
            "breakpoint-coverage", "breakpoint-list", "breakpoint-set", "device-connect",
            "device-disconnect", "device-list", "device-probe", "disassemble",
            "execution-continue", "execution-resume-registers", "execution-step", "execution-step-n",
            "execution-stops", "execution-wait-stop", "initialize", "job-cancel",
            "job-events", "job-export", "job-repair", "job-start",
            "job-status", "launch-profile-run", "library-inject", "lifecycle-events",
            "memory-query-address", "memory-read", "memory-regions", "memory-search-clear",
            "memory-search-first", "memory-search-next", "memory-write", "module-build",
            "module-build-catalog", "module-build-install", "module-catalog", "module-check-codegen", "module-check-contracts", "module-environments", "module-headers",
            "module-list", "module-load", "module-unload", "process-list",
            "process-open", "process-query", "startup-launch-and-wait", "startup-wait",
            "startup-watch-add", "startup-watch-clear", "startup-watch-list", "status",
            "thread-list", "trace-cancel", "trace-session-create", "trace-session-events",
            "trace-session-export", "trace-session-status", "trace-session-stop", "trace-start",
            "trace-status", "trace-wait",
        ];
        Assert.Equal(expectedNames, commands.EnumerateArray().Select(command => command.GetProperty("name").GetString()));

        var launch = await cli.RunAsync("describe", "launch-profile-run");
        var profile = launch.GetProperty("input_schema").GetProperty("properties").GetProperty("launch_profile");
        Assert.Equal("exec", profile.GetProperty("properties").GetProperty("pause_at").GetProperty("default").GetString());

        var wait = await cli.RunAsync("describe", "execution-wait-stop");
        var waitProperties = wait.GetProperty("input_schema").GetProperty("properties");
        Assert.True(waitProperties.TryGetProperty("breakpoint_id", out _));
        Assert.False(waitProperties.TryGetProperty("stop_id", out _));

        var resume = await cli.RunAsync("describe", "execution-continue");
        var resumeProperties = resume.GetProperty("input_schema").GetProperty("properties");
        Assert.True(resumeProperties.TryGetProperty("stop_id", out _));
        Assert.False(resumeProperties.TryGetProperty("breakpoint_id", out _));
        await cli.RunAsync(2, "status", "--json", "{\"unknown\":true}");
    }

    [Fact]
    public async Task Cli_keeps_one_local_session_across_invocations()
    {
        await using var cli = new CliFixture();
        await cli.RunAsync(1, "status");
        Assert.False((await cli.RunAsync("session-start")).GetProperty("already_running").GetBoolean());
        Assert.True((await cli.RunAsync("session-start")).GetProperty("already_running").GetBoolean());
        Assert.Equal("uninitialized", (await cli.RunAsync("status")).GetProperty("state").GetString());
        Assert.False((await cli.RunAsync("session-stop")).GetProperty("running").GetBoolean());
        Assert.True((await cli.RunAsync("session-stop")).GetProperty("already_stopped").GetBoolean());
        await cli.RunAsync(1, "status");
    }

    [DeviceFact("AKDBG_CLI_DEVICE_SMOKE")]
    public async Task Device_breakpoint_step_and_continue_round_trip_when_explicitly_enabled()
    {
        var serial = Environment.GetEnvironmentVariable("AKDBG_CLI_SERIAL")
            ?? throw new InvalidOperationException("AKDBG_CLI_SERIAL is required");
        var pid = int.Parse(Environment.GetEnvironmentVariable("AKDBG_CLI_PID")
            ?? throw new InvalidOperationException("AKDBG_CLI_PID is required"));
        var address = Environment.GetEnvironmentVariable("AKDBG_CLI_ADDRESS")
            ?? throw new InvalidOperationException("AKDBG_CLI_ADDRESS is required");

        await using var cli = new CliFixture();
        await cli.RunAsync("session-start");
        await cli.CommandAsync("initialize", new { bridge_binary = Environment.GetEnvironmentVariable("AKDBG_BRIDGE_PATH")
            ?? throw new InvalidOperationException("AKDBG_BRIDGE_PATH is required.") });
        await cli.CommandAsync("device-connect", new { serial });
        await cli.CommandAsync("process-open", new { pid });
        var breakpoint = await cli.CommandAsync("breakpoint-set", new
        {
            address,
            type = "execute",
            length = 4,
            all_threads = false,
        });
        var breakpointId = breakpoint.GetProperty("breakpoint_id").GetUInt32();
        var stopResult = await cli.CommandAsync("execution-wait-stop", new
        {
            breakpoint_id = breakpointId,
            tid = pid,
            timeout_seconds = 10,
        });
        var stopped = stopResult.GetProperty("stop");
        Assert.Equal(pid, stopped.GetProperty("tid").GetInt32());
        var stopId = stopped.GetProperty("stop_id").GetString();
        await cli.CommandAsync("execution-step", new { stop_id = stopId, tid = pid });
        var stepResult = await cli.CommandAsync("execution-wait-stop", new
        {
            breakpoint_id = breakpointId,
            tid = pid,
            timeout_seconds = 10,
        });
        var stepped = stepResult.GetProperty("stop");
        Assert.NotEqual(stopped.GetProperty("pc").GetString(), stepped.GetProperty("pc").GetString());
        await cli.CommandAsync("breakpoint-clear", new { breakpoint_id = breakpointId });
        await cli.CommandAsync("execution-continue", new { stop_id = stepped.GetProperty("stop_id").GetString(), tid = pid });
        await cli.CommandAsync("device-disconnect", new { });
    }

    [DeviceFact("AKDBG_CLI_TRACE_SMOKE")]
    public async Task Device_hybrid_trace_round_trip_when_explicitly_enabled()
    {
        var serial = Environment.GetEnvironmentVariable("AKDBG_CLI_SERIAL")
            ?? throw new InvalidOperationException("AKDBG_CLI_SERIAL is required");
        var pid = int.Parse(Environment.GetEnvironmentVariable("AKDBG_CLI_PID")
            ?? throw new InvalidOperationException("AKDBG_CLI_PID is required"));
        var startAddress = Environment.GetEnvironmentVariable("AKDBG_CLI_ADDRESS")
            ?? throw new InvalidOperationException("AKDBG_CLI_ADDRESS is required");
        var endAddress = Environment.GetEnvironmentVariable("AKDBG_CLI_TRACE_END")
            ?? throw new InvalidOperationException("AKDBG_CLI_TRACE_END is required");
        var loadBias = Environment.GetEnvironmentVariable("AKDBG_CLI_LOAD_BIAS")
            ?? throw new InvalidOperationException("AKDBG_CLI_LOAD_BIAS is required");
        var elfPath = Environment.GetEnvironmentVariable("AKDBG_CLI_TRACE_ELF")
            ?? throw new InvalidOperationException("AKDBG_CLI_TRACE_ELF is required");
        var outputPath = Path.Combine(Path.GetTempPath(), $"kerneldbg-cli-trace-{Guid.NewGuid():N}.log");

        await using var cli = new CliFixture();
        try
        {
            await cli.RunAsync("session-start");
            await cli.CommandAsync("initialize", new { bridge_binary = Environment.GetEnvironmentVariable("AKDBG_BRIDGE_PATH")
                ?? throw new InvalidOperationException("AKDBG_BRIDGE_PATH is required.") });
            await cli.CommandAsync("device-connect", new { serial });
            await cli.CommandAsync("process-open", new { pid });
            var started = await cli.CommandAsync("trace-start", new
            {
                elf_path = elfPath,
                output_path = outputPath,
                device_output_path = (string?)null,
                start_address = startAddress,
                end_address = endAddress,
                load_bias = loadBias,
                tid = pid,
                maximum_instructions = 100,
                confirm_execution = true,
                confirm_large_output = false,
            });
            var jobId = started.GetProperty("job_id").GetString()!;
            var completed = await cli.CommandAsync("trace-wait", new
            {
                job_id = jobId,
                timeout_seconds = 30,
            });
            Assert.Equal("completed", completed.GetProperty("state").GetString());
            Assert.Equal(6, completed.GetProperty("instruction_count").GetInt64());
            Assert.True(File.Exists(outputPath));
            Assert.Equal(6, (await File.ReadAllLinesAsync(outputPath)).Count(line => line.StartsWith("[", StringComparison.Ordinal)));
            await cli.CommandAsync("device-disconnect", new { });
        }
        finally
        {
            try { File.Delete(outputPath); } catch { }
        }
    }

    [DeviceFact("AKDBG_CLI_STARTUP_SMOKE")]
    public async Task Device_startup_watch_round_trip_when_explicitly_enabled()
    {
        var serial = Environment.GetEnvironmentVariable("AKDBG_CLI_SERIAL")
            ?? throw new InvalidOperationException("AKDBG_CLI_SERIAL is required");
        await using var cli = new CliFixture();
        Process? target = null;
        try
        {
            await cli.RunAsync("session-start");
            await cli.CommandAsync("initialize", new { bridge_binary = Environment.GetEnvironmentVariable("AKDBG_BRIDGE_PATH")
                ?? throw new InvalidOperationException("AKDBG_BRIDGE_PATH is required.") });
            await cli.CommandAsync("device-connect", new { serial });
            var watch = await cli.CommandAsync("startup-watch-add", new
            {
                type = "exec",
                pattern = "true",
                timeout_seconds = 10,
            });
            var logicalId = watch.GetProperty("logical_id").GetUInt32();
            target = new Process
            {
                StartInfo = new ProcessStartInfo("adb")
                {
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    CreateNoWindow = true,
                },
            };
            target.StartInfo.ArgumentList.Add("-s");
            target.StartInfo.ArgumentList.Add(serial);
            target.StartInfo.ArgumentList.Add("shell");
            target.StartInfo.ArgumentList.Add("/system/bin/true");
            Assert.True(target.Start());

            var stopped = await cli.CommandAsync("startup-wait", new
            {
                logical_id = logicalId,
                open_process = true,
                timeout_seconds = 15,
            });
            var hit = stopped.GetProperty("hit");
            var tid = hit.GetProperty("tid").GetInt32();
            Assert.True(hit.GetProperty("flags").GetString()!.Contains("EarlyStop", StringComparison.Ordinal));
            await cli.CommandAsync("execution-continue", new { stop_id = hit.GetProperty("stop_id").GetString(), tid });
            await cli.CommandAsync("startup-watch-clear", new { logical_id = logicalId });
            await target.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(0, target.ExitCode);
            await cli.CommandAsync("device-disconnect", new { });
        }
        finally
        {
            try { if (target is { HasExited: false }) target.Kill(true); } catch { }
            target?.Dispose();
        }
    }

    private static KernelDbgAgentHost CreateHost()
        => new(NullLogger<KernelDbgAgentHost>.Instance);

    private static BreakpointHit CreateStoppedHit(uint breakpointId, ulong sequence, int tid)
    {
        RegisterValue[] registers =
        [
            new("general", "X0", "0x0000000000001234", "test"),
            new("general", "PSTATE", "0x0000000060000000", "test"),
        ];
        return new BreakpointHit(
            breakpointId, sequence, sequence * 100, 0x1000, 0x2000, 0x3000,
            300, tid, BreakpointType.Execute, BreakpointEventFlags.Stopped, false, registers);
    }

    private sealed class CliFixture : IAsyncDisposable
    {
        private readonly string _directory = $"/tmp/kdbg-test-{Guid.NewGuid():N}";

        public Task<JsonElement> CommandAsync(string name, object arguments)
            => RunAsync(name, "--json", JsonSerializer.Serialize(arguments));

        public Task<JsonElement> RunAsync(params string[] args) => RunAsync(0, args);

        public async Task<JsonElement> RunAsync(int expectedExitCode, params string[] args)
        {
            using var task = Process.Start(CreateStartInfo(args)) ?? throw new InvalidOperationException("Could not launch CLI.");
            var stdout = task.StandardOutput.ReadToEndAsync();
            var stderr = task.StandardError.ReadToEndAsync();
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
            try { await task.WaitForExitAsync(timeout.Token); }
            catch (OperationCanceledException) { task.Kill(entireProcessTree: true); throw; }
            var output = await stdout;
            Assert.True(task.ExitCode == expectedExitCode, $"CLI {string.Join(' ', args)} returned {task.ExitCode}: {output} {await stderr}");
            using var json = JsonDocument.Parse(output);
            return json.RootElement.Clone();
        }

        private ProcessStartInfo CreateStartInfo(string[] args)
        {
            var root = AppContext.BaseDirectory;
            var path = Path.Combine(root, "kerneldbg");
            var start = new ProcessStartInfo(File.Exists(path) ? path : Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet")
            {
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            if (!File.Exists(path)) start.ArgumentList.Add(Path.Combine(root, "kerneldbg.dll"));
            start.Environment["AKDBG_SESSION_DIR"] = _directory;
            foreach (var arg in args) start.ArgumentList.Add(arg);
            return start;
        }

        public async ValueTask DisposeAsync()
        {
            if (!Directory.Exists(_directory)) return;
            await RunAsync("session-stop");
            Directory.Delete(_directory, recursive: true);
        }
    }
}

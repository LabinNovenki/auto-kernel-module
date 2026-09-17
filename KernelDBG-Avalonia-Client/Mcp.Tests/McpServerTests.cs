using System.Diagnostics;
using System.Text.Json;
using KernelDBG.Avalonia.Client.Models;
using KernelDBG.Mcp.Server.Runtime;
using Microsoft.Extensions.Logging.Abstractions;

namespace KernelDBG.Mcp.Server.Tests;

public sealed class McpServerTests
{
    [Theory]
    [InlineData("0", 0ul)]
    [InlineData("4096", 4096ul)]
    [InlineData("0x1234abcd", 0x1234abcdul)]
    public void Address_parser_preserves_64_bit_values(string input, ulong expected)
        => Assert.Equal(expected, McpJson.Address(input, "address"));

    [Theory]
    [InlineData("")]
    [InlineData("0xzz")]
    [InlineData("-1")]
    public void Address_parser_rejects_invalid_values(string input)
        => Assert.Throws<ArgumentException>(() => McpJson.Address(input, "address"));

    [Fact]
    public void Hex_parser_accepts_common_agent_formats()
        => Assert.Equal([0xde, 0xad, 0xbe, 0xef], McpJson.HexBytes("de ad-be:ef", "data"));

    [Fact]
    public void Memory_search_keeps_matches_that_cross_chunk_boundaries()
    {
        var pattern = KernelDBG.Avalonia.Client.Services.MemorySearchPattern.Parse(
            "de ad be ef", KernelDBG.Avalonia.Client.Models.MemorySearchValueType.ByteArray, false);
        byte[] tail = [0x11, 0xde, 0xad];
        byte[] combined = [0x11, 0xde, 0xad, 0xbe, 0xef, 0x22];

        var matches = KernelDbgAgentHost.FindNewChunkMatches(pattern, tail, combined, 0x1000, 1);

        Assert.Equal([1], matches);
    }

    [Fact]
    public void Json_projection_keeps_large_addresses_as_strings()
    {
        var hit = new KernelDBG.Avalonia.Client.Models.BreakpointHit(
            1, 2, 3, 0x0020000000000001, 0xffffffffffffffff, 0x7fff000000001234,
            10, 10, KernelDBG.Avalonia.Client.Models.BreakpointType.Execute,
            KernelDBG.Avalonia.Client.Models.BreakpointEventFlags.Stopped, false);

        using var document = JsonDocument.Parse(McpJson.Serialize(KernelDbgAgentHost.ProjectHit(hit)));

        Assert.Equal(JsonValueKind.String, document.RootElement.GetProperty("address").ValueKind);
        Assert.Equal("0x0020000000000001", document.RootElement.GetProperty("address").GetString());
        Assert.Equal("0xffffffffffffffff", document.RootElement.GetProperty("pc").GetString());
        Assert.False(document.RootElement.TryGetProperty("registers", out _));
    }

    [Fact]
    public void Stop_projection_returns_only_requested_registers()
    {
        var registers = Enumerable.Range(0, 31)
            .Select(index => new KernelDBG.Avalonia.Client.Models.RegisterValue("general", $"X{index}", $"0x{index:x16}", "test"))
            .Append(new KernelDBG.Avalonia.Client.Models.RegisterValue("general", "PSTATE", "0x0000000060000000", "test"))
            .ToArray();
        var hit = new KernelDBG.Avalonia.Client.Models.BreakpointHit(
            1, 2, 3, 4, 5, 6, 7, 7,
            KernelDBG.Avalonia.Client.Models.BreakpointType.Execute,
            KernelDBG.Avalonia.Client.Models.BreakpointEventFlags.Stopped, false, registers);

        using var document = JsonDocument.Parse(McpJson.Serialize(KernelDbgAgentHost.ProjectHit(hit, ["x0", "PSTATE"])));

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
        using var document = JsonDocument.Parse(McpJson.Serialize(KernelDbgAgentHost.ProjectExecutionWait(result)));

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
    public async Task Stdio_server_initializes_and_lists_complete_tool_surface()
    {
        var server = ResolveServerPath();
        using var process = new Process
        {
            StartInfo = new ProcessStartInfo(server)
            {
                UseShellExecute = false,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
            },
        };
        UseIsolatedServerInstance(process.StartInfo);
        Assert.True(process.Start());
        try
        {
            await SendAsync(process, new
            {
                jsonrpc = "2.0",
                id = 1,
                method = "initialize",
                @params = new
                {
                    protocolVersion = "2025-06-18",
                    capabilities = new { },
                    clientInfo = new { name = "tests", version = "1" },
                },
            });
            using var initialize = await ReadAsync(process);
            Assert.Equal("kerneldbg-mcp", initialize.RootElement.GetProperty("result").GetProperty("serverInfo").GetProperty("name").GetString());

            await SendAsync(process, new { jsonrpc = "2.0", method = "notifications/initialized", @params = new { } });
            await SendAsync(process, new { jsonrpc = "2.0", id = 2, method = "tools/list", @params = new { } });
            using var list = await ReadAsync(process);
            var tools = list.RootElement.GetProperty("result").GetProperty("tools").EnumerateArray().ToArray();
            var names = tools.Select(tool => tool.GetProperty("name").GetString()).ToHashSet(StringComparer.Ordinal);

            string[] expectedNames =
            [
                "kerneldbg_initialize", "kerneldbg_status", "kerneldbg_device_list", "kerneldbg_device_connect",
                "kerneldbg_device_disconnect", "kerneldbg_process_list", "kerneldbg_process_open", "kerneldbg_process_query",
                "kerneldbg_thread_list", "kerneldbg_memory_regions", "kerneldbg_memory_query_address", "kerneldbg_memory_read",
                "kerneldbg_memory_write", "kerneldbg_disassemble", "kerneldbg_memory_search_first", "kerneldbg_memory_search_next",
                "kerneldbg_memory_search_clear", "kerneldbg_breakpoint_set", "kerneldbg_breakpoint_list", "kerneldbg_breakpoint_clear",
                "kerneldbg_execution_wait_stop", "kerneldbg_execution_stops", "kerneldbg_execution_continue", "kerneldbg_execution_step",
                "kerneldbg_execution_step_n", "kerneldbg_execution_resume_registers", "kerneldbg_startup_watch_add", "kerneldbg_startup_watch_list",
                "kerneldbg_startup_watch_clear", "kerneldbg_startup_wait", "kerneldbg_startup_launch_and_wait", "kerneldbg_trace_start", "kerneldbg_trace_status",
                "kerneldbg_trace_wait", "kerneldbg_trace_cancel", "kerneldbg_library_inject", "kerneldbg_launch_profile_run", "kerneldbg_breakpoint_batch_set", "kerneldbg_trace_session_create", "kerneldbg_trace_session_status", "kerneldbg_trace_session_events", "kerneldbg_trace_session_stop", "kerneldbg_trace_session_export", "kerneldbg_batch_trace_run", "kerneldbg_lifecycle_events",
                "kerneldbg_job_start", "kerneldbg_job_status", "kerneldbg_job_events", "kerneldbg_job_export", "kerneldbg_job_cancel", "kerneldbg_job_repair",
                "kerneldbg_breakpoint_coverage", "kerneldbg_attach_wait_module",
            ];
            Assert.Equal(expectedNames.Order(), names.Order());
            Assert.Contains("kerneldbg_trace_start", names);
            Assert.Contains("kerneldbg_execution_step", names);
            Assert.Contains("kerneldbg_breakpoint_set", names);
            Assert.Contains("kerneldbg_startup_watch_add", names);
            Assert.Contains("kerneldbg_memory_search_first", names);
            Assert.Contains("kerneldbg_library_inject", names);
            var launch = tools.Single(tool => tool.GetProperty("name").GetString() == "kerneldbg_launch_profile_run");
            Assert.Equal("exec", launch.GetProperty("inputSchema").GetProperty("properties")
                .GetProperty("launch_profile").GetProperty("properties").GetProperty("pauseAt").GetProperty("default").GetString());
            var moduleWait = tools.Single(tool => tool.GetProperty("name").GetString() == "kerneldbg_attach_wait_module");
            Assert.True(moduleWait.GetProperty("inputSchema").GetProperty("properties").TryGetProperty("resume_startup_stop", out _));

            var trace = tools.Single(tool => tool.GetProperty("name").GetString() == "kerneldbg_trace_start");
            var required = trace.GetProperty("inputSchema").GetProperty("required").EnumerateArray()
                .Select(value => value.GetString()).ToHashSet();
            Assert.Contains("elf_path", required);
            Assert.Contains("start_address", required);
            Assert.Contains("tid", required);

            var waitStop = tools.Single(tool => tool.GetProperty("name").GetString() == "kerneldbg_execution_wait_stop");
            var waitProperties = waitStop.GetProperty("inputSchema").GetProperty("properties");
            Assert.True(waitProperties.TryGetProperty("breakpoint_id", out _));
            Assert.False(waitProperties.TryGetProperty("logical_id", out _));
            Assert.Contains("Omit breakpoint_id", waitStop.GetProperty("description").GetString());

            var continueStop = tools.Single(tool => tool.GetProperty("name").GetString() == "kerneldbg_execution_continue");
            var continueProperties = continueStop.GetProperty("inputSchema").GetProperty("properties");
            Assert.True(continueProperties.TryGetProperty("stop_id", out _));
            Assert.False(continueProperties.TryGetProperty("logical_id", out _));
        }
        finally
        {
            try { process.Kill(true); } catch { }
            try { await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5)); } catch { }
        }
    }

    [Fact]
    public async Task Device_breakpoint_step_and_continue_round_trip_when_explicitly_enabled()
    {
        if (Environment.GetEnvironmentVariable("KERNELDBG_MCP_DEVICE_SMOKE") != "1") return;
        var serial = Environment.GetEnvironmentVariable("KERNELDBG_MCP_SERIAL")
            ?? throw new InvalidOperationException("KERNELDBG_MCP_SERIAL is required");
        var pid = int.Parse(Environment.GetEnvironmentVariable("KERNELDBG_MCP_PID")
            ?? throw new InvalidOperationException("KERNELDBG_MCP_PID is required"));
        var address = Environment.GetEnvironmentVariable("KERNELDBG_MCP_ADDRESS")
            ?? throw new InvalidOperationException("KERNELDBG_MCP_ADDRESS is required");

        using var process = StartServer();
        try
        {
            await InitializeProtocolAsync(process);
            await CallToolAsync(process, "kerneldbg_initialize", new { });
            await CallToolAsync(process, "kerneldbg_device_connect", new { serial });
            await CallToolAsync(process, "kerneldbg_process_open", new { pid });
            var breakpoint = await CallToolAsync(process, "kerneldbg_breakpoint_set", new
            {
                address,
                type = "execute",
                length = 4,
                all_threads = false,
            });
            var breakpointId = breakpoint.GetProperty("breakpoint_id").GetUInt32();
            var stopped = await CallToolAsync(process, "kerneldbg_execution_wait_stop", new
            {
                breakpoint_id = breakpointId,
                tid = pid,
                timeout_seconds = 10,
            });
            Assert.Equal(pid, stopped.GetProperty("tid").GetInt32());
            var stopId = stopped.GetProperty("stop_id").GetString();
            await CallToolAsync(process, "kerneldbg_execution_step", new { stop_id = stopId, tid = pid });
            var stepped = await CallToolAsync(process, "kerneldbg_execution_wait_stop", new
            {
                breakpoint_id = breakpointId,
                tid = pid,
                timeout_seconds = 10,
            });
            Assert.NotEqual(stopped.GetProperty("pc").GetString(), stepped.GetProperty("pc").GetString());
            await CallToolAsync(process, "kerneldbg_breakpoint_clear", new { breakpoint_id = breakpointId });
            await CallToolAsync(process, "kerneldbg_execution_continue", new { stop_id = stepped.GetProperty("stop_id").GetString(), tid = pid });
            await CallToolAsync(process, "kerneldbg_device_disconnect", new { });
        }
        finally
        {
            try { process.Kill(true); } catch { }
            try { await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5)); } catch { }
        }
    }

    [Fact]
    public async Task Device_hybrid_trace_round_trip_when_explicitly_enabled()
    {
        if (Environment.GetEnvironmentVariable("KERNELDBG_MCP_TRACE_SMOKE") != "1") return;
        var serial = Environment.GetEnvironmentVariable("KERNELDBG_MCP_SERIAL")
            ?? throw new InvalidOperationException("KERNELDBG_MCP_SERIAL is required");
        var pid = int.Parse(Environment.GetEnvironmentVariable("KERNELDBG_MCP_PID")
            ?? throw new InvalidOperationException("KERNELDBG_MCP_PID is required"));
        var startAddress = Environment.GetEnvironmentVariable("KERNELDBG_MCP_ADDRESS")
            ?? throw new InvalidOperationException("KERNELDBG_MCP_ADDRESS is required");
        var endAddress = Environment.GetEnvironmentVariable("KERNELDBG_MCP_TRACE_END")
            ?? throw new InvalidOperationException("KERNELDBG_MCP_TRACE_END is required");
        var loadBias = Environment.GetEnvironmentVariable("KERNELDBG_MCP_LOAD_BIAS")
            ?? throw new InvalidOperationException("KERNELDBG_MCP_LOAD_BIAS is required");
        var elfPath = Environment.GetEnvironmentVariable("KERNELDBG_MCP_TRACE_ELF")
            ?? throw new InvalidOperationException("KERNELDBG_MCP_TRACE_ELF is required");
        var outputPath = Path.Combine(Path.GetTempPath(), $"kerneldbg-mcp-trace-{Guid.NewGuid():N}.log");

        using var process = StartServer();
        try
        {
            await InitializeProtocolAsync(process);
            await CallToolAsync(process, "kerneldbg_initialize", new { });
            await CallToolAsync(process, "kerneldbg_device_connect", new { serial });
            await CallToolAsync(process, "kerneldbg_process_open", new { pid });
            var started = await CallToolAsync(process, "kerneldbg_trace_start", new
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
            var completed = await CallToolAsync(process, "kerneldbg_trace_wait", new
            {
                job_id = jobId,
                timeout_seconds = 30,
            });
            Assert.Equal("completed", completed.GetProperty("state").GetString());
            Assert.Equal(6, completed.GetProperty("instruction_count").GetInt64());
            Assert.True(File.Exists(outputPath));
            Assert.Equal(6, (await File.ReadAllLinesAsync(outputPath)).Count(line => line.StartsWith("[", StringComparison.Ordinal)));
            await CallToolAsync(process, "kerneldbg_device_disconnect", new { });
        }
        finally
        {
            try { process.Kill(true); } catch { }
            try { await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5)); } catch { }
            try { File.Delete(outputPath); } catch { }
        }
    }

    [Fact]
    public async Task Device_startup_watch_round_trip_when_explicitly_enabled()
    {
        if (Environment.GetEnvironmentVariable("KERNELDBG_MCP_STARTUP_SMOKE") != "1") return;
        var serial = Environment.GetEnvironmentVariable("KERNELDBG_MCP_SERIAL")
            ?? throw new InvalidOperationException("KERNELDBG_MCP_SERIAL is required");
        using var process = StartServer();
        Process? target = null;
        try
        {
            await InitializeProtocolAsync(process);
            await CallToolAsync(process, "kerneldbg_initialize", new { });
            await CallToolAsync(process, "kerneldbg_device_connect", new { serial });
            var watch = await CallToolAsync(process, "kerneldbg_startup_watch_add", new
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

            var stopped = await CallToolAsync(process, "kerneldbg_startup_wait", new
            {
                logical_id = logicalId,
                open_process = true,
                timeout_seconds = 15,
            });
            var hit = stopped.GetProperty("hit");
            var tid = hit.GetProperty("tid").GetInt32();
            Assert.True(hit.GetProperty("flags").GetString()!.Contains("EarlyStop", StringComparison.Ordinal));
            await CallToolAsync(process, "kerneldbg_execution_continue", new { stop_id = hit.GetProperty("stop_id").GetString(), tid });
            await CallToolAsync(process, "kerneldbg_startup_watch_clear", new { logical_id = logicalId });
            await target.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(0, target.ExitCode);
            await CallToolAsync(process, "kerneldbg_device_disconnect", new { });
        }
        finally
        {
            try { if (target is { HasExited: false }) target.Kill(true); } catch { }
            target?.Dispose();
            try { process.Kill(true); } catch { }
            try { await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5)); } catch { }
        }
    }

    private static Process StartServer()
    {
        var process = new Process
        {
            StartInfo = new ProcessStartInfo(ResolveServerPath())
            {
                UseShellExecute = false,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
            },
        };
        UseIsolatedServerInstance(process.StartInfo);
        Assert.True(process.Start());
        return process;
    }

    private static void UseIsolatedServerInstance(ProcessStartInfo startInfo)
        => startInfo.Environment["KERNELDBG_MCP_INSTANCE_MUTEX"] =
            $@"Local\KernelDBG.Mcp.Server.Tests.{Environment.ProcessId}.{Guid.NewGuid():N}";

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

    private static async Task InitializeProtocolAsync(Process process)
    {
        await SendAsync(process, new
        {
            jsonrpc = "2.0",
            id = 100,
            method = "initialize",
            @params = new
            {
                protocolVersion = "2025-06-18",
                capabilities = new { },
                clientInfo = new { name = "tests", version = "1" },
            },
        });
        using var response = await ReadAsync(process);
        Assert.Equal("kerneldbg-mcp", response.RootElement.GetProperty("result").GetProperty("serverInfo").GetProperty("name").GetString());
        await SendAsync(process, new { jsonrpc = "2.0", method = "notifications/initialized", @params = new { } });
    }

    private static int _requestId = 1000;

    private static async Task<JsonElement> CallToolAsync(Process process, string name, object arguments)
    {
        var id = Interlocked.Increment(ref _requestId);
        await SendAsync(process, new
        {
            jsonrpc = "2.0",
            id,
            method = "tools/call",
            @params = new { name, arguments },
        });
        using var response = await ReadAsync(process);
        var root = response.RootElement;
        if (root.TryGetProperty("error", out var protocolError))
            throw new InvalidOperationException(protocolError.ToString());
        var result = root.GetProperty("result");
        if (result.TryGetProperty("isError", out var isError) && isError.GetBoolean())
            throw new InvalidOperationException(result.GetProperty("content")[0].GetProperty("text").GetString());
        var text = result.GetProperty("content")[0].GetProperty("text").GetString() ?? "null";
        using var document = JsonDocument.Parse(text);
        return document.RootElement.Clone();
    }

    private static string ResolveServerPath()
    {
        var executable = OperatingSystem.IsWindows() ? "KernelDBG.Mcp.Server.exe" : "KernelDBG.Mcp.Server";
        var path = Path.Combine(AppContext.BaseDirectory, executable);
        if (File.Exists(path)) return path;
        throw new FileNotFoundException("MCP server executable was not copied to the test output", path);
    }

    private static async Task SendAsync(Process process, object message)
    {
        await process.StandardInput.WriteLineAsync(JsonSerializer.Serialize(message));
        await process.StandardInput.FlushAsync();
    }

    private static async Task<JsonDocument> ReadAsync(Process process)
    {
        var line = await process.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(10));
        if (line is null) throw new EndOfStreamException(await process.StandardError.ReadToEndAsync());
        return JsonDocument.Parse(line);
    }
}

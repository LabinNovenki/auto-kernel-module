using System.Diagnostics;
using System.Text.Json;
using KernelDBG.Avalonia.Client.Models;
using KernelDBG.Mcp.Server.Runtime;
using Microsoft.Extensions.Logging.Abstractions;

namespace KernelDBG.Mcp.Server.Tests;

public sealed class ExecutionStopContractTests
{
    [Fact]
    public async Task Unknown_breakpoint_id_fails_before_waiting()
    {
        await using var host = CreateHost();

        var stopwatch = Stopwatch.StartNew();
        var wait = host.WaitForExecutionStopCoreAsync(
            breakpointId: 404, tid: null, TimeSpan.FromSeconds(30), CancellationToken.None);

        Assert.True(wait.IsCompleted, "An unknown breakpoint must be rejected before entering the wait loop.");
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => wait);
        stopwatch.Stop();

        Assert.Contains("Unknown breakpoint id 404", error.Message, StringComparison.Ordinal);
        Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(1));
    }

    [Fact]
    public async Task Omitted_breakpoint_id_returns_any_buffered_stop_immediately()
    {
        await using var host = CreateHost();
        var stopped = CreateStop(breakpointId: 7, sequence: 101, tid: 2001);
        host.BufferBreakpointEvent(stopped);

        var wait = host.WaitForExecutionStopCoreAsync(
            breakpointId: null, tid: null, TimeSpan.FromSeconds(30), CancellationToken.None);

        Assert.True(wait.IsCompleted, "A buffered stop must be observed without waiting for another event signal.");
        var result = await wait;
        Assert.Equal("stopped", result.Outcome);
        Assert.True(result.Matched);
        Assert.Equal(stopped, result.Stop);
        Assert.Equal("stop:101", KernelDbgAgentHost.StopId(result.Stop!));
    }

    [Fact]
    public async Task Explicit_breakpoint_match_returns_complete_inline_snapshot()
    {
        await using var host = CreateHost();
        const uint breakpointId = 9;
        host.TrackActiveBreakpoint(breakpointId);
        host.BufferBreakpointEvent(CreateStop(breakpointId, sequence: 102, tid: 2002));

        var result = await host.WaitForExecutionStopCoreAsync(
            breakpointId, tid: 2002, TimeSpan.FromSeconds(30), CancellationToken.None);
        var response = Project(result);

        Assert.Equal("stopped", response.GetProperty("outcome").GetString());
        Assert.True(response.GetProperty("matched").GetBoolean());
        Assert.Equal((int)breakpointId, response.GetProperty("breakpoint_id").GetInt32());
        Assert.Equal("stop:102", response.GetProperty("stop_id").GetString());
        Assert.Equal("0x0000000000400066", response.GetProperty("pc").GetString());
        Assert.Equal("0x000000007fff0066", response.GetProperty("sp").GetString());
        Assert.Equal("hardware_breakpoint", response.GetProperty("stop_reason").GetString());

        var registers = response.GetProperty("registers");
        Assert.Equal("0x0000000000000066", registers.GetProperty("x0").GetString());
        Assert.Equal("0x0000000060000000", registers.GetProperty("pstate").GetString());
        Assert.Equal("0x000000000000abcd", response.GetProperty("extended_registers").GetProperty("fpcr").GetString());

        var nested = response.GetProperty("stop");
        Assert.Equal("stop:102", nested.GetProperty("stop_id").GetString());
        Assert.Equal((int)breakpointId, nested.GetProperty("breakpoint_id").GetInt32());
    }

    [Fact]
    public async Task Waiting_for_B_while_A_is_stopped_returns_non_matching_and_buffer()
    {
        await using var host = CreateHost();
        const uint expectedBreakpoint = 20;
        var actual = CreateStop(breakpointId: 10, sequence: 103, tid: 2003);
        host.TrackActiveBreakpoint(expectedBreakpoint);
        host.BufferBreakpointEvent(actual);

        var wait = host.WaitForExecutionStopCoreAsync(
            expectedBreakpoint, tid: null, TimeSpan.FromSeconds(30), CancellationToken.None);

        Assert.True(wait.IsCompleted, "A retained non-matching stop must be reported instead of causing an empty wait.");
        var result = await wait;
        var response = Project(result);
        Assert.Equal("non_matching_stop", result.Outcome);
        Assert.False(result.Matched);
        Assert.Null(result.Stop);
        var buffered = response.GetProperty("buffered_stops");
        Assert.Equal(1, buffered.GetArrayLength());
        Assert.Equal(10, buffered[0].GetProperty("breakpoint_id").GetInt32());
        Assert.Equal("stop:103", buffered[0].GetProperty("stop_id").GetString());

        // Reporting a mismatch must not consume the stop that made the mismatch actionable.
        var any = await host.WaitForExecutionStopCoreAsync(
            breakpointId: null, tid: null, TimeSpan.FromSeconds(30), CancellationToken.None);
        Assert.Equal(actual, any.Stop);
    }

    [Fact]
    public async Task Timeout_is_a_structured_result_instead_of_an_exception()
    {
        await using var host = CreateHost();
        const uint breakpointId = 30;
        host.TrackActiveBreakpoint(breakpointId);

        var result = await host.WaitForExecutionStopCoreAsync(
            breakpointId, tid: null, TimeSpan.FromMilliseconds(25), CancellationToken.None)
            .WaitAsync(TimeSpan.FromSeconds(2));
        var response = Project(result);

        Assert.Equal("timeout", result.Outcome);
        Assert.False(result.Matched);
        Assert.Null(result.Stop);
        Assert.Equal((int)breakpointId, response.GetProperty("requested_breakpoint_id").GetInt32());
        Assert.Equal(0, response.GetProperty("buffered_stops").GetArrayLength());
    }

    [Fact]
    public async Task Cleared_breakpoint_is_unknown_for_exact_wait_but_retained_stop_remains_available_to_any_wait()
    {
        await using var host = CreateHost();
        const uint breakpointId = 40;
        var stopped = CreateStop(breakpointId, sequence: 104, tid: 2004);
        host.TrackActiveBreakpoint(breakpointId);
        host.BufferBreakpointEvent(stopped);
        host.UntrackActiveBreakpoint(breakpointId);

        var exact = host.WaitForExecutionStopCoreAsync(
            breakpointId, tid: null, TimeSpan.FromSeconds(30), CancellationToken.None);
        Assert.True(exact.IsCompleted);
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => exact);
        Assert.Contains("does not exist or has been cleared", error.Message, StringComparison.Ordinal);

        var any = await host.WaitForExecutionStopCoreAsync(
            breakpointId: null, tid: null, TimeSpan.FromSeconds(30), CancellationToken.None);
        Assert.Equal("stopped", any.Outcome);
        Assert.Equal(stopped, any.Stop);
    }

    [Fact]
    public async Task Continued_stop_retirement_prevents_stale_wait_results()
    {
        await using var host = CreateHost();
        var stopped = CreateStop(breakpointId: 50, sequence: 105, tid: 2005);
        host.BufferBreakpointEvent(stopped);

        // ContinueStopAsync performs this retirement after the bridge accepts the resume.
        host.RetireStopEvent(stopped);

        var result = await host.WaitForExecutionStopCoreAsync(
            breakpointId: null, tid: null, TimeSpan.FromMilliseconds(25), CancellationToken.None)
            .WaitAsync(TimeSpan.FromSeconds(2));
        Assert.Equal("timeout", result.Outcome);
        Assert.Empty(result.BufferedStops);
        Assert.Null(result.Stop);
    }

    [Fact]
    public async Task Stops_from_multiple_tids_have_unique_stop_ids()
    {
        await using var host = CreateHost();
        var first = CreateStop(breakpointId: 60, sequence: 106, tid: 3001);
        var second = CreateStop(breakpointId: 60, sequence: 107, tid: 3002);
        host.BufferBreakpointEvent(first);
        host.BufferBreakpointEvent(second);

        Assert.NotEqual(KernelDbgAgentHost.StopId(first), KernelDbgAgentHost.StopId(second));
        using var document = JsonDocument.Parse(McpJson.Serialize(host.GetStops()));
        var stopIds = document.RootElement.EnumerateArray()
            .Select(stop => stop.GetProperty("stop_id").GetString())
            .ToArray();
        Assert.Equal(2, stopIds.Distinct(StringComparer.Ordinal).Count());
        Assert.Contains("stop:106", stopIds);
        Assert.Contains("stop:107", stopIds);
    }

    private static KernelDbgAgentHost CreateHost()
        => new(NullLogger<KernelDbgAgentHost>.Instance);

    private static BreakpointHit CreateStop(uint breakpointId, ulong sequence, int tid)
    {
        RegisterValue[] generalRegisters =
        [
            new("general", "X0", $"0x{sequence:x16}", "test snapshot"),
            new("general", "PSTATE", "0x0000000060000000", "test snapshot"),
        ];
        RegisterValue[] extendedRegisters =
        [
            new("system", "FPCR", "0x000000000000abcd", "test snapshot"),
        ];
        return new BreakpointHit(
            breakpointId, sequence, sequence * 1_000,
            0x0000_0000_0040_0000 + sequence,
            0x0000_0000_0040_0000 + sequence,
            0x0000_0000_7fff_0000 + sequence,
            Pid: 2000, Tid: tid, BreakpointType.Execute,
            BreakpointEventFlags.Stopped, SequenceGap: false,
            generalRegisters, extendedRegisters, RuleHandle: breakpointId + 100);
    }

    private static JsonElement Project(ExecutionStopWaitResult result)
    {
        using var document = JsonDocument.Parse(McpJson.Serialize(
            KernelDbgAgentHost.ProjectExecutionWait(result)));
        return document.RootElement.Clone();
    }
}

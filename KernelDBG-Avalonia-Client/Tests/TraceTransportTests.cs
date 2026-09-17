using System.Buffers.Binary;
using System.Reflection;
using System.Net;
using System.Net.Sockets;
using KernelDBG.Avalonia.Client.Infrastructure.Protocol;
using KernelDBG.Avalonia.Client.Services;
using KernelDBG.Avalonia.Client.Models;

namespace KernelDBG.Avalonia.Client.Tests;

public sealed class TraceTransportTests
{
    [Fact]
    public void Maps_history_page_keeps_nonzero_offsets_and_distinct_revisions()
    {
        var payload = new WireWriter().U32(2).U32(1).U32(2).U32(1).U64(2).U32(1)
            .U64(0x10000000000).U64(0x10000001000).U64(0x4000).U64(123)
            .String("r-xp").String("00:05").String("/memfd:jit (deleted)").Build();
        var page = DebugSession.ParseTraceMapsPage(payload);
        Assert.False(page.HasMore);
        Assert.Equal(1, page.StartCursor);
        Assert.Equal(2UL, page.Revisions.Single().Revision);
        Assert.Equal(0x4000UL, page.Revisions[0].Regions[0].Offset);
        Assert.Equal("/memfd:jit (deleted)", page.Revisions[0].Regions[0].Path);
    }

    [Fact]
    public void Maps_history_rejects_invalid_region_bounds()
    {
        var payload = new WireWriter().U32(1).U32(1).U32(1).U32(0).U64(1).U32(1)
            .U64(0x2000).U64(0x1000).U64(0).U64(0).String("r-xp").String("00:00").String("").Build();
        Assert.Throws<WireProtocolException>(() => DebugSession.ParseTraceMapsPage(payload));
    }

    [Fact]
    public void Profile_read_budget_prevents_unpageable_events_and_counts_pointer_reads()
    {
        var capture = new TraceMemoryCapture(TraceCaptureKind.Absolute, 0x1000, 0, 0, 0, 0, 262144);
        DebugSession.ValidateTraceCaptureBudget(Enumerable.Repeat(capture, 16).ToArray());
        Assert.Throws<ArgumentException>(() => DebugSession.ValidateTraceCaptureBudget(Enumerable.Repeat(capture, 17).ToArray()));
        Assert.Throws<ArgumentException>(() => DebugSession.ValidateTraceCaptureBudget(Enumerable.Repeat(capture with { PointerOffsets = [0] }, 16).ToArray()));
    }

    [Fact]
    public void Simd_snapshot_round_trip_preserves_all_32_vectors_and_control_registers()
    {
        var registers = Enumerable.Range(0, 512).Select(index => (byte)index).ToArray();
        var payload = SimdPage(512).Bytes(registers).U32(0x1234).U32(0x5678).String("thread_only").String("").Build();
        var simd = DebugSession.ParseTracePage(payload, true).Events.Single().Simd!;
        Assert.Equal(registers, simd.Registers);
        Assert.Equal(0x1234u, simd.Fpsr);
        Assert.Equal(0x5678u, simd.Fpcr);
    }

    [Theory]
    [InlineData(511)]
    [InlineData(513)]
    public void Simd_snapshot_rejects_inconsistent_vector_length(uint length)
        => Assert.Throws<WireProtocolException>(() => DebugSession.ParseTracePage(SimdPage(length).Build(), true));

    private static WireWriter SimdPage(uint length) => new WireWriter().U32(1).U32(1).U32(1).U32(0)
        .U64(1).U64(2).I32(123).I32(124).U64(100).U32(1).U64(0x1000).U64(0x1000).U64(0x2000)
        .U32(0).U32(0).U32(0).U64(1).U64(101).U32(0).U64(0x60000000).U64(0x3000).U32(0)
        .U32(1).I32(0).U32(length);

    [Fact]
    public async Task Cancelling_an_inflight_mutation_closes_the_socket_for_owner_cleanup()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0); listener.Start();
        try
        {
            await using var bridge = new BridgeClient();
            await bridge.ConnectAsync(((IPEndPoint)listener.LocalEndpoint).Port, TimeSpan.FromSeconds(2));
            using var peer = await listener.AcceptTcpClientAsync();
            using var cancel = new CancellationTokenSource();
            var closed = false; bridge.Closed += _ => closed = true;
            var operation = bridge.RequestAsync(WireCommand.StartTraceSession, [], cancellationToken: cancel.Token);
            var header = new byte[32]; await peer.GetStream().ReadExactlyAsync(header);
            cancel.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => operation);
            Assert.True(closed);
        }
        finally { listener.Stop(); }
    }

    [Fact]
    public void Modern_status_uses_session_delta_and_preserves_sticky_gap()
    {
        var data = new WireWriter().U32(0).U32(1).U32(3).U32(1).U64(101).U64(104).String("max_events").U64(2)
            .U64(55).U64(57).U64(0).U32(0).U64(100).U64(200).U64(300).U32(4).U64(4096).U64(8192).String("stream").U32(1).Build();
        var status = DebugSession.ParseTraceStatus(data);
        Assert.Equal(2UL, status.DroppedEventsDelta);
        Assert.Equal(55UL, status.DroppedEventsStart);
        Assert.True(status.SequenceGap);
        Assert.False(status.IntegrityComplete);
        Assert.Equal("stream", status.RetentionPolicy);
    }

    [Fact]
    public void Legacy_status_does_not_claim_integrity_without_a_baseline()
    {
        var data = new WireWriter().U32(0).U32(1).U32(0).U32(0).U64(0).U64(0).String("max_events").U64(0).Build();
        Assert.False(DebugSession.ParseTraceStatus(data).IntegrityComplete);
    }

    [Theory]
    [InlineData(2, 0, 3, 3)]
    [InlineData(2, 1, 2, 0)]
    [InlineData(2, 10001, 2, 0)]
    public void Malformed_pagination_is_rejected(uint total, uint returned, uint next, uint start)
    {
        var data = new WireWriter().U32(total).U32(returned).U32(next).U32(start).Build();
        Assert.Throws<WireProtocolException>(() => DebugSession.ParseTracePage(data, true));
    }

    [Fact]
    public void Empty_last_page_is_repeatable_and_has_no_more()
    {
        var data = new WireWriter().U32(25).U32(0).U32(25).U32(25).Build();
        var first = DebugSession.ParseTracePage(data, true);
        var second = DebugSession.ParseTracePage(data, true);
        Assert.Equal(first.NextCursor, second.NextCursor);
        Assert.Equal(25, first.StartCursor);
        Assert.False(first.HasMore);
    }

    [Theory]
    [InlineData(9)]
    [InlineData(10)]
    [InlineData(11)]
    public void Reader_accepts_current_and_previous_wire_versions(int version)
    {
        var encoded = WireProtocol.Encode(new WireFrame(WireCommand.Ping, 1, 0, 0, 0, []));
        BinaryPrimitives.WriteUInt16LittleEndian(encoded.AsSpan(4), (ushort)version);
        Assert.Equal(WireCommand.Ping, WireProtocol.DecodeHeader(encoded, []).Command);
    }

    [Theory]
    [InlineData(8)]
    [InlineData(12)]
    public void Reader_rejects_unsupported_wire_versions(int version)
    {
        var encoded = WireProtocol.Encode(new WireFrame(WireCommand.Ping, 1, 0, 0, 0, []));
        BinaryPrimitives.WriteUInt16LittleEndian(encoded.AsSpan(4), (ushort)version);
        Assert.Throws<WireProtocolException>(() => WireProtocol.DecodeHeader(encoded, []));
    }

    [Fact]
    public void Hello_rejects_kernel_abi_mismatch()
    {
        var payload = new WireWriter().U32(9).U32(8).U32(0).U32(262144).U32(64).U32(256).String("test").String("test").Build();
        var method = typeof(DebugSession).GetMethod("ParseBridgeInfo", BindingFlags.Static | BindingFlags.NonPublic)!;
        var error = Assert.Throws<TargetInvocationException>(() => method.Invoke(null, [payload]));
        Assert.IsType<WireProtocolException>(error.InnerException);
    }
}

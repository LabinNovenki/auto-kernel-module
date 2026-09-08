using KernelDBG.Avalonia.Client.Infrastructure.Protocol;
using KernelDBG.Avalonia.Client.Models;
using System.Net;
using System.Net.Sockets;

namespace KernelDBG.Avalonia.Client.Tests;

public sealed class WireProtocolTests
{
    [Fact]
    public void Frame_round_trip_preserves_all_header_fields_and_payload()
    {
        var source = new WireFrame(WireCommand.QueryAddress, 42, -14, FrameFlags.Response, 0x1122334455667788, [1, 2, 3, 4]);

        var encoded = WireProtocol.Encode(source);
        var decoded = WireProtocol.DecodeHeader(encoded.AsSpan(0, WireProtocol.HeaderSize), encoded[WireProtocol.HeaderSize..]);

        Assert.Equal(source.Command, decoded.Command);
        Assert.Equal(source.RequestId, decoded.RequestId);
        Assert.Equal(source.Status, decoded.Status);
        Assert.Equal(source.Flags, decoded.Flags);
        Assert.Equal(source.SessionId, decoded.SessionId);
        Assert.Equal(source.Payload, decoded.Payload);
    }

    [Fact]
    public void Reader_and_writer_round_trip_little_endian_payload()
    {
        var payload = new WireWriter().U32(0xdeadbeef).I32(-123).U64(0xfedcba9876543210).String("内核调试").Build();
        var reader = new WireReader(payload);

        Assert.Equal(0xdeadbeefu, reader.U32());
        Assert.Equal(-123, reader.I32());
        Assert.Equal(0xfedcba9876543210ul, reader.U64());
        Assert.Equal("内核调试", reader.String());
        reader.Done();
    }

    [Theory]
    [InlineData(false, 0u)]
    [InlineData(true, (uint)EarlyAttachWatchFlags.AllowExternalDebuggerHandoff)]
    public void Startup_watch_wire_flags_preserve_external_debugger_handoff(bool enabled, uint expectedFlags)
    {
        var payload = new WireWriter()
            .U32((uint)EarlyAttachWatchType.ProcessName)
            .U32(10_000)
            .U32(60_000)
            .U32(enabled ? (uint)EarlyAttachWatchFlags.AllowExternalDebuggerHandoff : 0)
            .String("com.example.target")
            .Build();
        var reader = new WireReader(payload);

        Assert.Equal((uint)EarlyAttachWatchType.ProcessName, reader.U32());
        Assert.Equal(10_000u, reader.U32());
        Assert.Equal(60_000u, reader.U32());
        Assert.Equal(expectedFlags, reader.U32());
        Assert.Equal("com.example.target", reader.String());
        reader.Done();
    }

    [Fact]
    public void Reader_rejects_truncated_and_trailing_payloads()
    {
        Assert.Throws<WireProtocolException>(() => new WireReader([1, 2, 3]).U32());
        var reader = new WireReader([1]);
        Assert.Throws<WireProtocolException>(reader.Done);
    }

    [Fact]
    public void Decoder_rejects_wrong_magic()
    {
        var encoded = WireProtocol.Encode(new WireFrame(WireCommand.Ping, 1, 0, 0, 0, []));
        encoded[0] ^= 0xff;
        Assert.Throws<WireProtocolException>(() => WireProtocol.DecodeHeader(encoded.AsSpan(0, 32), []));
    }

    [Fact]
    public async Task Idle_heartbeat_does_not_queue_behind_an_active_bridge_request()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var received = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var server = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync();
            await using var stream = client.GetStream();
            var request = await ReadFrameAsync(stream);
            received.TrySetResult();
            await release.Task;
            await stream.WriteAsync(WireProtocol.Encode(request with
            {
                Status = 0,
                Flags = FrameFlags.Response,
                Payload = [],
            }));
        });

        await using var bridge = new BridgeClient();
        await bridge.ConnectAsync(port, TimeSpan.FromSeconds(2));
        var active = bridge.RequestAsync(WireCommand.Ping, timeout: TimeSpan.FromSeconds(2));
        await received.Task.WaitAsync(TimeSpan.FromSeconds(2));

        var heartbeat = await bridge.TryRequestIfIdleAsync(WireCommand.QueryProcess, timeout: TimeSpan.FromSeconds(2));

        Assert.Null(heartbeat);
        release.TrySetResult();
        await active;
        await server;
        listener.Stop();
    }

    [Fact]
    public async Task Bridge_response_errors_do_not_close_client_connection()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var releaseServer = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var server = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync();
            await using var stream = client.GetStream();
            var first = await ReadFrameAsync(stream);
            var errorPayload = new WireWriter().String("process_vm_readv process memory: Bad address").Build();
            await stream.WriteAsync(WireProtocol.Encode(first with
            {
                Status = -14,
                Flags = FrameFlags.Response,
                Payload = errorPayload,
            }));

            var second = await ReadFrameAsync(stream);
            await stream.WriteAsync(WireProtocol.Encode(second with
            {
                Status = 0,
                Flags = FrameFlags.Response,
                Payload = [],
            }));
            await releaseServer.Task.WaitAsync(TimeSpan.FromSeconds(5));
        });

        await using var bridge = new BridgeClient();
        var closed = false;
        bridge.Closed += _ => closed = true;
        await bridge.ConnectAsync(port, TimeSpan.FromSeconds(2));

        var error = await Assert.ThrowsAsync<BridgeResponseException>(
            () => bridge.RequestAsync(WireCommand.ReadMemoryEx, new byte[16], TimeSpan.FromSeconds(2)));
        Assert.Equal(-14, error.Status);
        Assert.False(closed);

        await bridge.RequestAsync(WireCommand.Ping, [], TimeSpan.FromSeconds(2));
        Assert.False(closed);
        releaseServer.TrySetResult();
        await server;
        listener.Stop();
    }

    private static async Task<WireFrame> ReadFrameAsync(NetworkStream stream)
    {
        var header = new byte[WireProtocol.HeaderSize];
        await stream.ReadExactlyAsync(header);
        var payloadLength = BitConverter.ToUInt32(header, 16);
        var payload = new byte[payloadLength];
        if (payload.Length != 0) await stream.ReadExactlyAsync(payload);
        return WireProtocol.DecodeHeader(header, payload);
    }
}

using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;

namespace KernelDBG.Avalonia.Client.Infrastructure.Protocol;

internal sealed class BridgeClient : IAsyncDisposable
{
    private sealed record Pending(WireCommand Command, TaskCompletionSource<byte[]> Completion);
    private readonly ConcurrentDictionary<uint, Pending> _pending = new();
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private readonly CancellationTokenSource _lifetime = new();
    private TcpClient? _client;
    private NetworkStream? _stream;
    private Task? _receiveLoop;
    private uint _nextRequestId = 1;
    private ulong? _expectedSessionId;
    private int _closed;
    public ushort ProtocolVersion { get; private set; } = WireProtocol.PreviousVersion;

    public event Action<WireFrame>? EventReceived;
    public event Action<Exception?>? Closed;

    public async Task ConnectAsync(int port, TimeSpan timeout, CancellationToken cancellationToken = default)
    {
        if (port is < 1 or > 65535) throw new ArgumentOutOfRangeException(nameof(port));
        if (_client is not null) throw new InvalidOperationException("Bridge client is already connected");
        _client = new TcpClient { NoDelay = true };
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        linked.CancelAfter(timeout);
        await _client.ConnectAsync(IPAddress.Loopback, port, linked.Token);
        _stream = _client.GetStream();
        _receiveLoop = ReceiveLoopAsync(_lifetime.Token);
    }

    public Task<byte[]> AuthenticateAsync(byte[] token, CancellationToken cancellationToken = default)
    {
        if (token.Length != WireProtocol.TokenSize) throw new ArgumentException("Invalid bridge authentication token", nameof(token));
        _expectedSessionId = BinaryPrimitives.ReadUInt64LittleEndian(token);
        return RequestAsync(WireCommand.Hello, token, TimeSpan.FromSeconds(8), cancellationToken);
    }

    public async Task<byte[]> RequestAsync(WireCommand command, byte[]? payload = null, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
        => await RequestCoreAsync(command, payload, timeout, false, cancellationToken).ConfigureAwait(false)
            ?? throw new InvalidOperationException("A required bridge request was not sent");

    public Task<byte[]?> TryRequestIfIdleAsync(
        WireCommand command,
        byte[]? payload = null,
        TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
        => RequestCoreAsync(command, payload, timeout, true, cancellationToken);

    private async Task<byte[]?> RequestCoreAsync(
        WireCommand command,
        byte[]? payload,
        TimeSpan? timeout,
        bool requireIdle,
        CancellationToken cancellationToken)
    {
        var stream = _stream ?? throw new InvalidOperationException("Android debug bridge is not connected");
        if (Volatile.Read(ref _closed) != 0) throw new IOException("Android debug bridge is closed");
        uint id = 0;
        TaskCompletionSource<byte[]>? completion = null;
        try
        {
            await _writeLock.WaitAsync(cancellationToken);
            try
            {
                if (requireIdle && !_pending.IsEmpty) return null;
                id = AllocateRequestId();
                completion = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
                if (!_pending.TryAdd(id, new Pending(command, completion))) throw new InvalidOperationException("Duplicate bridge request id");
                var bytes = WireProtocol.Encode(new WireFrame(command, id, 0, 0, 0, payload ?? [], ProtocolVersion));
                await stream.WriteAsync(bytes, cancellationToken);
                await stream.FlushAsync(cancellationToken);
            }
            finally { _writeLock.Release(); }
            return await completion.Task.WaitAsync(timeout ?? TimeSpan.FromSeconds(10), cancellationToken);
        }
        catch (TimeoutException)
        {
            var error = new TimeoutException($"Bridge command {(ushort)command} timed out");
            Fail(error, error); throw error;
        }
        catch (BridgeResponseException) { throw; }
        catch (OperationCanceledException error) when (cancellationToken.IsCancellationRequested)
        {
            // A cancelled request may already have changed target state, or left a partial
            // frame on the stream. Closing the owner connection makes bridge/kernel cleanup
            // authoritative before another request can race the unknown result.
            if (id != 0) Fail(error, error);
            throw;
        }
        catch when (Volatile.Read(ref _closed) != 0) { throw; }
        catch (Exception error)
        {
            Fail(error, error); throw;
        }
        finally
        {
            if (id != 0) _pending.TryRemove(id, out _);
        }
    }

    private async Task ReceiveLoopAsync(CancellationToken cancellationToken)
    {
        Exception? failure = null;
        try
        {
            var stream = _stream!;
            while (!cancellationToken.IsCancellationRequested)
            {
                var header = new byte[WireProtocol.HeaderSize];
                await stream.ReadExactlyAsync(header, cancellationToken);
                var size = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(16, 4));
                if (size > WireProtocol.MaxPayload) throw new WireProtocolException("Frame payload exceeds protocol limit");
                var payload = new byte[size];
                if (size != 0) await stream.ReadExactlyAsync(payload, cancellationToken);
                Dispatch(WireProtocol.DecodeHeader(header, payload));
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { }
        catch (EndOfStreamException) { }
        catch (Exception error) { failure = error; }
        finally { Fail(failure ?? new IOException("Android debug bridge disconnected"), failure); }
    }

    private void Dispatch(WireFrame frame)
    {
        if (frame.Command == WireCommand.Hello && frame.Status == 0 && frame.Payload.Length >= 4)
        {
            var offered = BinaryPrimitives.ReadUInt32LittleEndian(frame.Payload);
            if (offered is not (WireProtocol.Version or 10 or WireProtocol.PreviousVersion))
                throw new WireProtocolException($"Unsupported bridge protocol {offered}");
            ProtocolVersion = (ushort)offered;
        }
        if (_expectedSessionId is ulong expected && frame.SessionId != expected)
            throw new WireProtocolException("Bridge session id did not match authenticated session");
        if (frame.Flags.HasFlag(FrameFlags.Event) || frame.RequestId == 0) { EventReceived?.Invoke(frame); return; }
        if (!frame.Flags.HasFlag(FrameFlags.Response)) throw new WireProtocolException("Bridge sent a non-response frame");
        if (!_pending.TryGetValue(frame.RequestId, out var pending)) return;
        if (pending.Command != frame.Command) { pending.Completion.TrySetException(new WireProtocolException("Bridge response command mismatch")); return; }
        if (frame.Status != 0)
        {
            var message = $"Android bridge error {frame.Status}";
            try { var reader = new WireReader(frame.Payload); message = reader.String(); }
            catch { }
            pending.Completion.TrySetException(new BridgeResponseException(frame.Status, message));
            return;
        }
        pending.Completion.TrySetResult(frame.Payload);
    }

    private uint AllocateRequestId()
    {
        var id = _nextRequestId;
        _nextRequestId = _nextRequestId == uint.MaxValue ? 1 : _nextRequestId + 1;
        return id;
    }

    private void Fail(Exception reason, Exception? reported)
    {
        if (Interlocked.Exchange(ref _closed, 1) != 0) return;
        _lifetime.Cancel();
        try { _client?.Close(); } catch { }
        foreach (var request in _pending.Values) request.Completion.TrySetException(reason);
        _pending.Clear();
        Closed?.Invoke(reported);
    }

    public async ValueTask DisposeAsync()
    {
        Fail(new IOException("Android debug bridge connection closed"), null);
        if (_receiveLoop is not null)
        {
            try { await _receiveLoop; } catch { }
        }
        _writeLock.Dispose(); _lifetime.Dispose(); _client?.Dispose();
    }
}

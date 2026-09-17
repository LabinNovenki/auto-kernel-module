using System.Buffers.Binary;
using System.Text;

namespace KernelDBG.Avalonia.Client.Infrastructure.Protocol;

internal enum WireCommand : ushort
{
    Hello = 1, Ping = 2, ListProcesses = 10, OpenProcess = 11, QueryProcess = 12,
    ListThreads = 13, ListRegions = 14, ReadMemory = 15, QueryAddress = 16, ReadMemoryEx = 17,
    SetBreakpoint = 20, ClearBreakpoint = 21, ListBreakpoints = 22,
    ResumeBreakpoint = 23,
    AddWatch = 24, ClearWatch = 25, ListWatches = 26,
    WriteMemory = 27, InjectLibrary = 28, ResumeWithRegs = 29,
    SetThreadBreakpoint = 30, ResumeStoppedWithRegs = 31,
    StartTraceSession = 40, TraceSessionStatus = 41, TraceSessionEvents = 42,
    TraceSessionStop = 43, TraceSessionExport = 44,
    BreakpointCoverage = 45,
    TraceSessionMaps = 46,
    BreakpointCapacity = 47, UserEntry = 48, AddScopedWatch = 49, ClearWatchStatus = 50,
    BreakpointHit = 0x8001,
    WatchExpired = 0x8002,
    TraceEvent = 0x8003,
    LifecycleEvent = 0x8004,
}

[Flags]
internal enum FrameFlags : uint { Response = 1, Event = 2 }

internal sealed record WireFrame(
    WireCommand Command, uint RequestId, int Status, FrameFlags Flags, ulong SessionId, byte[] Payload,
    ushort Version = WireProtocol.Version);

internal sealed class WireProtocolException(string message) : Exception(message);
internal sealed class BridgeResponseException(int status, string message) : Exception(message)
{
    public int Status { get; } = status;
}

internal static class WireProtocol
{
    public const uint Magic = 0x4742444b;
    public const ushort Version = 11;
    public const ushort PreviousVersion = 9;
    public const int HeaderSize = 32;
    public const int MaxPayload = 8 * 1024 * 1024;
    public const int TokenSize = 32;

    public static byte[] Encode(WireFrame frame)
    {
        if (frame.Payload.Length > MaxPayload) throw new WireProtocolException("Frame payload exceeds protocol limit");
        var data = new byte[HeaderSize + frame.Payload.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(0, 4), Magic);
        BinaryPrimitives.WriteUInt16LittleEndian(data.AsSpan(4, 2), frame.Version);
        BinaryPrimitives.WriteUInt16LittleEndian(data.AsSpan(6, 2), (ushort)frame.Command);
        BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(8, 4), frame.RequestId);
        BinaryPrimitives.WriteInt32LittleEndian(data.AsSpan(12, 4), frame.Status);
        BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(16, 4), (uint)frame.Payload.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(20, 4), (uint)frame.Flags);
        BinaryPrimitives.WriteUInt64LittleEndian(data.AsSpan(24, 8), frame.SessionId);
        frame.Payload.CopyTo(data, HeaderSize);
        return data;
    }

    public static WireFrame DecodeHeader(ReadOnlySpan<byte> header, byte[] payload)
    {
        if (header.Length != HeaderSize) throw new WireProtocolException("Truncated bridge frame header");
        if (BinaryPrimitives.ReadUInt32LittleEndian(header[..4]) != Magic) throw new WireProtocolException("Invalid bridge frame magic");
        var version = BinaryPrimitives.ReadUInt16LittleEndian(header.Slice(4, 2));
        if (version is not (Version or 10 or PreviousVersion)) throw new WireProtocolException($"Unsupported bridge protocol {version}");
        var declared = BinaryPrimitives.ReadUInt32LittleEndian(header.Slice(16, 4));
        if (declared > MaxPayload || declared != payload.Length) throw new WireProtocolException("Invalid bridge payload length");
        return new WireFrame(
            (WireCommand)BinaryPrimitives.ReadUInt16LittleEndian(header.Slice(6, 2)),
            BinaryPrimitives.ReadUInt32LittleEndian(header.Slice(8, 4)),
            BinaryPrimitives.ReadInt32LittleEndian(header.Slice(12, 4)),
            (FrameFlags)BinaryPrimitives.ReadUInt32LittleEndian(header.Slice(20, 4)),
            BinaryPrimitives.ReadUInt64LittleEndian(header.Slice(24, 8)), payload, version);
    }
}

internal sealed class WireWriter
{
    private readonly MemoryStream _stream = new();
    public WireWriter U32(uint value) { Span<byte> bytes = stackalloc byte[4]; BinaryPrimitives.WriteUInt32LittleEndian(bytes, value); _stream.Write(bytes); return this; }
    public WireWriter I32(int value) { Span<byte> bytes = stackalloc byte[4]; BinaryPrimitives.WriteInt32LittleEndian(bytes, value); _stream.Write(bytes); return this; }
    public WireWriter U64(ulong value) { Span<byte> bytes = stackalloc byte[8]; BinaryPrimitives.WriteUInt64LittleEndian(bytes, value); _stream.Write(bytes); return this; }
    public WireWriter Bytes(ReadOnlySpan<byte> value) { _stream.Write(value); return this; }
    public WireWriter String(string value) { var bytes = Encoding.UTF8.GetBytes(value); U32((uint)bytes.Length); return Bytes(bytes); }
    public byte[] Build() => _stream.ToArray();
}

internal sealed class WireReader(byte[] data)
{
    private int _offset;
    public int Remaining => data.Length - _offset;
    public uint U32() { Require(4); var value = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(_offset, 4)); _offset += 4; return value; }
    public int I32() { Require(4); var value = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(_offset, 4)); _offset += 4; return value; }
    public ulong U64() { Require(8); var value = BinaryPrimitives.ReadUInt64LittleEndian(data.AsSpan(_offset, 8)); _offset += 8; return value; }
    public byte[] Bytes(int length) { Require(length); var value = data.AsSpan(_offset, length).ToArray(); _offset += length; return value; }
    public string String() { var length = U32(); if (length > WireProtocol.MaxPayload) throw new WireProtocolException("String exceeds protocol limit"); return Encoding.UTF8.GetString(Bytes(checked((int)length))); }
    public void Done() { if (Remaining != 0) throw new WireProtocolException($"Unexpected {Remaining} trailing payload bytes"); }
    private void Require(int length) { if (length < 0 || _offset > data.Length - length) throw new WireProtocolException("Truncated bridge payload"); }
}

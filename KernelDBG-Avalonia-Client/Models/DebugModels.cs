using System.Collections.ObjectModel;

namespace KernelDBG.Avalonia.Client.Models;

public enum DeviceState { Device, Offline, Unauthorized, Unknown }
public enum BreakpointType : uint { Execute = 1, Write = 2, ReadWrite = 3 }
public enum BreakpointThreadScope : uint { Exact = 0, AllCurrent = 1, AllCurrentAndFuture = 2 }
public sealed record BreakpointThreadCoverage(uint BreakpointId, BreakpointThreadScope ThreadScope,
    IReadOnlyDictionary<int, ulong> Threads, IReadOnlyDictionary<int, int> Failures);
public enum BreakpointResumeAction : uint { Continue = 1, SingleStep = 2 }
public enum EarlyAttachWatchType : uint { NativeExec = 1, ProcessName = 2, Library = 3 }
[Flags]
public enum EarlyAttachWatchFlags : uint
{
    None = 0,
    AllowExternalDebuggerHandoff = 1 << 0,
}
public enum EarlyStopReason : uint { None = 0, NativeExec = 1, ProcessName = 2, Library = 3 }
[Flags]
public enum BreakpointEventFlags : uint
{
    None = 0,
    Stopped = 1 << 0,
    BreakpointDisabled = 1 << 1,
    SingleStep = 1 << 2,
    EarlyStop = 1 << 3,
    AutoResumed = 1 << 4,
    ExternalDebuggerHandoff = 1 << 6,
}
public enum MemoryReadMethod : uint { Kernel = 1, ProcessVmRead = 2 }
public enum MemorySearchValueType { Byte, Int16, Int32, Int64, Float, Double, ByteArray, Utf8String }

public sealed record MemoryDisplayUnitChoice(int ByteCount, string Name)
{
    public override string ToString() => Name;
}

public sealed record MemoryReadMethodChoice(MemoryReadMethod Method, string Name, string Description)
{
    public override string ToString() => Name;
}

public sealed record MemorySearchValueTypeChoice(MemorySearchValueType Type, string Name)
{
    public override string ToString() => Name;
}

public sealed record EarlyAttachWatchTypeChoice(EarlyAttachWatchType Type, string Name, string Hint)
{
    public override string ToString() => Name;
}

public sealed record EarlyAttachRule(
    uint Id, EarlyAttachWatchType Type, uint Uid, uint TimeoutMs, bool AllowExternalDebuggerHandoff, bool Matched,
    int MatchedPid, int MatchedTid, string Pattern)
{
    public string TypeText => Type switch
    {
        EarlyAttachWatchType.NativeExec => "程序启动",
        EarlyAttachWatchType.ProcessName => "进程名称",
        EarlyAttachWatchType.Library => "动态库加载",
        _ => Type.ToString(),
    };
    public string UidText => Uid == uint.MaxValue ? "任意 UID" : $"UID {Uid}";
    public string TimeoutText => $"等待命中 {TimeoutMs / 1000.0:0.#} 秒";
    public string StateText => Matched ? $"已命中 PID {MatchedPid} / TID {MatchedTid}" : "监听中";
}

public sealed record AdbDevice(
    string Serial, DeviceState State, string Model, string Product, string Device, string? TransportId)
{
    public string DisplayName => string.IsNullOrWhiteSpace(Model) ? Serial : $"{Model} · {Serial}";
    public string StateText => State.ToString().ToLowerInvariant();
    public bool CanConnect => State == DeviceState.Device;
}

public sealed record BridgeInfo(
    uint ProtocolVersion, uint KernelAbi, uint FeatureFlags, uint MaxRead,
    uint PerfHandleBudget, uint EventCapacity, string KernelRelease, string DeviceModel,
    uint? ExecuteHardwareSlots = null, uint? WatchpointHardwareSlots = null);

public sealed record ConnectionInfo(AdbDevice Device, BridgeInfo Bridge, int LocalPort);

public sealed record ConnectionDiagnostic(
    DateTimeOffset OccurredAt, string Stage, string Message, string? ExceptionType,
    string? BridgeLogTail, bool StopsInvalidated);

public sealed record TargetLaunchResult(int? LauncherPid, string Stdout, string Stderr);

public record ProcessSummary(
    int Pid, int Tgid, int ParentPid, uint Uid, ulong RssBytes, ulong StartTimeTicks,
    string State, string Name, string CommandLine)
{
    public string DisplayName => !string.IsNullOrWhiteSpace(Name)
        ? Name : !string.IsNullOrWhiteSpace(CommandLine) ? CommandLine : $"PID {Pid}";
    public string Detail => !string.IsNullOrWhiteSpace(CommandLine) ? CommandLine : $"uid:{Uid}";
    public string RssText => Formatters.FormatBytes(RssBytes);
    public string Avatar => DisplayName.Length == 0 ? "?" : DisplayName[..1].ToUpperInvariant();
}

public sealed record ProcessMetadata(
    int Pid, int Tgid, int ParentPid, uint Uid, ulong RssBytes, ulong StartTimeTicks,
    string State, string Name, string CommandLine, uint ThreadCount, ulong MmCookie,
    ulong PgdPhysical, ulong StartCode, ulong EndCode, ulong StartData, ulong EndData,
    ulong StartBrk, ulong Brk, ulong StartStack, string Executable, string SecurityContext)
    : ProcessSummary(Pid, Tgid, ParentPid, Uid, RssBytes, StartTimeTicks, State, Name, CommandLine);

public sealed record ThreadInfo(int Tid, ulong StartTimeTicks, string State, string Name);

public sealed record MemoryRegion(
    ulong Start, ulong End, ulong Offset, ulong Inode, string Permissions, string Device, string Path)
{
    public string StartText => Formatters.Hex(Start);
    public string EndText => Formatters.Hex(End);
    public string RangeText => $"{Start:x}-{End:x}";
    public string OffsetText => $"{Offset:x8}";
    public string DisplayPath => string.IsNullOrWhiteSpace(Path) ? "[anonymous]" : Path;
    public string MapsLine => $"{RangeText} {Permissions,-4} {OffsetText} {Device} {Inode} {Path}".TrimEnd();
    public bool Executable => Permissions.Contains('x');
    public bool Readable => Permissions.StartsWith('r');
    public bool Writable => Permissions.Contains('w');
    public bool Shared => Permissions.Contains('s');
    public bool Private => Permissions.Contains('p');
    public bool Anonymous => string.IsNullOrWhiteSpace(Path);
    public bool FileBacked => !Anonymous;
    public bool ExecutableCodeRegion => Executable;
    public bool WritableDataRegion => Writable && !Executable;
    public bool ReadonlyRegion => Readable && !Writable && !Executable;
    public bool NoAccessRegion => !Readable && !Writable && !Executable;
    public bool AnonymousRegion => Anonymous;
    public bool SystemRegion => Path.StartsWith("/system/", StringComparison.OrdinalIgnoreCase)
        || Path.StartsWith("/apex/", StringComparison.OrdinalIgnoreCase)
        || Path.StartsWith("/vendor/", StringComparison.OrdinalIgnoreCase);
    public bool AppRegion => Path.StartsWith("/data/", StringComparison.OrdinalIgnoreCase);
    public string RegionKind => Anonymous ? "[anonymous]"
        : SystemRegion ? "system"
        : AppRegion ? "app/data"
        : Path.Contains(".so", StringComparison.OrdinalIgnoreCase) ? "library"
        : Path.Contains(".apk", StringComparison.OrdinalIgnoreCase) ? "apk"
        : "file";
}

public sealed record BreakpointRecord(
    uint Id, ulong Address, BreakpointType Type, uint Length, bool AllThreads, IReadOnlyList<int> ThreadIds)
{
    public string AddressText => Formatters.Hex(Address);
    public string TypeText => Type switch { BreakpointType.Execute => "X", BreakpointType.Write => "W", _ => "RW" };
    public string ScopeText => $"{ThreadIds.Count} thread{(ThreadIds.Count == 1 ? "" : "s")}";
}

public sealed record BreakpointHit(
    uint LogicalId, ulong Sequence, ulong TimestampNs, ulong Address, ulong Pc, ulong Sp,
    int Pid, int Tid, BreakpointType Type, BreakpointEventFlags EventFlags, bool SequenceGap,
    IReadOnlyList<RegisterValue>? GeneralRegisters = null,
    IReadOnlyList<RegisterValue>? ExtendedRegisters = null,
    uint RuleHandle = 0,
    EarlyStopReason StopReason = EarlyStopReason.None,
    ulong ProcessStartTimeTicks = 0)
{
    public string AddressText => Formatters.Hex(Address);
    public string PcText => Formatters.Hex(Pc);
    public string SpText => Formatters.Hex(Sp);
    public string TypeText => Type switch { BreakpointType.Execute => "Execute", BreakpointType.Write => "Write", _ => "Read/Write" };
    public bool IsStopped => EventFlags.HasFlag(BreakpointEventFlags.Stopped);
    public bool IsSingleStep => EventFlags.HasFlag(BreakpointEventFlags.SingleStep);
    public bool IsEarlyStop => EventFlags.HasFlag(BreakpointEventFlags.EarlyStop);
    public bool IsAutoResumed => EventFlags.HasFlag(BreakpointEventFlags.AutoResumed);
    public bool IsExternalDebuggerHandoff => EventFlags.HasFlag(BreakpointEventFlags.ExternalDebuggerHandoff);
    public string StopReasonText => StopReason switch
    {
        EarlyStopReason.NativeExec => "程序启动",
        EarlyStopReason.ProcessName => "进程名称命中",
        EarlyStopReason.Library => "动态库加载",
        _ => "硬件断点",
    };
    public string StateText => IsExternalDebuggerHandoff
        ? "执行控制权已移交给外部调试器"
        : IsAutoResumed
        ? "启动监听超时，线程已自动恢复"
        : IsStopped
            ? IsSingleStep
                ? "单步完成，线程已暂停"
                : IsEarlyStop
                    ? $"启动监听命中（{StopReasonText}），线程已暂停"
                    : "断点命中，线程已暂停"
            : "断点已禁用，但线程未能暂停";
    public string GapText => SequenceGap ? "序列缺口" : string.Empty;
    public IReadOnlyList<RegisterValue> GeneralRegisterRows => GeneralRegisters ?? [];
    public IReadOnlyList<RegisterValue> ExtendedRegisterRows => ExtendedRegisters ?? [];
    public bool HasRegisterSnapshot => GeneralRegisterRows.Count != 0;
}

public sealed record MemoryReadResult(ulong Address, uint BytesRead, byte[] Data);
public sealed record AddressInfo(ulong Address, bool Mapped, ulong VmaStart, ulong VmaEnd, ulong VmFlags);

public enum TraceCaptureKind : uint { Absolute = 0, GpRegister = 1, Sp = 2, Pc = 3, TpidrEl0 = 4 }

public sealed record TraceMemoryCapture(TraceCaptureKind Kind, ulong Address, uint RegIndex, long Offset, uint Before, uint After, uint Length,
    IReadOnlyList<long>? PointerOffsets = null);

public sealed record TraceBreakpointCapture(uint BreakpointId, bool Registers, uint RegisterMask,
    IReadOnlyList<TraceMemoryCapture> Memory);

public sealed record TraceSessionConfig(
    uint MaxEvents, uint MaxDurationMs, bool AutoContinue, bool StopOnProcessExit,
    IReadOnlyList<int> Tids, IReadOnlyList<uint> BreakpointIds,
    IReadOnlyList<TraceMemoryCapture> Memory, string OutputPath,
    bool Registers = true, bool MapsOnStart = true, IReadOnlyList<uint>? RegisterIndices = null,
    string RetentionPolicy = "memory", ulong MemoryQuotaBytes = 256UL * 1024 * 1024,
    uint RecentEventLimit = 256, IReadOnlyList<TraceBreakpointCapture>? BreakpointCaptures = null,
    bool CaptureSimd = false, string Consistency = "thread_only", uint ConsistencyTimeoutMs = 200);

public sealed record SimdSnapshot(byte[] Registers, uint Fpsr, uint Fpcr, int Status = 0);

public sealed record TraceSnapshot(
    ulong Address, ulong VmaStart, ulong VmaEnd, uint Requested, uint BytesRead,
    int Status, string Permissions, string Path, byte[] Data, ulong MapsRevision = 0,
    string Consistency = "thread_only", string ConsistencyReason = "");

public sealed record TraceEvent(
    ulong Sequence, ulong TimestampNs, int Pid, int Tid, ulong ProcessStartTime,
    uint BreakpointId, ulong Address, ulong Pc, ulong Sp, uint StopReason,
    bool SequenceGap, IReadOnlyList<ulong> Registers, ulong Pstate, ulong TpidrEl0,
    IReadOnlyList<TraceSnapshot> Snapshots, ulong MapsRevision = 0, uint RegisterMask = 0x7fffffff,
    ulong ThreadStartTimeTicks = 0, SimdSnapshot? Simd = null,
    string Consistency = "thread_only", string ConsistencyReason = "");

public sealed record TraceSessionStatus(
    bool Active, bool Complete, int EventCount, bool SequenceGap,
    ulong FirstSequence, ulong LastSequence, string Reason, ulong DroppedEvents,
    ulong DroppedEventsStart = 0, ulong DroppedEventsEnd = 0, ulong BridgeDroppedEvents = 0,
    bool WriterFailed = false, ulong ReaderLatencyNs = 0, ulong CaptureLatencyNs = 0,
    ulong ResumeLatencyNs = 0, uint QueueHighWatermark = 0, ulong MemoryBytes = 0,
    ulong DiskBytes = 0, string RetentionPolicy = "memory", bool StatsAvailable = true)
{
    public ulong DroppedEventsDelta => DroppedEventsEnd >= DroppedEventsStart
        ? Math.Max(DroppedEvents, DroppedEventsEnd - DroppedEventsStart) : DroppedEvents;
    public bool IntegrityComplete => Complete && !SequenceGap && DroppedEventsDelta == 0 &&
        BridgeDroppedEvents == 0 && !WriterFailed && StatsAvailable &&
        Reason is "max_events" or "max_duration" or "stopped_by_client" or "process_exit";
}

public sealed record TraceEventPage(int Total, int NextCursor, IReadOnlyList<TraceEvent> Events, int StartCursor = 0)
{
    public bool HasMore => NextCursor < Total;
}

public sealed record TraceMapsRevision(ulong Revision, IReadOnlyList<MemoryRegion> Regions);
public sealed record TraceMapsPage(int Total, int NextCursor, IReadOnlyList<TraceMapsRevision> Revisions, int StartCursor = 0)
{
    public bool HasMore => NextCursor < Total;
}

public enum LifecycleReason : uint
{
    ThreadCreate = 100,
    ThreadExit = 101,
    ProcessExit = 102,
}

public sealed record LifecycleEvent(
    ulong Sequence, ulong TimestampNs, int Pid, int Tid,
    LifecycleReason Reason, ulong ProcessStartTimeTicks)
{
    public string ReasonText => Reason switch
    {
        LifecycleReason.ThreadCreate => "线程创建",
        LifecycleReason.ThreadExit => "线程退出",
        LifecycleReason.ProcessExit => "进程退出",
        _ => Reason.ToString(),
    };
}

/// <summary>
/// Result of InjectLibraryAsync.  The caller should:
///  1. Wait for BreakpointHit event with handle == BpHandle.
///  2. Call ResumeWithRegsAsync(BpHandle, TrampolineEntry) to redirect the
///     thread to the trampoline, which executes dlopen and resumes normally.
///
/// Known limitation: inject_fd creates a shmem file with SELinux label
/// "tmpfs". On SELinux Enforcing systems the target process (untrusted_app)
/// may be denied stat/read/execute on this file, causing dlopen to fail.
/// Workaround: adb shell su -c setenforce 0  (set SELinux to Permissive).
/// </summary>
public sealed record LibraryInjectionResult(
    ulong TrampolineVa,
    ulong DlopenVa,
    uint  BpHandle,
    uint  InjectFd,
    ulong LinkerBase,
    bool  FromFd,
    ulong TrampolineEntry,
    uint  LogicalId)
{
    public string Summary =>
        $"注入已调度：logical_id={LogicalId}，breakpoint handle={BpHandle}，trampoline=0x{TrampolineVa:X16}，" +
        $"dlopen=0x{DlopenVa:X16}（{(FromFd ? "dlopen_from_fd" : "android_dlopen_ext")}），fd={InjectFd}\n" +
        "⚠ 如 dlopen 失败（无 logcat 输出），请先执行：adb shell su -c setenforce 0";
}

public sealed record MemoryCell(
    ulong AddressValue,
    int ByteCount,
    byte[] Bytes,
    string DisplayText,
    ulong? PointerTarget,
    string? PointerRegion)
{
    public string Address => Formatters.Hex(AddressValue);
    public string RawHex => Formatters.FormatBytesInline(Bytes);
    public bool IsPointerCandidate => PointerTarget is not null;
    public string PointerTargetText => PointerTarget is null ? "" : Formatters.Hex(PointerTarget.Value);
    public string ToolTipText => PointerTarget is null
        ? $"{Address} · {RawHex}"
        : $"{Address} · {DisplayText} → {PointerTargetText} · {PointerRegion}";
}

public sealed record HexRow(ulong AddressValue, string Hex, string Ascii, IReadOnlyList<MemoryCell> Cells)
{
    public string Address => Formatters.Hex(AddressValue);
    public string Values => string.Join("  ", Cells.Select(cell => cell.DisplayText));
    public string Line => $"{Address}  {Hex}  |{Ascii}|";
}

public sealed record DisassemblyLine(
    ulong AddressValue,
    string Bytes,
    string Mnemonic,
    string Operand,
    bool HasBreakpoint = false,
    bool IsCurrentInstruction = false)
{
    public string Address => Formatters.Hex(AddressValue);
    public string BreakpointGlyph => HasBreakpoint ? "●" : "○";
    public string BreakpointToolTip => HasBreakpoint ? "点击取消该地址断点" : "点击在该地址设置执行断点";
    public string Instruction => string.IsNullOrWhiteSpace(Operand) ? Mnemonic : $"{Mnemonic} {Operand}";
    public string Line => $"{Address}  {Bytes,-14}  {Instruction}";
}

public sealed record RegisterValue(string Group, string Name, string Value, string Note)
{
    public bool IsAddressValue
    {
        get
        {
            var text = Value.Trim();
            if (text.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
                return text.Length > 2 && ulong.TryParse(
                    text[2..], System.Globalization.NumberStyles.HexNumber, null, out _);
            return ulong.TryParse(text, out _);
        }
    }
}

public sealed record MemorySearchResult(
    ulong Address, byte[] Value, byte[]? Previous, string Permissions, string RegionPath)
{
    public string AddressText => Formatters.Hex(Address);
    public string ValueText => Formatters.FormatBytesInline(Value);
    public string PreviousText => Previous is null ? "—" : Formatters.FormatBytesInline(Previous);
    public string RegionText => string.IsNullOrWhiteSpace(RegionPath) ? "[anonymous]" : RegionPath;
}

public static class Formatters
{
    public static string Hex(ulong value) => $"0x{value:x16}";

    public static string FormatBytesInline(IReadOnlyList<byte> bytes)
        => string.Join(' ', bytes.Select(value => value.ToString("x2")));

    public static string FormatBytes(ulong value)
    {
        string[] units = ["B", "KB", "MB", "GB", "TB"];
        var size = (double)value;
        var index = 0;
        while (size >= 1024 && index < units.Length - 1) { size /= 1024; index++; }
        return index == 0 ? $"{size:0} {units[index]}" : $"{size:0.#} {units[index]}";
    }

    public static IReadOnlyList<HexRow> HexRows(
        MemoryReadResult? result,
        int displayUnitBytes = 1,
        bool smartPointers = false,
        IReadOnlyList<MemoryRegion>? regions = null)
    {
        if (result is null) return [];
        displayUnitBytes = displayUnitBytes is 1 or 2 or 4 or 8 ? displayUnitBytes : 1;
        var pointerRegions = smartPointers && displayUnitBytes == 8 && regions is { Count: > 0 }
            ? regions.Where(region => region.End > region.Start).OrderBy(region => region.Start).ToArray()
            : [];
        const string digits = "0123456789abcdef";
        var rows = new List<HexRow>((result.Data.Length + 15) / 16);
        Span<char> hex = stackalloc char[47];
        Span<char> ascii = stackalloc char[16];
        for (var offset = 0; offset < result.Data.Length; offset += 16)
        {
            var slice = result.Data.AsSpan(offset, Math.Min(16, result.Data.Length - offset));
            hex.Fill(' ');
            for (var index = 0; index < slice.Length; index++)
            {
                var value = slice[index];
                var hexOffset = index * 3;
                hex[hexOffset] = digits[value >> 4];
                hex[hexOffset + 1] = digits[value & 0x0f];
                ascii[index] = value is >= 32 and <= 126 ? (char)value : '.';
            }
            rows.Add(new HexRow(
                result.Address + (ulong)offset,
                new string(hex),
                new string(ascii[..slice.Length]),
                BuildMemoryCells(result.Address + (ulong)offset, slice, displayUnitBytes, pointerRegions)));
        }
        return rows;
    }

    private static IReadOnlyList<MemoryCell> BuildMemoryCells(
        ulong rowAddress,
        ReadOnlySpan<byte> rowBytes,
        int displayUnitBytes,
        IReadOnlyList<MemoryRegion> pointerRegions)
    {
        var cells = new List<MemoryCell>((rowBytes.Length + displayUnitBytes - 1) / displayUnitBytes);
        for (var offset = 0; offset < rowBytes.Length; offset += displayUnitBytes)
        {
            var length = Math.Min(displayUnitBytes, rowBytes.Length - offset);
            var bytes = rowBytes.Slice(offset, length).ToArray();
            var value = ReadUnsignedLittleEndian(bytes);
            var pointerRegion = displayUnitBytes == 8 && length == 8
                ? FindRegion(pointerRegions, value)
                : null;
            cells.Add(new MemoryCell(
                rowAddress + (ulong)offset,
                length,
                bytes,
                value.ToString($"x{length * 2}"),
                pointerRegion is null ? null : value,
                pointerRegion?.DisplayPath));
        }
        return cells;
    }

    private static ulong ReadUnsignedLittleEndian(ReadOnlySpan<byte> bytes)
    {
        ulong value = 0;
        for (var index = 0; index < bytes.Length; index++)
            value |= (ulong)bytes[index] << (index * 8);
        return value;
    }

    private static MemoryRegion? FindRegion(IReadOnlyList<MemoryRegion> regions, ulong address)
    {
        var left = 0;
        var right = regions.Count - 1;
        while (left <= right)
        {
            var middle = left + ((right - left) / 2);
            var region = regions[middle];
            if (address < region.Start)
            {
                right = middle - 1;
                continue;
            }
            if (address >= region.End)
            {
                left = middle + 1;
                continue;
            }
            return region;
        }
        return null;
    }
}

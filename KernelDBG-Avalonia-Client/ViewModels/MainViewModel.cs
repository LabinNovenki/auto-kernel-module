using System.Collections.Concurrent;
using System.Diagnostics;
using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Input.Platform;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using KernelDBG.Avalonia.Client.Infrastructure.Adb;
using KernelDBG.Avalonia.Client.Infrastructure.Protocol;
using KernelDBG.Avalonia.Client.Models;
using KernelDBG.Avalonia.Client.Services;

namespace KernelDBG.Avalonia.Client.ViewModels;

public sealed record MetadataItem(string Label, string Value);
internal sealed record SearchRegion(MemoryRegion Region, ulong Start, ulong EndExclusive);

public partial class MainViewModel : ViewModelBase, IAsyncDisposable
{
    private const string MetadataTab = "metadata";
    private const string MapsTab = "maps";
    private const string MemoryTab = "memory";
    private const string MemorySearchTab = "search";
    private const string BreakpointsTab = "breakpoints";
    private const string InjectTab = "inject";
    private const string TraceTab = "trace";
    private const long TraceConfirmationThresholdBytes = 256L * 1024 * 1024;
    private const int MaximumPendingBreakpointHits = 512;
    private const int MaximumHitBatch = 64;

    private readonly string _bridgePath;
    private readonly SettingsService _settings = new();
    private readonly DisassemblyService _disassembly = new();
    private readonly SemaphoreSlim _operationGate = new(1, 1);
    private readonly ConcurrentQueue<BreakpointHit> _pendingHits = new();
    private readonly HashSet<uint> _removedBreakpointIds = [];
    private readonly HashSet<(uint RuleId, int Tid)> _handledEarlyStops = [];
    private readonly object _traceHitLock = new();
    private DebugSession? _session;
    private CancellationTokenSource? _traceCts;
    private TaskCompletionSource<BreakpointHit>? _traceHitWaiter;
    private readonly Dictionary<(uint LogicalId, int Tid), BreakpointHit> _tracePendingHits = [];
    private uint? _traceExpectedLogicalId;
    private int _traceExpectedTid;
    private ulong? _traceExpectedAddress;
    private int _traceTargetTid;
    private CancellationTokenSource? _processSearchDebounce;
    private CancellationTokenSource? _regionSearchDebounce;
    private CancellationTokenSource? _memorySearchCts;
    private ProcessSummary? _queuedProcess;
    private TaskCompletionSource<bool>? _confirmationCompletion;
    private bool _processOpenLoopActive;
    private int _hitDrainScheduled;
    private int _pendingHitCount;
    private int _droppedHitCount;
    private long _highestObservedBreakpointSequence;
    private ulong _startupStatusEventSequence;

    public BulkObservableCollection<AdbDevice> Devices { get; } = [];
    public BulkObservableCollection<ProcessSummary> Processes { get; } = [];
    public BulkObservableCollection<ProcessSummary> FilteredProcesses { get; } = [];
    public BulkObservableCollection<ThreadInfo> Threads { get; } = [];
    public BulkObservableCollection<MemoryRegion> Regions { get; } = [];
    public BulkObservableCollection<MemoryRegion> FilteredRegions { get; } = [];
    public BulkObservableCollection<BreakpointRecord> Breakpoints { get; } = [];
    public BulkObservableCollection<BreakpointHit> Hits { get; } = [];
    public BulkObservableCollection<HexRow> HexRows { get; } = [];
    public BulkObservableCollection<DisassemblyLine> DisassemblyLines { get; } = [];
    public BulkObservableCollection<RegisterValue> RegisterRows { get; } = [];
    public BulkObservableCollection<MemorySearchResult> MemorySearchResults { get; } = [];
    public BulkObservableCollection<MetadataItem> MetadataRows { get; } = [];
    public BulkObservableCollection<EarlyAttachRule> StartupRules { get; } = [];

    public event Func<Task<string?>>? TraceElfPathRequested;
    public event Func<Task<string?>>? TraceOutputPathRequested;

    public IReadOnlyList<int> MemoryLengths { get; } = [64, 256, 1024, 4096, 16384, 65536, 262144];
    public IReadOnlyList<MemoryDisplayUnitChoice> MemoryDisplayUnits { get; } =
    [
        new(1, "单字节"),
        new(2, "双字节"),
        new(4, "4 字节"),
        new(8, "8 字节 / 地址"),
    ];
    public IReadOnlyList<int> DisassemblyLengths { get; } = [64, 128, 256, 512, 1024, 4096];
    public IReadOnlyList<MemoryReadMethodChoice> MemoryReadMethods { get; } =
    [
        new(MemoryReadMethod.Kernel, "内核读取", "通过 akdbg.ko ioctl 读取目标进程内存"),
        new(MemoryReadMethod.ProcessVmRead, "process_vm_read", "通过 Android/Linux process_vm_readv syscall 读取"),
    ];
    public IReadOnlyList<MemorySearchValueTypeChoice> MemorySearchValueTypes { get; } =
    [
        new(MemorySearchValueType.Byte, "1 Byte"),
        new(MemorySearchValueType.Int16, "2 Bytes"),
        new(MemorySearchValueType.Int32, "4 Bytes"),
        new(MemorySearchValueType.Int64, "8 Bytes"),
        new(MemorySearchValueType.Float, "Float"),
        new(MemorySearchValueType.Double, "Double"),
        new(MemorySearchValueType.ByteArray, "Array of Bytes"),
        new(MemorySearchValueType.Utf8String, "UTF-8 String"),
    ];
    public IReadOnlyList<uint> BreakpointLengths { get; } = [1, 2, 4, 8];
    public IReadOnlyList<BreakpointType> BreakpointTypes { get; } =
        [BreakpointType.Execute, BreakpointType.Write, BreakpointType.ReadWrite];
    public IReadOnlyList<EarlyAttachWatchTypeChoice> StartupWatchTypes { get; } =
    [
        new(EarlyAttachWatchType.NativeExec, "程序启动（exec）", "匹配可执行文件名，在第一条用户态指令前暂停"),
        new(EarlyAttachWatchType.ProcessName, "进程名称", "匹配线程组主线程名称，适合 Android Zygote 子进程"),
        new(EarlyAttachWatchType.Library, "动态库加载", "匹配带执行权限映射的动态库文件名"),
    ];

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsConnected))]
    [NotifyPropertyChangedFor(nameof(IsDisconnected))]
    [NotifyPropertyChangedFor(nameof(HasNoProcess))]
    [NotifyPropertyChangedFor(nameof(ConnectionStatusText))]
    public partial ConnectionInfo? Connection { get; set; }

    [ObservableProperty] public partial AdbDevice? SelectedDevice { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasProcess))]
    [NotifyPropertyChangedFor(nameof(HasNoProcess))]
    public partial ProcessMetadata? Metadata { get; set; }

    [ObservableProperty] public partial bool AppOnly { get; set; } = true;
    [ObservableProperty] public partial string ProcessSearch { get; set; } = "";
    [ObservableProperty] public partial string RegionSearch { get; set; } = "";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsDebuggerPage))]
    [NotifyPropertyChangedFor(nameof(IsSettingsPage))]
    [NotifyPropertyChangedFor(nameof(IsDeviceActivityActive))]
    [NotifyPropertyChangedFor(nameof(IsProcessActivityActive))]
    [NotifyPropertyChangedFor(nameof(IsLaunchActivityActive))]
    [NotifyPropertyChangedFor(nameof(IsSettingsActivityActive))]
    public partial string CurrentPage { get; set; } = "debugger";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsDeviceSidebar))]
    [NotifyPropertyChangedFor(nameof(IsProcessSidebar))]
    [NotifyPropertyChangedFor(nameof(IsLaunchSidebar))]
    [NotifyPropertyChangedFor(nameof(IsDeviceActivityActive))]
    [NotifyPropertyChangedFor(nameof(IsProcessActivityActive))]
    [NotifyPropertyChangedFor(nameof(IsLaunchActivityActive))]
    public partial string SidebarSection { get; set; } = "devices";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsSidebarHidden))]
    public partial bool IsSidebarVisible { get; set; } = true;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsMetadataTab))]
    [NotifyPropertyChangedFor(nameof(IsMapsTab))]
    [NotifyPropertyChangedFor(nameof(IsMemoryTab))]
    [NotifyPropertyChangedFor(nameof(IsMemorySearchTab))]
    [NotifyPropertyChangedFor(nameof(IsBreakpointsTab))]
    [NotifyPropertyChangedFor(nameof(IsInjectTab))]
    [NotifyPropertyChangedFor(nameof(IsTraceTab))]
    public partial string ActiveWorkspaceTab { get; set; } = MetadataTab;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsMetadataTab))]
    [NotifyPropertyChangedFor(nameof(IsMetadataTabClosed))]
    [NotifyPropertyChangedFor(nameof(HasOpenWorkspaceTabs))]
    public partial bool IsMetadataTabOpen { get; set; } = true;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsMapsTab))]
    [NotifyPropertyChangedFor(nameof(IsMapsTabClosed))]
    [NotifyPropertyChangedFor(nameof(HasOpenWorkspaceTabs))]
    public partial bool IsMapsTabOpen { get; set; } = true;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsMemoryTab))]
    [NotifyPropertyChangedFor(nameof(IsMemoryTabClosed))]
    [NotifyPropertyChangedFor(nameof(HasOpenWorkspaceTabs))]
    public partial bool IsMemoryTabOpen { get; set; } = true;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsMemorySearchTab))]
    [NotifyPropertyChangedFor(nameof(IsMemorySearchTabClosed))]
    [NotifyPropertyChangedFor(nameof(HasOpenWorkspaceTabs))]
    public partial bool IsMemorySearchTabOpen { get; set; } = true;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsBreakpointsTab))]
    [NotifyPropertyChangedFor(nameof(IsBreakpointsTabClosed))]
    [NotifyPropertyChangedFor(nameof(HasOpenWorkspaceTabs))]
    public partial bool IsBreakpointsTabOpen { get; set; } = true;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsInjectTab))]
    [NotifyPropertyChangedFor(nameof(IsInjectTabClosed))]
    [NotifyPropertyChangedFor(nameof(HasOpenWorkspaceTabs))]
    public partial bool IsInjectTabOpen { get; set; } = true;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsTraceTab))]
    [NotifyPropertyChangedFor(nameof(IsTraceTabClosed))]
    [NotifyPropertyChangedFor(nameof(HasOpenWorkspaceTabs))]
    public partial bool IsTraceTabOpen { get; set; } = true;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasBusyText))]
    public partial string? BusyText { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasError))]
    public partial string? ErrorMessage { get; set; }

    [ObservableProperty] public partial bool IsConfirmationVisible { get; set; }
    [ObservableProperty] public partial string ConfirmationTitle { get; set; } = "";
    [ObservableProperty] public partial string ConfirmationMessage { get; set; } = "";
    [ObservableProperty] public partial string MemoryAddress { get; set; } = "0x0000000000000000";
    [ObservableProperty] public partial string MemoryOffset { get; set; } = "0";
    [ObservableProperty] public partial int MemoryLength { get; set; } = 256;
    [ObservableProperty] public partial MemoryReadMethodChoice SelectedMemoryReadMethod { get; set; }
    [ObservableProperty] public partial MemoryDisplayUnitChoice SelectedMemoryDisplayUnit { get; set; }
    [ObservableProperty] public partial bool SmartRecognizePointers { get; set; } = true;
    [ObservableProperty] public partial double MemoryAddressColumnWidth { get; set; } = 220;
    [ObservableProperty] public partial double MemoryValueColumnWidth { get; set; } = 640;
    [ObservableProperty] public partial double MemoryAsciiColumnWidth { get; set; } = 240;
    [ObservableProperty] public partial AddressInfo? AddressInfo { get; set; }
    [ObservableProperty] public partial MemoryReadResult? MemoryResult { get; set; }
    [ObservableProperty] public partial string DisassemblyAddress { get; set; } = "0x0000000000000000";
    [ObservableProperty] public partial string DisassemblyOffset { get; set; } = "0";
    [ObservableProperty] public partial int DisassemblyLength { get; set; } = 256;
    [ObservableProperty] public partial string DisassemblyStatus { get; set; } = "Capstone ARM64 · little endian";
    [ObservableProperty] public partial BreakpointHit? LatestBreakpointHit { get; set; }
    [ObservableProperty] public partial bool IsExecutionStopped { get; set; }
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(DebugExecutionStatus))]
    public partial bool IsLatestBreakpointRemoved { get; set; }
    [ObservableProperty] public partial bool ShowAllRegisters { get; set; }
    [ObservableProperty] public partial string MemorySearchValue { get; set; } = "";
    [ObservableProperty] public partial bool MemorySearchHex { get; set; }
    [ObservableProperty] public partial MemorySearchValueTypeChoice SelectedMemorySearchValueType { get; set; }
    [ObservableProperty] public partial MemoryReadMethodChoice SelectedMemorySearchReadMethod { get; set; }
    [ObservableProperty] public partial string MemorySearchStartAddress { get; set; } = "0x0000000000000000";
    [ObservableProperty] public partial string MemorySearchStopAddress { get; set; } = "0x00007fffffffffff";
    [ObservableProperty] public partial bool MemorySearchFastScan { get; set; } = true;
    [ObservableProperty] public partial int MemorySearchAlignment { get; set; } = 4;
    [ObservableProperty] public partial bool MemorySearchWritableOnly { get; set; }
    [ObservableProperty] public partial bool MemorySearchExecutableOnly { get; set; }
    [ObservableProperty] public partial bool MemorySearchTryAllMappings { get; set; } = true;
    [ObservableProperty] public partial int MemorySearchMaxResults { get; set; } = 5000;
    [ObservableProperty] public partial string MemorySearchStatus { get; set; } = "等待首次扫描";
    [ObservableProperty] public partial double MemorySearchProgressValue { get; set; }
    [ObservableProperty] public partial string MemorySearchProgressText { get; set; } = "0%";
    [ObservableProperty] public partial bool IsMemorySearchRunning { get; set; }
    [ObservableProperty] public partial string BreakpointAddress { get; set; } = "0x0000000000000000";
    [ObservableProperty] public partial BreakpointType SelectedBreakpointType { get; set; } = BreakpointType.Execute;
    [ObservableProperty] public partial uint BreakpointLength { get; set; } = 4;
    [ObservableProperty] public partial bool BreakpointAllThreads { get; set; }
    [ObservableProperty] public partial EarlyAttachWatchTypeChoice SelectedStartupWatchType { get; set; }
    [ObservableProperty] public partial string StartupWatchPattern { get; set; } = "";
    [ObservableProperty] public partial string StartupWatchUid { get; set; } = "*";
    [ObservableProperty] public partial int StartupWatchTimeoutSeconds { get; set; } = 60;
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(StartupExternalDebuggerHandoffStatus))]
    public partial bool StartupAllowExternalDebuggerHandoff { get; set; }
    [ObservableProperty] public partial string StartupWatchStatus { get; set; } = "尚未设置启动监听规则";

    [ObservableProperty] public partial string InjectLibraryPath { get; set; } = "/data/local/tmp/test.so";
    [ObservableProperty] public partial string InjectionStatus { get; set; } = "尚未注入动态库";
    private LibraryInjectionResult? _pendingInjection;

    [ObservableProperty] public partial string TraceElfPath { get; set; } = "";
    [ObservableProperty] public partial string TraceOutputPath { get; set; } = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), "test_trace.log");
    [ObservableProperty] public partial string TraceDevicePath { get; set; } = "/data/local/tmp/test_trace.log";
    [ObservableProperty] public partial string TraceStartAddress { get; set; } = "0x0000000000000000";
    [ObservableProperty] public partial string TraceEndAddress { get; set; } = "0x0000000000000000";
    [ObservableProperty] public partial string TraceLoadBias { get; set; } = "0x0000000000000000";
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(TraceEstimatedBytes))]
    [NotifyPropertyChangedFor(nameof(TraceEstimateText))]
    public partial long TraceMaximumInstructions { get; set; } = 1_000_000;
    [ObservableProperty] public partial string TracePythonExecutable { get; set; } = "python";
    [ObservableProperty] public partial ThreadInfo? SelectedTraceThread { get; set; }
    [ObservableProperty] public partial bool IsTraceRunning { get; set; }
    [ObservableProperty] public partial string TraceStatus { get; set; } = "等待配置 Trace";
    [ObservableProperty] public partial long TraceInstructionCount { get; set; }
    [ObservableProperty] public partial long TraceBytesWritten { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(FontScaleText))]
    public partial int FontScale { get; set; }

    public bool IsConnected => Connection is not null;
    public bool IsDisconnected => Connection is null;
    public bool HasProcess => Metadata is not null;
    public bool HasNoProcess => IsConnected && Metadata is null;
    public bool IsBusy => BusyText is not null;
    public bool HasBusyText => BusyText is not null;
    public bool HasError => !string.IsNullOrWhiteSpace(ErrorMessage);
    public bool IsDebuggerPage => CurrentPage == "debugger";
    public bool IsSettingsPage => CurrentPage == "settings";
    public bool IsDeviceSidebar => SidebarSection == "devices";
    public bool IsProcessSidebar => SidebarSection == "processes";
    public bool IsLaunchSidebar => SidebarSection == "launch";
    public bool IsDeviceActivityActive => IsDebuggerPage && SidebarSection == "devices";
    public bool IsProcessActivityActive => IsDebuggerPage && SidebarSection == "processes";
    public bool IsLaunchActivityActive => IsDebuggerPage && SidebarSection == "launch";
    public bool IsSettingsActivityActive => IsSettingsPage;
    public bool IsSidebarHidden => !IsSidebarVisible;
    public bool IsMetadataTab => IsMetadataTabOpen && ActiveWorkspaceTab == MetadataTab;
    public bool IsMapsTab => IsMapsTabOpen && ActiveWorkspaceTab == MapsTab;
    public bool IsMemoryTab => IsMemoryTabOpen && ActiveWorkspaceTab == MemoryTab;
    public bool IsMemorySearchTab => IsMemorySearchTabOpen && ActiveWorkspaceTab == MemorySearchTab;
    public bool IsBreakpointsTab => IsBreakpointsTabOpen && ActiveWorkspaceTab == BreakpointsTab;
    public bool IsInjectTab => IsInjectTabOpen && ActiveWorkspaceTab == InjectTab;
    public bool IsTraceTab => IsTraceTabOpen && ActiveWorkspaceTab == TraceTab;
    public bool IsMetadataTabClosed => !IsMetadataTabOpen;
    public bool IsMapsTabClosed => !IsMapsTabOpen;
    public bool IsMemoryTabClosed => !IsMemoryTabOpen;
    public bool IsMemorySearchTabClosed => !IsMemorySearchTabOpen;
    public bool IsBreakpointsTabClosed => !IsBreakpointsTabOpen;
    public bool IsInjectTabClosed => !IsInjectTabOpen;
    public bool IsTraceTabClosed => !IsTraceTabOpen;
    public bool HasOpenWorkspaceTabs => IsMetadataTabOpen || IsMapsTabOpen || IsMemoryTabOpen || IsMemorySearchTabOpen || IsBreakpointsTabOpen || IsInjectTabOpen || IsTraceTabOpen;
    public long TraceEstimatedBytes => Math.Max(0, TraceMaximumInstructions) * 512L;
    public string TraceEstimateText => $"预计最大日志 {Formatters.FormatBytes((ulong)Math.Max(0, TraceEstimatedBytes))}（按每条 512 字节保守估算）";
    public string FontScaleText => $"{FontScale}%";
    public string ConnectionStatusText => IsConnected ? "调试通道已就绪" : "未连接";
    public string FooterStatus => CurrentPage == "settings" ? $"设置 · 界面 · {FontScale}%" :
        Connection is null ? "ADB disconnected" : $"{Connection.Device.Serial} · ABI {Connection.Bridge.KernelAbi} / Wire {Connection.Bridge.ProtocolVersion} · CPU X {Connection.Bridge.ExecuteHardwareSlots?.ToString() ?? "?"} / W {Connection.Bridge.WatchpointHardwareSlots?.ToString() ?? "?"} · Perf budget {Connection.Bridge.PerfHandleBudget} / Ring {Connection.Bridge.EventCapacity} · {Connection.Bridge.KernelRelease}";
    public string DeviceCountText => $"发现 {Devices.Count} 台设备";
    public string ProcessCountText => $"{FilteredProcesses.Count} 个进程";
    public string RegionCountText => $"{Regions.Count} 个区域";
    public string FilteredRegionCountText => string.IsNullOrWhiteSpace(RegionSearch)
        ? $"完整 maps · {Regions.Count} 项"
        : $"筛选 {FilteredRegions.Count} / {Regions.Count} 项";
    public string ThreadCountText => $"{Threads.Count} 个线程";
    public string RssText => Metadata is null ? "—" : Formatters.FormatBytes(Metadata.RssBytes);
    public string ExecutableText => Metadata?.Executable is { Length: > 0 } value ? value : "unavailable";
    public string SecurityContextText => Metadata?.SecurityContext is { Length: > 0 } value ? value : "unavailable";
    public string CommandLineText => Metadata?.CommandLine is { Length: > 0 } value ? value : "—";
    public string BytesReadText => MemoryResult is null ? "0 B" : $"{MemoryResult.BytesRead} B";
    public string MemorySearchFoundText => $"Found:{MemorySearchResults.Count}";
    public string DebugExecutionStatus => LatestBreakpointHit is null
        ? "等待断点命中"
        : $"{(LatestBreakpointHit.IsExternalDebuggerHandoff
            ? "已移交外部调试器控制"
            : IsExecutionStopped
            ? IsLatestBreakpointRemoved ? "断点已取消，线程仍暂停" : LatestBreakpointHit.StateText
            : "线程已恢复")}" +
          $" · #{LatestBreakpointHit.Sequence} · TID {LatestBreakpointHit.Tid} · PC {LatestBreakpointHit.PcText}";
    public string MemoryAddressSpaceText => TryResolveMemoryAddress(out var address)
        ? DescribeAddressSpace(address, MemoryLength)
        : "当前地址空间：地址或偏移尚未有效";
    public string DisassemblyAddressSpaceText => TryResolveDisassemblyAddress(out var address)
        ? DescribeAddressSpace(address, DisassemblyLength)
        : "当前地址空间：反编译地址或偏移尚未有效";
    public string EffectiveMemoryAddressText
    {
        get
        {
            try { return Formatters.Hex(ResolveMemoryAddress()); }
            catch { return "地址 + 偏移"; }
        }
    }
    public string EffectiveDisassemblyAddressText
    {
        get
        {
            try { return Formatters.Hex(ResolveDisassemblyAddress()); }
            catch { return "地址 + 偏移"; }
        }
    }
    public string BreakpointCapacityText => BreakpointAllThreads
        ? $"将使用 {Math.Max(1, Threads.Count)} 个硬件断点项"
        : "将使用 1 个硬件断点项";
    public string StartupExternalDebuggerHandoffStatus => StartupAllowExternalDebuggerHandoff
        ? "已开启：检测到外部调试器的 SIGSTOP / ptrace stop 后，将暂停控制权移交给 Linux ptrace。"
        : "已关闭（默认）：启动命中后仍由 KernelDBG 独占暂停控制。";

    public MainViewModel(string? bridgePath = null)
    {
        _bridgePath = bridgePath ?? Path.Combine(AppContext.BaseDirectory, "resources", "android", "arm64-v8a", "akdbg-bridge");
        SelectedMemoryReadMethod = MemoryReadMethods[0];
        SelectedMemoryDisplayUnit = MemoryDisplayUnits[0];
        SelectedMemorySearchReadMethod = MemoryReadMethods.First(value => value.Method == MemoryReadMethod.ProcessVmRead);
        SelectedMemorySearchValueType = MemorySearchValueTypes[2];
        SelectedStartupWatchType = StartupWatchTypes[0];
        FontScale = _settings.LoadFontScale();
        App.ApplyFontScale(FontScale);
        RefreshRegisterRows();
    }

    public async Task InitializeAsync()
    {
        await RunAsync("正在初始化 ADB", async () =>
        {
            _session = await DebugSession.CreateAsync(_bridgePath);
            _session.BreakpointHit += OnBreakpointHit;
            _session.WatchExpired += OnWatchExpired;
            _session.ConnectionLost += OnConnectionLost;
            _session.TargetProcessLost += OnTargetProcessLost;
            await RefreshDevicesCoreAsync();
        });
    }

    [RelayCommand]
    private void ShowDeviceSidebar() => ShowSidebar("devices");

    [RelayCommand]
    private void ShowProcessSidebar() => ShowSidebar("processes");

    [RelayCommand]
    private void ShowLaunchSidebar() => ShowSidebar("launch");

    private void ShowSidebar(string section)
    {
        CurrentPage = "debugger";
        OnPropertyChanged(nameof(FooterStatus));
        if (IsSidebarVisible && SidebarSection == section)
        {
            IsSidebarVisible = false;
            return;
        }
        SidebarSection = section;
        IsSidebarVisible = true;
    }

    [RelayCommand]
    private void ToggleSidebar() => IsSidebarVisible = !IsSidebarVisible;

    [RelayCommand]
    private void ShowDebugger()
    {
        CurrentPage = "debugger";
        OnPropertyChanged(nameof(FooterStatus));
    }

    [RelayCommand]
    private void ShowSettings()
    {
        CurrentPage = "settings";
        IsSidebarVisible = false;
        OnPropertyChanged(nameof(FooterStatus));
    }

    [RelayCommand]
    private async Task RefreshDevicesAsync() => await RunAsync("正在发现 ADB 设备", RefreshDevicesCoreAsync);

    private async Task RefreshDevicesCoreAsync()
    {
        var previous = SelectedDevice?.Serial ?? Connection?.Device.Serial;
        var devices = await RequireSession().ListDevicesAsync();
        Replace(Devices, devices);
        SelectedDevice = Devices.FirstOrDefault(value => value.Serial == previous)
            ?? Devices.FirstOrDefault(value => value.CanConnect)
            ?? Devices.FirstOrDefault();
        NotifyCounts();
    }

    [RelayCommand]
    private async Task SelectDeviceAsync(AdbDevice? device)
    {
        if (device is null || !device.CanConnect) return;
        if (Connection is null)
        {
            SelectedDevice = device;
            return;
        }
        if (Connection.Device.Serial == device.Serial)
        {
            SelectedDevice = device;
            return;
        }
        if (!await ConfirmAsync(
                "切换调试设备？",
                $"将从 {Connection.Device.DisplayName} 切换到 {device.DisplayName}。当前进程、内存读取结果、断点和命中记录不会保存。"))
            return;

        await RunAsync("正在切换 Android 设备", async () =>
        {
            ClearDeviceContext();
            SelectedDevice = device;
            Connection = await RequireSession().ConnectAsync(device.Serial);
            OnPropertyChanged(nameof(FooterStatus));
            await RefreshStartupRulesCoreAsync();
            await RefreshProcessesCoreAsync();
            SidebarSection = "processes";
            IsSidebarVisible = true;
        });
    }

    [RelayCommand]
    private async Task ConnectAsync()
    {
        if (SelectedDevice is null)
        {
            ErrorMessage = "请先选择一台 Android 设备";
            return;
        }
        await RunAsync("正在部署 Android bridge 并握手", async () =>
        {
            ClearDeviceContext();
            Connection = await RequireSession().ConnectAsync(SelectedDevice.Serial);
            OnPropertyChanged(nameof(FooterStatus));
            await RefreshStartupRulesCoreAsync();
            await RefreshProcessesCoreAsync();
            SidebarSection = "processes";
            IsSidebarVisible = true;
        });
    }

    [RelayCommand]
    private async Task DisconnectAsync() => await RunAsync("正在断开并清理断点", async () =>
    {
        if (_session is not null) await _session.DisconnectAsync();
        ClearDeviceContext();
        SidebarSection = "devices";
    });

    [RelayCommand]
    private async Task RefreshProcessesAsync() => await RunAsync("正在读取进程列表", RefreshProcessesCoreAsync);

    private async Task RefreshProcessesCoreAsync()
    {
        Replace(Processes, await RequireSession().ListProcessesAsync(AppOnly));
        ApplyProcessFilter();
    }

    [RelayCommand]
    private async Task RefreshStartupRulesAsync()
        => await RunAsync("正在刷新启动监听规则", () => RefreshStartupRulesCoreAsync());

    private async Task RefreshStartupRulesCoreAsync(bool updateStatus = true)
    {
        Replace(StartupRules, await RequireSession().ListWatchesAsync());
        if (updateStatus)
            StartupWatchStatus = StartupRules.Count == 0
                ? "尚未设置启动监听规则"
                : $"{StartupRules.Count} 条规则 · {StartupRules.Count(value => !value.Matched)} 条正在监听";
    }

    [RelayCommand]
    private async Task AddStartupRuleAsync()
    {
        await RunAsync("正在设置启动监听", async () =>
        {
            var pattern = StartupWatchPattern.Trim();
            if (pattern.Length == 0) throw new FormatException("请输入进程名、程序文件名或动态库文件名");
            if (pattern.Contains('/') || pattern.Contains('\\'))
                throw new FormatException("请输入文件基本名称，不要包含目录路径");
            if (StartupWatchTimeoutSeconds is < 1 or > 300)
                throw new ArgumentOutOfRangeException(nameof(StartupWatchTimeoutSeconds), "等待命中超时必须在 1 到 300 秒之间");
            var uidText = StartupWatchUid.Trim();
            var uid = uidText is "" or "*"
                ? uint.MaxValue
                : uint.TryParse(uidText, out var parsedUid)
                    ? parsedUid
                    : throw new FormatException("UID 必须是非负整数，或使用 * 匹配任意 UID");
            var rule = await RequireSession().AddWatchAsync(
                SelectedStartupWatchType.Type,
                uid,
                checked((uint)StartupWatchTimeoutSeconds * 1000),
                pattern,
                allowExternalDebuggerHandoff: StartupAllowExternalDebuggerHandoff);
            StartupRules.Insert(0, rule);
            var handoffStatus = rule.AllowExternalDebuggerHandoff
                ? "已开启外部调试器接管。"
                : "保持由 KernelDBG 独占暂停控制。";
            StartupWatchStatus = $"规则 #{rule.Id} 正在监听；命中后会自动打开进程并暂停。{handoffStatus}";
        });
    }

    [RelayCommand]
    private async Task ClearStartupRuleAsync(EarlyAttachRule? rule)
    {
        if (rule is null) return;
        await RunAsync($"正在移除启动监听 #{rule.Id}", async () =>
        {
            await RequireSession().ClearWatchAsync(rule.Id);
            StartupRules.Remove(rule);
            StartupWatchStatus = StartupRules.Count == 0
                ? "尚未设置启动监听规则"
                : $"已移除规则 #{rule.Id}";
        });
    }

    [RelayCommand]
    private async Task InjectLibraryAsync() => await RunAsync("正在注入动态库", async () =>
    {
        var path = InjectLibraryPath.Trim();
        if (path.Length == 0) throw new FormatException("请输入动态库在设备上的完整路径");
        if (!path.StartsWith('/')) throw new FormatException("动态库路径必须是设备上的绝对路径");

        // If a breakpoint is currently stopped, reuse its PC — no need to wait
        // for the thread to enter a syscall.  This handles both watch-stopped
        // ELF processes and manually paused App processes.
        ulong knownPc = 0;
        string pcSource = "";
        if (IsExecutionStopped && LatestBreakpointHit is { } stoppedHit)
        {
            knownPc = stoppedHit.Pc;
            pcSource = $"（使用已停住的断点 handle={stoppedHit.LogicalId}，TID={stoppedHit.Tid}，PC=0x{stoppedHit.Pc:X16}）";
            InjectionStatus = $"检测到线程已被断点停住，将直接使用其 PC 注入{pcSource}";
        }

        var result = await RequireSession().InjectLibraryAsync(path, knownPc);
        _pendingInjection = result;
        var suffix = knownPc != 0
            ? $"\n已使用已知 PC（0x{knownPc:X16}），无需等待 syscall。"
            : "";
        InjectionStatus = $"步骤1完成：{result.Summary}\n等待断点命中（logical_id={result.LogicalId}）后将自动重定向 PC 到 trampoline...{suffix}";
    });

    // Called from OnBreakpointHit when a hit matches a pending injection breakpoint.
    private async Task CompleteInjectionIfPendingAsync(uint logicalId)
    {
        var inj = _pendingInjection;
        // Match on the logical id returned by the bridge's inject-breakpoint registration.
        if (inj is null || inj.LogicalId != logicalId) return;
        _pendingInjection = null;
        try
        {
            // Remove the injection breakpoint before redirecting PC.
            // Without this, the trampoline's final "BR x9" (saved_pc) would
            // re-trigger the same breakpoint and park the thread again.
            try { await RequireSession().ClearBreakpointAsync(inj.LogicalId); } catch { /* best-effort */ }

            await RequireSession().ResumeWithRegsAsync(inj.BpHandle, inj.TrampolineEntry);
            InjectionStatus = $"注入成功：trampoline 已执行，__loader_dlopen 调度完成\ntrampoline=0x{inj.TrampolineVa:X16}，dlopen=0x{inj.DlopenVa:X16}";
        }
        catch (Exception ex)
        {
            InjectionStatus = $"注入 ResumeWithRegs 失败：{ex.Message}";
        }
    }

    [RelayCommand]
    private async Task BrowseTraceElfAsync()
    {
        if (TraceElfPathRequested is null) return;
        var path = await TraceElfPathRequested.Invoke();
        if (!string.IsNullOrWhiteSpace(path)) TraceElfPath = path;
    }

    [RelayCommand]
    private async Task BrowseTraceOutputAsync()
    {
        if (TraceOutputPathRequested is null) return;
        var path = await TraceOutputPathRequested.Invoke();
        if (!string.IsNullOrWhiteSpace(path)) TraceOutputPath = path;
    }

    [RelayCommand]
    private void CancelTrace() => _traceCts?.Cancel();

    [RelayCommand]
    private async Task StartTraceAsync()
    {
        if (IsTraceRunning) return;
        try
        {
            await StartTraceCoreAsync();
        }
        catch (OperationCanceledException)
        {
            TraceStatus = "Trace 启动已取消";
        }
        catch (Exception error)
        {
            var message = Unwrap(error).Message;
            TraceStatus = $"无法开始 Trace：{message}";
            ErrorMessage = message;
            IsTraceRunning = false;
        }
    }

    internal async Task StartTraceCoreAsync()
    {
        var elfPathText = TraceElfPath.Trim();
        if (elfPathText.Length == 0)
            throw new InvalidOperationException("请先选择目标进程对应的本地 AArch64 ELF 文件");
        var elfPath = Path.GetFullPath(elfPathText);
        if (!File.Exists(elfPath))
            throw new FileNotFoundException("指定的本地 ELF 文件不存在，请重新选择", elfPath);

        var outputPathText = TraceOutputPath.Trim();
        if (outputPathText.Length == 0)
            throw new InvalidOperationException("请选择本地 Trace 日志保存路径");
        var outputPath = Path.GetFullPath(outputPathText);
        if (string.IsNullOrWhiteSpace(TracePythonExecutable))
            throw new FormatException("请输入 Python 可执行文件");
        if (string.IsNullOrWhiteSpace(TraceDevicePath) || !TraceDevicePath.StartsWith('/'))
            throw new FormatException("设备日志路径必须是绝对路径");

        var session = RequireSession();
        var connection = Connection ?? throw new InvalidOperationException("请先连接设备");
        _ = Metadata ?? throw new InvalidOperationException("请先打开需要 Trace 的目标进程");
        var thread = SelectedTraceThread ?? throw new InvalidOperationException("请选择执行 Trace 的线程");
        if (TraceMaximumInstructions is < 1 or > 100_000_000)
            throw new ArgumentOutOfRangeException(nameof(TraceMaximumInstructions), "最大指令数必须在 1 到 100,000,000 之间");
        var start = ParseAddress(TraceStartAddress);
        var end = ParseAddress(TraceEndAddress);
        var loadBias = ParseAddress(TraceLoadBias);
        if (start >= end) throw new InvalidOperationException("Trace 结束地址必须大于开始地址");
        if ((start & 3) != 0 || (end & 3) != 0) throw new InvalidOperationException("ARM64 Trace 地址必须按 4 字节对齐");
        if (start < loadBias) throw new InvalidOperationException("Trace 开始地址不能小于 ELF load bias");

        var outputDirectory = Path.GetDirectoryName(outputPath);
        if (string.IsNullOrWhiteSpace(outputDirectory)) throw new InvalidOperationException("本地输出目录无效");
        Directory.CreateDirectory(outputDirectory);
        var drive = new DriveInfo(Path.GetPathRoot(outputPath)!);
        if (drive.AvailableFreeSpace < TraceEstimatedBytes)
            throw new IOException($"本地磁盘可用空间不足：预计 {Formatters.FormatBytes((ulong)TraceEstimatedBytes)}，可用 {Formatters.FormatBytes((ulong)drive.AvailableFreeSpace)}");
        var adb = await AdbClient.CreateAsync();
        var remoteAvailableBytes = await adb.GetRemoteAvailableBytesAsync(connection.Device.Serial, TraceDevicePath);
        if (remoteAvailableBytes is { } available && available < TraceEstimatedBytes)
            throw new IOException($"设备磁盘可用空间不足：预计 {Formatters.FormatBytes((ulong)TraceEstimatedBytes)}，可用 {Formatters.FormatBytes((ulong)available)}");
        if (TraceEstimatedBytes >= TraceConfirmationThresholdBytes &&
            !await ConfirmAsync("Trace 可能占用大量磁盘空间",
                $"最多记录 {TraceMaximumInstructions:N0} 条指令，预计日志上限约 {Formatters.FormatBytes((ulong)TraceEstimatedBytes)}。日志还会同步一份到设备 {TraceDevicePath}。是否继续？"))
            return;

        _traceCts = new CancellationTokenSource();
        var cancellationToken = _traceCts.Token;
        IsTraceRunning = true;
        _traceTargetTid = thread.Tid;
        TraceInstructionCount = 0;
        TraceBytesWritten = 0;
        TraceStatus = $"等待 TID {thread.Tid} 执行到 0x{start:x}";
        uint? armedBreakpointId = null;
        uint? activeStopId = null;
        try
        {
            var entryBreakpoint = await session.SetThreadBreakpointAsync(thread.Tid, thread.StartTimeTicks, start, CancellationToken.None);
            armedBreakpointId = entryBreakpoint.Id;
            var entryHit = await PrepareTraceHitWaiterAsync(entryBreakpoint.Id, thread.Tid, start, cancellationToken);
            if (entryHit.LogicalId != entryBreakpoint.Id)
                throw new InvalidOperationException("Trace 入口命中了非预期断点");
            await session.ClearBreakpointAsync(entryBreakpoint.Id, cancellationToken);
            armedBreakpointId = null;
            activeStopId = entryBreakpoint.Id;

            var initialState = CreateTraceState(entryHit);
            var service = new HybridTraceService(session);
            var result = await service.RunAsync(
                new HybridTraceRequest(
                    TracePythonExecutable.Trim(), elfPath, outputPath, Path.GetFileName(elfPath),
                    loadBias, start, end, TraceMaximumInstructions, initialState),
                async (barrier, token) =>
                {
                    if (activeStopId is null) throw new InvalidOperationException("Trace 已失去线程停止控制权");
                    BreakpointHit hit;
                    if (barrier.Kind == "synchronize")
                    {
                        await CommitTraceStateAndResumeAsync(
                            session, activeStopId.Value, thread.Tid, BreakpointResumeAction.SingleStep,
                            barrier.State, barrier.Writes, token);
                        var synchronizationHit = await PrepareTraceHitWaiterAsync(
                            activeStopId.Value, thread.Tid, null, token);
                        var synchronizedState = CreateTraceState(synchronizationHit);
                        await Dispatcher.UIThread.InvokeAsync(() =>
                        {
                            TraceInstructionCount = barrier.InstructionCount + 1;
                            TraceStatus = $"已记录 {TraceInstructionCount:N0} 条 · 已刷新运行时上下文";
                        });
                        return synchronizedState;
                    }
                    if (barrier.Kind == "external_call")
                    {
                        if (barrier.ReturnAddress == 0)
                            throw new InvalidOperationException("无法确定外部调用的返回地址");
                        var returnBreakpoint = await session.SetThreadBreakpointAsync(
                            thread.Tid, thread.StartTimeTicks, barrier.ReturnAddress, CancellationToken.None);
                        armedBreakpointId = returnBreakpoint.Id;
                        await CommitTraceStateAndResumeAsync(
                            session, activeStopId.Value, thread.Tid, BreakpointResumeAction.Continue,
                            barrier.State, barrier.Writes, token);
                        activeStopId = null;
                        hit = await PrepareTraceHitWaiterAsync(returnBreakpoint.Id, thread.Tid, barrier.ReturnAddress, token);
                        if (hit.LogicalId != returnBreakpoint.Id)
                            throw new InvalidOperationException("外部函数返回命中了非预期断点");
                        await session.ClearBreakpointAsync(returnBreakpoint.Id, token);
                        armedBreakpointId = null;
                        activeStopId = returnBreakpoint.Id;
                    }
                    else
                    {
                        var currentStopId = activeStopId.Value;
                        var stepHitTask = PrepareTraceHitWaiterAsync(currentStopId, thread.Tid, null, token);
                        await CommitTraceStateAndResumeAsync(
                            session, currentStopId, thread.Tid, BreakpointResumeAction.SingleStep,
                            barrier.State, barrier.Writes, token);
                        hit = await stepHitTask;
                    }
                    var state = CreateTraceState(hit);
                    await Dispatcher.UIThread.InvokeAsync(() =>
                    {
                        TraceInstructionCount = barrier.InstructionCount + 1;
                        TraceStatus = $"已记录 {TraceInstructionCount:N0} 条 · PC 0x{state.Pc:x}";
                    });
                    return state;
                },
                status => Dispatcher.UIThread.Post(() => TraceStatus = status),
                cancellationToken);

            if (activeStopId is null) throw new InvalidOperationException("Trace 完成时线程未处于受控停止状态");
            await CommitTraceStateAndResumeAsync(
                session, activeStopId.Value, thread.Tid, BreakpointResumeAction.Continue,
                result.State, result.Writes, cancellationToken);
            activeStopId = null;

            await adb.PushAsync(connection.Device.Serial, outputPath, TraceDevicePath, cancellationToken);
            TraceInstructionCount = result.InstructionCount;
            TraceBytesWritten = result.BytesWritten;
            TraceStatus = $"Trace 完成：{result.InstructionCount:N0} 条，{Formatters.FormatBytes((ulong)result.BytesWritten)}；已保存到本地和设备";
        }
        catch (OperationCanceledException)
        {
            TraceStatus = "Trace 已取消";
        }
        catch (Exception error)
        {
            TraceStatus = $"Trace 失败：{Unwrap(error).Message}";
            ErrorMessage = Unwrap(error).Message;
        }
        finally
        {
            CancelTraceHitWaiter();
            if (armedBreakpointId is { } armed)
            {
                try { await session.ClearBreakpointAsync(armed); } catch { }
                await TryReleaseTraceStopAsync(session, armed, thread.Tid);
            }
            if (activeStopId is { } stopped)
                await TryReleaseTraceStopAsync(session, stopped, thread.Tid);
            List<uint> pendingStopIds;
            lock (_traceHitLock)
            {
                pendingStopIds = _tracePendingHits.Keys
                    .Where(key => key.Tid == thread.Tid)
                    .Select(key => key.LogicalId)
                    .Distinct()
                    .ToList();
                _tracePendingHits.Clear();
                _traceTargetTid = 0;
            }
            foreach (var pendingStopId in pendingStopIds)
                await TryReleaseTraceStopAsync(session, pendingStopId, thread.Tid);
            _traceCts.Dispose();
            _traceCts = null;
            IsTraceRunning = false;
        }
    }

    private static async Task TryReleaseTraceStopAsync(DebugSession session, uint logicalId, int tid)
    {
        for (var attempt = 0; attempt < 30; attempt++)
        {
            try
            {
                await session.ResumeBreakpointAsync(logicalId, tid, BreakpointResumeAction.Continue);
                return;
            }
            catch when (attempt < 29)
            {
                await Task.Delay(100);
            }
            catch
            {
                return;
            }
        }
    }

    private async Task<BreakpointHit> PrepareTraceHitWaiterAsync(
        uint logicalId,
        int tid,
        ulong? address,
        CancellationToken cancellationToken)
    {
        TaskCompletionSource<BreakpointHit> completion;
        lock (_traceHitLock)
        {
            if (_tracePendingHits.Remove((logicalId, tid), out var pending))
            {
                if (address is null || pending.Pc == address)
                    return pending;
                throw new InvalidOperationException($"Trace 断点 0x{pending.Pc:x} 与预期地址 0x{address:x} 不匹配");
            }
            if (_traceHitWaiter is not null) throw new InvalidOperationException("已有 Trace 断点等待请求");
            completion = new TaskCompletionSource<BreakpointHit>(TaskCreationOptions.RunContinuationsAsynchronously);
            _traceHitWaiter = completion;
            _traceExpectedLogicalId = logicalId;
            _traceExpectedTid = tid;
            _traceExpectedAddress = address;
        }
        using var registration = cancellationToken.Register(() => completion.TrySetCanceled(cancellationToken));
        try { return await completion.Task; }
        finally
        {
            lock (_traceHitLock)
            {
                if (ReferenceEquals(_traceHitWaiter, completion))
                {
                    _traceHitWaiter = null;
                    _traceExpectedLogicalId = null;
                    _traceExpectedAddress = null;
                }
            }
        }
    }

    private void CancelTraceHitWaiter()
    {
        TaskCompletionSource<BreakpointHit>? completion;
        lock (_traceHitLock)
        {
            completion = _traceHitWaiter;
            _traceHitWaiter = null;
            _traceExpectedLogicalId = null;
            _traceExpectedAddress = null;
        }
        completion?.TrySetCanceled();
    }

    private static TraceMachineState CreateTraceState(BreakpointHit hit)
    {
        var values = hit.GeneralRegisterRows.ToDictionary(register => register.Name, register => ParseAddress(register.Value), StringComparer.OrdinalIgnoreCase);
        var registers = new ulong[31];
        for (var index = 0; index < registers.Length; index++)
        {
            if (!values.TryGetValue($"X{index}", out registers[index]))
                throw new InvalidDataException($"断点事件缺少 X{index} 寄存器");
        }
        if (!values.TryGetValue("PSTATE", out var pstate))
            throw new InvalidDataException("断点事件缺少 PSTATE");
        return new TraceMachineState(registers, hit.Pc, hit.Sp, pstate);
    }

    private static async Task CommitTraceStateAndResumeAsync(
        DebugSession session,
        uint logicalId,
        int tid,
        BreakpointResumeAction action,
        TraceMachineState state,
        IReadOnlyList<TraceMemoryWrite> writes,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var originals = new List<TraceMemoryWrite>(writes.Count);
        foreach (var write in writes)
        {
            var original = await session.ReadMemoryAsync(
                write.Address, write.Data.Length, MemoryReadMethod.Kernel, cancellationToken);
            if (original.BytesRead != (uint)write.Data.Length)
                throw new IOException($"提交 Trace 状态前读取 0x{write.Address:x} 发生短读");
            if (write.ExpectedData is not null && !original.Data.AsSpan().SequenceEqual(write.ExpectedData))
                throw new InvalidOperationException($"地址 0x{write.Address:x} 在模拟期间被其他线程修改，已拒绝覆盖并终止 Trace");
            originals.Add(new TraceMemoryWrite(write.Address, original.Data));
        }

        var written = 0;
        try
        {
            for (; written < writes.Count; written++)
                await session.WriteMemoryAsync(writes[written].Address, writes[written].Data, CancellationToken.None);
            await session.ResumeStoppedWithRegistersAsync(
                logicalId, tid, action, state.Registers, state.Pc, state.Sp, state.Pstate,
                CancellationToken.None);
        }
        catch
        {
            for (var index = written - 1; index >= 0; index--)
            {
                try { await session.WriteMemoryAsync(originals[index].Address, originals[index].Data, CancellationToken.None); }
                catch { }
            }
            throw;
        }
    }

    [RelayCommand]
    private async Task ShowAppProcessesAsync()
    {
        if (AppOnly) return;
        AppOnly = true;
        await RefreshProcessesAsync();
    }

    [RelayCommand]
    private async Task ShowAllProcessesAsync()
    {
        if (!AppOnly) return;
        AppOnly = false;
        await RefreshProcessesAsync();
    }

    [RelayCommand(AllowConcurrentExecutions = true)]
    private async Task OpenProcessAsync(ProcessSummary? process)
    {
        if (process is null) return;
        if (Metadata is not null && Metadata.Pid == process.Pid && Metadata.StartTimeTicks == process.StartTimeTicks)
        {
            OpenWorkspaceTab(MetadataTab);
            return;
        }
        if (Metadata is not null && !await ConfirmAsync(
                "切换调试进程？",
                $"将从 PID {Metadata.Pid}（{Metadata.DisplayName}）切换到 PID {process.Pid}（{process.DisplayName}）。右侧工作区的内存结果、断点和命中记录不会保存。"))
            return;

        _queuedProcess = process;
        if (_processOpenLoopActive) return;

        _processOpenLoopActive = true;
        try
        {
            while (_queuedProcess is not null)
            {
                var target = _queuedProcess;
                _queuedProcess = null;
                await _operationGate.WaitAsync();
                ErrorMessage = null;
                BusyText = $"正在打开 PID {target.Pid}";
                OnPropertyChanged(nameof(IsBusy));
                try { await OpenProcessCoreAsync(target); }
                catch (Exception error) { ErrorMessage = Unwrap(error).Message; }
                finally
                {
                    BusyText = null;
                    OnPropertyChanged(nameof(IsBusy));
                    _operationGate.Release();
                }
            }
        }
        finally { _processOpenLoopActive = false; }
    }

    private async Task OpenProcessCoreAsync(ProcessSummary process, int? preserveBreakpointPid = null)
    {
        ClearProcessContext(preserveBreakpointPid);
        var session = RequireSession();
        var metadata = await session.OpenProcessAsync(process.Pid, process.StartTimeTicks);

        Metadata = metadata;
        MemoryAddress = BreakpointAddress = DisassemblyAddress = Formatters.Hex(metadata.StartCode);
        TraceStartAddress = Formatters.Hex(metadata.StartCode);
        TraceEndAddress = Formatters.Hex(metadata.EndCode);
        MemoryOffset = "0";
        RefreshMetadataRows();
        EnsureActiveWorkspaceTab();
        NotifyProcessDetails();

        var threadsTask = CaptureAsync(session.ListThreadsAsync());
        var regionsTask = CaptureAsync(session.ListMemoryRegionsAsync());
        var breakpointsTask = CaptureAsync(session.ListBreakpointsAsync());
        await Task.WhenAll(threadsTask, regionsTask, breakpointsTask);
        if (_queuedProcess is not null) return;

        var threads = await threadsTask;
        var regions = await regionsTask;
        var breakpoints = await breakpointsTask;
        if (threads.Value is not null)
        {
            Replace(Threads, threads.Value);
            SelectedTraceThread = Threads.FirstOrDefault(thread => thread.Tid == metadata.Pid) ?? Threads.FirstOrDefault();
        }
        if (regions.Value is not null)
        {
            Replace(Regions, regions.Value);
            ApplyRegionFilter();
            NotifyAddressSpaceText();
            var executableRegion = Regions.FirstOrDefault(region =>
                region.Start <= metadata.StartCode && metadata.StartCode < region.End);
            if (executableRegion is not null)
                TraceLoadBias = Formatters.Hex(executableRegion.Start - Math.Min(executableRegion.Start, executableRegion.Offset));
        }
        if (breakpoints.Value is not null) Replace(Breakpoints, breakpoints.Value);
        NotifyProcessDetails();

        var failures = new[]
        {
            ("线程", threads.Error), ("地址空间", regions.Error), ("断点", breakpoints.Error),
        }.Where(value => value.Error is not null).Select(value => $"{value.Item1}: {value.Error!.Message}");
        var failureText = string.Join(Environment.NewLine, failures);
        if (failureText.Length != 0)
            throw new InvalidOperationException($"进程已打开，但部分详情读取失败：{Environment.NewLine}{failureText}");
    }

    [RelayCommand]
    private void OpenWorkspaceTab(string? tab)
    {
        if (!TryNormalizeTab(tab, out var normalized)) return;
        CurrentPage = "debugger";
        switch (normalized)
        {
            case MetadataTab: IsMetadataTabOpen = true; break;
            case MapsTab: IsMapsTabOpen = true; break;
            case MemoryTab: IsMemoryTabOpen = true; break;
            case MemorySearchTab: IsMemorySearchTabOpen = true; break;
            case BreakpointsTab: IsBreakpointsTabOpen = true; break;
            case InjectTab: IsInjectTabOpen = true; break;
            case TraceTab: IsTraceTabOpen = true; break;
        }
        ActiveWorkspaceTab = normalized;
        OnPropertyChanged(nameof(FooterStatus));
    }

    [RelayCommand]
    private void CloseWorkspaceTab(string? tab)
    {
        if (!TryNormalizeTab(tab, out var normalized)) return;
        switch (normalized)
        {
            case MetadataTab: IsMetadataTabOpen = false; break;
            case MapsTab: IsMapsTabOpen = false; break;
            case MemoryTab: IsMemoryTabOpen = false; break;
            case MemorySearchTab: IsMemorySearchTabOpen = false; break;
            case BreakpointsTab: IsBreakpointsTabOpen = false; break;
            case InjectTab: IsInjectTabOpen = false; break;
            case TraceTab: IsTraceTabOpen = false; break;
        }
        if (ActiveWorkspaceTab == normalized) EnsureActiveWorkspaceTab();
    }

    [RelayCommand]
    private void ReopenAllWorkspaceTabs()
    {
        IsMetadataTabOpen = true;
        IsMapsTabOpen = true;
        IsMemoryTabOpen = true;
        IsMemorySearchTabOpen = true;
        IsBreakpointsTabOpen = true;
        IsInjectTabOpen = true;
        IsTraceTabOpen = true;
        EnsureActiveWorkspaceTab();
    }

    private void EnsureActiveWorkspaceTab()
    {
        if (ActiveWorkspaceTab == MetadataTab && IsMetadataTabOpen ||
            ActiveWorkspaceTab == MapsTab && IsMapsTabOpen ||
            ActiveWorkspaceTab == MemoryTab && IsMemoryTabOpen ||
            ActiveWorkspaceTab == MemorySearchTab && IsMemorySearchTabOpen ||
            ActiveWorkspaceTab == BreakpointsTab && IsBreakpointsTabOpen ||
            ActiveWorkspaceTab == InjectTab && IsInjectTabOpen ||
            ActiveWorkspaceTab == TraceTab && IsTraceTabOpen)
            return;

        ActiveWorkspaceTab = IsMetadataTabOpen ? MetadataTab
            : IsMapsTabOpen ? MapsTab
            : IsMemoryTabOpen ? MemoryTab
            : IsMemorySearchTabOpen ? MemorySearchTab
            : IsBreakpointsTabOpen ? BreakpointsTab
            : IsInjectTabOpen ? InjectTab
            : IsTraceTabOpen ? TraceTab
            : "";
    }

    private static bool TryNormalizeTab(string? tab, out string normalized)
    {
        normalized = tab?.Trim().ToLowerInvariant() ?? "";
        return normalized is MetadataTab or MapsTab or MemoryTab or MemorySearchTab or BreakpointsTab or InjectTab or TraceTab;
    }

    [RelayCommand]
    private async Task InspectRegionAsync(MemoryRegion? region)
    {
        if (region is null) return;
        MemoryAddress = Formatters.Hex(region.Start);
        MemoryOffset = "0";
        OpenWorkspaceTab(MemoryTab);
        if (!region.Readable && SelectedMemoryReadMethod.Method == MemoryReadMethod.Kernel)
        {
            MemoryResult = null;
            HexRows.Clear();
            ErrorMessage = $"区域 {region.RangeText} 不可读；已定位地址，但未执行内核读取。";
            return;
        }
        await ReadMemoryAsync();
    }

    [RelayCommand]
    private async Task ReadMemoryAsync() => await RunAsync($"正在读取内存 · {SelectedMemoryReadMethod.Name}", ReadMemoryCoreAsync);

    private async Task ReadMemoryCoreAsync()
    {
        var address = ResolveMemoryAddress();
        AddressInfo = await RequireSession().QueryAddressAsync(address);
        if (!AddressInfo.Mapped) throw new InvalidOperationException("该地址未映射，已取消内核读取");
        MemoryResult = await RequireSession().ReadMemoryAsync(address, MemoryLength, SelectedMemoryReadMethod.Method);
        RefreshHexRows();
        OnPropertyChanged(nameof(BytesReadText));
    }

    [RelayCommand]
    private async Task CopyHexAddressAsync(HexRow? row) => await CopyToClipboardAsync(row?.Address);

    [RelayCommand]
    private async Task CopyHexBytesAsync(HexRow? row) => await CopyToClipboardAsync(row?.Hex.TrimEnd());

    [RelayCommand]
    private async Task CopyHexAsciiAsync(HexRow? row) => await CopyToClipboardAsync(row?.Ascii);

    [RelayCommand]
    private async Task CopyMemoryCellAddressAsync(MemoryCell? cell) => await CopyToClipboardAsync(cell?.Address);

    [RelayCommand]
    private async Task CopyMemoryCellValueAsync(MemoryCell? cell) => await CopyToClipboardAsync(cell?.DisplayText);

    [RelayCommand]
    private async Task CopyMemoryCellBytesAsync(MemoryCell? cell) => await CopyToClipboardAsync(cell?.RawHex);

    [RelayCommand]
    private async Task JumpMemoryCellPointerAsync(MemoryCell? cell)
    {
        if (cell?.PointerTarget is not { } target) return;
        MemoryAddress = Formatters.Hex(target);
        MemoryOffset = "0";
        OpenWorkspaceTab(MemoryTab);
        await ReadMemoryAsync();
    }

    [RelayCommand]
    private async Task DisassembleMemoryCellAsync(MemoryCell? cell)
    {
        if (cell is null) return;
        DisassemblyAddress = cell.Address;
        DisassemblyOffset = "0";
        OpenWorkspaceTab(BreakpointsTab);
        await DisassembleAsync();
    }

    [RelayCommand]
    private async Task DisassembleHexRowAsync(HexRow? row)
    {
        if (row is null) return;
        DisassemblyAddress = row.Address;
        DisassemblyOffset = "0";
        OpenWorkspaceTab(BreakpointsTab);
        await DisassembleAsync();
    }

    [RelayCommand]
    private async Task CopyRegisterValueAsync(RegisterValue? register)
        => await CopyToClipboardAsync(register?.Value);

    [RelayCommand]
    private async Task CopyAllRegistersAsync()
    {
        if (LatestBreakpointHit is not { } hit) return;
        var registers = new List<RegisterValue>
        {
            new("通用", "PC", hit.PcText, "程序计数器"),
            new("通用", "SP", hit.SpText, "栈指针"),
        };
        registers.AddRange(hit.GeneralRegisterRows);
        registers.AddRange(hit.ExtendedRegisterRows);
        var text = string.Join(Environment.NewLine, registers
            .GroupBy(register => register.Name, StringComparer.OrdinalIgnoreCase)
            .Select(group => group.First())
            .Select(register => $"{register.Name} = {register.Value}"));
        await CopyToClipboardAsync(text);
    }

    [RelayCommand]
    private async Task ViewRegisterMemoryAsync(RegisterValue? register)
    {
        if (!TryParseRegisterAddress(register, out var address))
        {
            ErrorMessage = "所选寄存器的值不是有效的 64-bit 地址";
            return;
        }
        MemoryAddress = Formatters.Hex(address);
        MemoryOffset = "0";
        OpenWorkspaceTab(MemoryTab);
        await ReadMemoryAsync();
    }

    [RelayCommand]
    private async Task JumpRegisterDisassemblyAsync(RegisterValue? register)
    {
        if (!TryParseRegisterAddress(register, out var address))
        {
            ErrorMessage = "所选寄存器的值不是有效的 64-bit 地址";
            return;
        }
        DisassemblyAddress = Formatters.Hex(address);
        DisassemblyOffset = "0";
        OpenWorkspaceTab(BreakpointsTab);
        await DisassembleAsync();
    }

    [RelayCommand]
    private async Task DisassembleAsync() => await RunAsync($"正在反编译 · {SelectedMemoryReadMethod.Name}", DisassembleCoreAsync);

    [RelayCommand]
    private async Task CopyDisassemblyInstructionAsync(DisassemblyLine? line) =>
        await CopyToClipboardAsync(line?.Instruction);

    [RelayCommand]
    private async Task CopyDisassemblyOperandAsync(DisassemblyLine? line) =>
        await CopyToClipboardAsync(line?.Operand);

    [RelayCommand]
    private async Task CopyDisassemblyAddressAsync(DisassemblyLine? line) =>
        await CopyToClipboardAsync(line?.Address);

    [RelayCommand]
    private async Task CopyDisassemblyBytesAsync(DisassemblyLine? line) =>
        await CopyToClipboardAsync(line?.Bytes);

    private async Task DisassembleCoreAsync()
    {
        var address = ResolveDisassemblyAddress();
        var read = await RequireSession().ReadMemoryAsync(address, DisassemblyLength, SelectedMemoryReadMethod.Method);
        Replace(DisassemblyLines, DecorateDisassemblyLines(_disassembly.DisassembleArm64(read.Data, address)).ToArray());
        DisassemblyStatus = $"Capstone ARM64 · {DisassemblyLines.Count} 条指令 · {read.BytesRead} B @ {Formatters.Hex(address)}";
    }

    [RelayCommand]
    private async Task ToggleDisassemblyBreakpointAsync(DisassemblyLine? line)
    {
        if (line is null) return;
        var existing = Breakpoints.FirstOrDefault(value =>
            value.Address == line.AddressValue && value.Type == BreakpointType.Execute);
        await RunAsync(existing is null ? $"正在设置执行断点 · {line.Address}" : $"正在清除断点 · {line.Address}", async () =>
        {
            if (existing is null)
                await RequireSession().SetBreakpointAsync(line.AddressValue, BreakpointType.Execute, 4, BreakpointAllThreads);
            else
            {
                await RequireSession().ClearBreakpointAsync(existing.Id);
                MarkBreakpointRemoved(existing);
            }
            Replace(Breakpoints, await RequireSession().ListBreakpointsAsync());
            RefreshDisassemblyDecorations();
        });
    }

    [RelayCommand]
    private async Task ContinueExecutionAsync() =>
        await ResumeExecutionAsync(BreakpointResumeAction.Continue, "继续执行");

    [RelayCommand]
    private async Task StepIntoAsync() =>
        await ResumeExecutionAsync(BreakpointResumeAction.SingleStep, "单步");

    [RelayCommand]
    private async Task StepOverAsync()
    {
        var current = LatestBreakpointHit is null
            ? null
            : DisassemblyLines.FirstOrDefault(line => line.AddressValue == LatestBreakpointHit.Pc);
        if (current is not null && current.Mnemonic is "bl" or "blr")
        {
            DisassemblyStatus = "调用指令的真正步过需要临时返回地址断点；当前先保持暂停，请使用单步进入或继续执行。";
            return;
        }
        await ResumeExecutionAsync(BreakpointResumeAction.SingleStep, "步过");
    }

    private async Task ResumeExecutionAsync(BreakpointResumeAction action, string label)
    {
        if (LatestBreakpointHit is not { IsStopped: true } hit || !IsExecutionStopped)
        {
            DisassemblyStatus = $"{label}只能在线程被断点可靠暂停后执行。";
            return;
        }
        try
        {
            var removed = IsLatestBreakpointRemoved;
            await RequireSession().ResumeBreakpointAsync(hit.LogicalId, hit.Tid, action);
            IsExecutionStopped = false;
            if (removed && action == BreakpointResumeAction.Continue)
            {
                _removedBreakpointIds.Remove(hit.LogicalId);
                IsLatestBreakpointRemoved = false;
            }
            OnPropertyChanged(nameof(DebugExecutionStatus));
            DisassemblyStatus = action == BreakpointResumeAction.Continue
                ? hit.IsEarlyStop
                    ? $"线程 {hit.Tid} 已继续；启动监听是一次性的，不会重新安装。"
                    : removed
                    ? $"线程 {hit.Tid} 已继续；已取消的断点不会重新安装。"
                    : $"线程 {hit.Tid} 已继续；内核将单步越过原断点后自动重装。"
                : $"线程 {hit.Tid} 正在执行一条指令。";
        }
        catch (Exception error)
        {
            ErrorMessage = Unwrap(error).Message;
        }
    }

    [RelayCommand]
    private async Task FirstMemoryScanAsync() => await RunMemorySearchAsync(firstScan: true);

    [RelayCommand]
    private async Task NextMemoryScanAsync() => await RunMemorySearchAsync(firstScan: false);

    [RelayCommand]
    private void StopMemoryScan() => _memorySearchCts?.Cancel();

    [RelayCommand]
    private void ResetMemorySearch()
    {
        _memorySearchCts?.Cancel();
        MemorySearchResults.Clear();
        MemorySearchStatus = "等待首次扫描";
        MemorySearchProgressValue = 0;
        MemorySearchProgressText = "0%";
        IsMemorySearchRunning = false;
        OnPropertyChanged(nameof(MemorySearchFoundText));
    }

    [RelayCommand]
    private async Task InspectMemorySearchResultAsync(MemorySearchResult? result)
    {
        if (result is null) return;
        MemoryAddress = result.AddressText;
        MemoryOffset = "0";
        MemoryLength = Math.Max(64, Math.Min(4096, Math.Max(result.Value.Length, 64)));
        OpenWorkspaceTab(MemoryTab);
        await ReadMemoryAsync();
    }

    private async Task RunMemorySearchAsync(bool firstScan)
    {
        if (!await _operationGate.WaitAsync(0)) return;
        _memorySearchCts?.Cancel();
        _memorySearchCts?.Dispose();
        var cts = new CancellationTokenSource();
        _memorySearchCts = cts;
        var token = cts.Token;
        ErrorMessage = null;
        BusyText = firstScan ? "正在执行首次内存扫描" : "正在复查现有搜索结果";
        IsMemorySearchRunning = true;
        MemorySearchProgressValue = 0;
        MemorySearchProgressText = firstScan ? "0% · 准备首次扫描" : "0% · 准备复查";
        OnPropertyChanged(nameof(IsBusy));
        try { await MemorySearchCoreAsync(firstScan, token); }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
            MemorySearchStatus = $"已停止 · 保留 {MemorySearchResults.Count} 条结果";
            MemorySearchProgressText = $"{MemorySearchProgressValue:0.0}% · 已停止";
        }
        catch (Exception error) { ErrorMessage = Unwrap(error).Message; }
        finally
        {
            BusyText = null;
            IsMemorySearchRunning = false;
            OnPropertyChanged(nameof(IsBusy));
            if (ReferenceEquals(_memorySearchCts, cts)) _memorySearchCts = null;
            cts.Dispose();
            _operationGate.Release();
        }
    }

    private async Task MemorySearchCoreAsync(bool firstScan, CancellationToken cancellationToken)
    {
        var pattern = MemorySearchPattern.Parse(MemorySearchValue, SelectedMemorySearchValueType.Type, MemorySearchHex);
        var maxResults = Math.Clamp(MemorySearchMaxResults, 1, 1_000_000);
        var alignment = MemorySearchFastScan ? Math.Max(1, MemorySearchAlignment) : 1;
        if (firstScan)
            await FirstMemorySearchCoreAsync(pattern, maxResults, alignment, cancellationToken);
        else
            await NextMemorySearchCoreAsync(pattern, maxResults, cancellationToken);
    }

    private async Task FirstMemorySearchCoreAsync(
        MemorySearchPattern pattern,
        int maxResults,
        int alignment,
        CancellationToken cancellationToken)
    {
        if (Regions.Count == 0)
        {
            Replace(Regions, await RequireSession().ListMemoryRegionsAsync(cancellationToken));
            ApplyRegionFilter();
        }

        var regions = SelectMemorySearchRegions(pattern.Length).ToArray();
        var results = new List<MemorySearchResult>(Math.Min(maxResults, 4096));
        Replace(MemorySearchResults, results);
        var skipped = 0;
        var scanned = 0UL;
        var processed = 0UL;
        var total = regions.Aggregate(0UL, (sum, region) => SaturatingAdd(sum, region.EndExclusive - region.Start));
        UpdateFirstMemorySearchProgress(0, total, 0, regions.Length, scanned, skipped, results.Count);
        var stopwatch = Stopwatch.StartNew();
        for (var index = 0; index < regions.Length; index++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var region = regions[index];
            UpdateFirstMemorySearchProgress(processed, total, index + 1, regions.Length, scanned, skipped, results.Count);
            await ScanRegionAsync(
                region,
                pattern,
                alignment,
                maxResults,
                results,
                value => skipped += value,
                value => scanned += value,
                value => processed = SaturatingAdd(processed, value),
                () =>
                {
                    if (stopwatch.ElapsedMilliseconds <= 180) return;
                    Replace(MemorySearchResults, results);
                    OnPropertyChanged(nameof(MemorySearchFoundText));
                    UpdateFirstMemorySearchProgress(processed, total, index + 1, regions.Length, scanned, skipped, results.Count);
                    stopwatch.Restart();
                },
                cancellationToken);
            if (stopwatch.ElapsedMilliseconds > 180)
            {
                Replace(MemorySearchResults, results);
                OnPropertyChanged(nameof(MemorySearchFoundText));
                UpdateFirstMemorySearchProgress(processed, total, index + 1, regions.Length, scanned, skipped, results.Count);
                stopwatch.Restart();
            }
            if (results.Count >= maxResults) break;
        }
        Replace(MemorySearchResults, results);
        OnPropertyChanged(nameof(MemorySearchFoundText));
        MemorySearchProgressValue = total == 0 ? 0 : results.Count >= maxResults ? MemorySearchProgressValue : 100;
        MemorySearchProgressText = total == 0
            ? "0% · 没有可扫描区域"
            : results.Count >= maxResults
                ? $"{MemorySearchProgressValue:0.0}% · 达到结果上限"
                : $"100% · {Formatters.FormatBytes(processed)} / {Formatters.FormatBytes(total)}";
        MemorySearchStatus = results.Count >= maxResults
            ? $"达到结果上限 {maxResults} · 已扫描 {Formatters.FormatBytes(scanned)} · skipped {skipped}"
            : $"扫描完成 · {results.Count} 条结果 · {Formatters.FormatBytes(scanned)} · skipped {skipped}";
    }

    private async Task NextMemorySearchCoreAsync(
        MemorySearchPattern pattern,
        int maxResults,
        CancellationToken cancellationToken)
    {
        var previousResults = MemorySearchResults.ToArray();
        if (previousResults.Length == 0) throw new InvalidOperationException("没有可复查的首次扫描结果");
        var results = new List<MemorySearchResult>(Math.Min(previousResults.Length, maxResults));
        Replace(MemorySearchResults, results);
        var skipped = 0;
        UpdateNextMemorySearchProgress(0, previousResults.Length, skipped, results.Count);
        var stopwatch = Stopwatch.StartNew();
        for (var index = 0; index < previousResults.Length; index++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var result = previousResults[index];
            try
            {
                var read = await RequireSession().ReadMemoryAsync(result.Address, pattern.Length, SelectedMemorySearchReadMethod.Method, cancellationToken);
                if (read.Data.Length >= pattern.Length && pattern.Matches(read.Data))
                    results.Add(result with { Value = read.Data[..pattern.Length], Previous = result.Value });
            }
            catch (BridgeResponseException error) when (!IsFatalSearchReadError(error)) { skipped++; }
            if (stopwatch.ElapsedMilliseconds > 180)
            {
                Replace(MemorySearchResults, results);
                OnPropertyChanged(nameof(MemorySearchFoundText));
                UpdateNextMemorySearchProgress(index + 1, previousResults.Length, skipped, results.Count);
                stopwatch.Restart();
            }
            if (results.Count >= maxResults) break;
        }
        Replace(MemorySearchResults, results);
        OnPropertyChanged(nameof(MemorySearchFoundText));
        MemorySearchProgressValue = previousResults.Length == 0 ? 0 : results.Count >= maxResults ? MemorySearchProgressValue : 100;
        MemorySearchProgressText = previousResults.Length == 0
            ? "0% · 没有可复查结果"
            : results.Count >= maxResults
                ? $"{MemorySearchProgressValue:0.0}% · 达到结果上限"
                : $"100% · {previousResults.Length} / {previousResults.Length}";
        MemorySearchStatus = $"复查完成 · {results.Count} 条结果 · skipped {skipped}";
    }

    private async Task ScanRegionAsync(
        SearchRegion region,
        MemorySearchPattern pattern,
        int alignment,
        int maxResults,
        List<MemorySearchResult> results,
        Action<int> addSkipped,
        Action<ulong> addScanned,
        Action<ulong> addProcessed,
        Action reportProgress,
        CancellationToken cancellationToken)
    {
        var method = SelectedMemorySearchReadMethod.Method;
        var maxRead = (int)Math.Min(
            (ulong)DebugSession.MaximumMemoryReadLength,
            Math.Max(1u, Connection?.Bridge.MaxRead ?? DebugSession.MaximumMemoryReadLength));
        var preferredChunkSize = method == MemoryReadMethod.Kernel ? 16 * 1024 : 1024 * 1024;
        var chunkSize = Math.Clamp(preferredChunkSize, 1, maxRead);
        var cursor = region.Start;
        byte[] tail = [];
        while (cursor < region.EndExclusive && results.Count < maxResults)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var requestLength = (int)Math.Min((ulong)chunkSize, region.EndExclusive - cursor);
            try
            {
                var read = await RequireSession().ReadMemoryAsync(cursor, requestLength, method, cancellationToken);
                if (read.Data.Length == 0)
                {
                    cursor += (ulong)requestLength;
                    addProcessed((ulong)requestLength);
                    tail = [];
                    reportProgress();
                    continue;
                }
                addScanned((ulong)read.Data.Length);
                var combined = CombineTail(tail, read.Data);
                var combinedBase = cursor - (ulong)tail.Length;
                foreach (var matchOffset in pattern.FindMatches(combined, combinedBase, alignment))
                {
                    var address = combinedBase + (ulong)matchOffset;
                    if (address < cursor) continue;
                    results.Add(new MemorySearchResult(
                        address,
                        combined.AsSpan(matchOffset, pattern.Length).ToArray(),
                        null,
                        region.Region.Permissions,
                        region.Region.Path));
                    if (results.Count >= maxResults) break;
                }
                tail = SliceTail(combined, pattern.Length);
                cursor += (ulong)Math.Max(1, read.Data.Length);
                if (read.Data.Length < requestLength) cursor = Math.Min(region.EndExclusive, cursor + 4096);
                addProcessed((ulong)requestLength);
                reportProgress();
            }
            catch (BridgeResponseException error) when (!IsFatalSearchReadError(error))
            {
                addSkipped(1);
                tail = [];
                cursor = Math.Min(region.EndExclusive, cursor + (ulong)requestLength);
                addProcessed((ulong)requestLength);
                reportProgress();
            }
        }
    }

    private void UpdateFirstMemorySearchProgress(
        ulong processed,
        ulong total,
        int currentRegion,
        int regionCount,
        ulong scanned,
        int skipped,
        int found)
    {
        var percent = total == 0 ? 0 : Math.Clamp((double)processed / total * 100, 0, 100);
        MemorySearchProgressValue = percent;
        MemorySearchProgressText = total == 0
            ? "0% · 没有可扫描区域"
            : $"{percent:0.0}% · {Formatters.FormatBytes(Math.Min(processed, total))} / {Formatters.FormatBytes(total)}";
        MemorySearchStatus = $"扫描中 · region {currentRegion}/{regionCount} · 命中 {found} · 已读 {Formatters.FormatBytes(scanned)} · skipped {skipped}";
    }

    private void UpdateNextMemorySearchProgress(int processed, int total, int skipped, int found)
    {
        var percent = total == 0 ? 0 : Math.Clamp((double)processed / total * 100, 0, 100);
        MemorySearchProgressValue = percent;
        MemorySearchProgressText = total == 0 ? "0% · 没有可复查结果" : $"{percent:0.0}% · {processed} / {total}";
        MemorySearchStatus = $"复查中 · 命中 {found} · skipped {skipped}";
    }

    private static ulong SaturatingAdd(ulong left, ulong right)
        => left > ulong.MaxValue - right ? ulong.MaxValue : left + right;

    private IEnumerable<SearchRegion> SelectMemorySearchRegions(int patternLength)
    {
        var start = ParseAddress(MemorySearchStartAddress);
        var stop = ParseAddress(MemorySearchStopAddress);
        if (stop < start) throw new InvalidOperationException("Stop 地址必须大于等于 Start 地址");
        var endLimit = stop == ulong.MaxValue ? ulong.MaxValue : stop + 1;
        var method = SelectedMemorySearchReadMethod.Method;
        foreach (var region in Regions)
        {
            if (region.End <= region.Start) continue;
            if (region.End <= start || region.Start >= endLimit) continue;
            if (method == MemoryReadMethod.Kernel && !region.Readable) continue;
            if (method == MemoryReadMethod.ProcessVmRead && !MemorySearchTryAllMappings && !region.Readable) continue;
            if (MemorySearchWritableOnly && !region.Permissions.Contains('w')) continue;
            if (MemorySearchExecutableOnly && !region.Executable) continue;
            var clippedStart = Math.Max(region.Start, start);
            var clippedEnd = stop == ulong.MaxValue ? region.End : Math.Min(region.End, endLimit);
            if (clippedEnd <= clippedStart || clippedEnd - clippedStart < (ulong)patternLength) continue;
            yield return new SearchRegion(region, clippedStart, clippedEnd);
        }
    }

    private static bool IsFatalSearchReadError(BridgeResponseException error)
        => error.Status is -3 or -116;

    private static byte[] CombineTail(byte[] tail, byte[] data)
    {
        if (tail.Length == 0) return data;
        var combined = new byte[tail.Length + data.Length];
        Buffer.BlockCopy(tail, 0, combined, 0, tail.Length);
        Buffer.BlockCopy(data, 0, combined, tail.Length, data.Length);
        return combined;
    }

    private static byte[] SliceTail(byte[] data, int patternLength)
    {
        var tailLength = Math.Min(Math.Max(0, patternLength - 1), data.Length);
        return tailLength == 0 ? [] : data[^tailLength..];
    }

    [RelayCommand]
    private async Task SetBreakpointAsync() => await RunAsync("正在设置硬件断点", async () =>
    {
        await RequireSession().SetBreakpointAsync(ParseAddress(BreakpointAddress), SelectedBreakpointType, BreakpointLength, BreakpointAllThreads);
        Replace(Breakpoints, await RequireSession().ListBreakpointsAsync());
        RefreshDisassemblyDecorations();
    });

    [RelayCommand]
    private async Task ClearBreakpointAsync(BreakpointRecord? breakpoint)
    {
        if (breakpoint is null) return;
        await RunAsync("正在清除硬件断点", async () =>
        {
            await RequireSession().ClearBreakpointAsync(breakpoint.Id);
            MarkBreakpointRemoved(breakpoint);
            Replace(Breakpoints, await RequireSession().ListBreakpointsAsync());
            RefreshDisassemblyDecorations();
        });
    }

    [RelayCommand] private void DismissError() => ErrorMessage = null;
    [RelayCommand] private void RestoreFontScale() => FontScale = 100;
    [RelayCommand] private void SetFontScale(string? value) { if (int.TryParse(value, out var parsed)) FontScale = Math.Clamp(parsed, 85, 200); }
    [RelayCommand] private void ConfirmSwitch() => ResolveConfirmation(true);
    [RelayCommand] private void CancelSwitch() => ResolveConfirmation(false);

    private async Task<bool> ConfirmAsync(string title, string message)
    {
        if (IsConfirmationVisible) return false;
        ConfirmationTitle = title;
        ConfirmationMessage = message;
        _confirmationCompletion = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        IsConfirmationVisible = true;
        return await _confirmationCompletion.Task;
    }

    private void ResolveConfirmation(bool result)
    {
        var completion = _confirmationCompletion;
        _confirmationCompletion = null;
        IsConfirmationVisible = false;
        ConfirmationTitle = "";
        ConfirmationMessage = "";
        completion?.TrySetResult(result);
    }

    partial void OnProcessSearchChanged(string value) => RestartFilterDebounce(ref _processSearchDebounce, ApplyProcessFilter);
    partial void OnRegionSearchChanged(string value) => RestartFilterDebounce(ref _regionSearchDebounce, ApplyRegionFilter);

    partial void OnFontScaleChanged(int value)
    {
        if (value is < 85 or > 200) return;
        App.ApplyFontScale(value);
        _settings.SaveFontScale(value);
        OnPropertyChanged(nameof(FooterStatus));
    }

    partial void OnBreakpointAllThreadsChanged(bool value) => OnPropertyChanged(nameof(BreakpointCapacityText));
    partial void OnMetadataChanged(ProcessMetadata? value) => NotifyProcessDetails();
    partial void OnMemoryResultChanged(MemoryReadResult? value) => OnPropertyChanged(nameof(BytesReadText));
    partial void OnMemoryAddressChanged(string value)
    {
        OnPropertyChanged(nameof(EffectiveMemoryAddressText));
        OnPropertyChanged(nameof(MemoryAddressSpaceText));
    }
    partial void OnMemoryOffsetChanged(string value)
    {
        OnPropertyChanged(nameof(EffectiveMemoryAddressText));
        OnPropertyChanged(nameof(MemoryAddressSpaceText));
    }
    partial void OnMemoryLengthChanged(int value) => OnPropertyChanged(nameof(MemoryAddressSpaceText));
    partial void OnDisassemblyAddressChanged(string value)
    {
        OnPropertyChanged(nameof(EffectiveDisassemblyAddressText));
        OnPropertyChanged(nameof(DisassemblyAddressSpaceText));
    }
    partial void OnDisassemblyOffsetChanged(string value)
    {
        OnPropertyChanged(nameof(EffectiveDisassemblyAddressText));
        OnPropertyChanged(nameof(DisassemblyAddressSpaceText));
    }
    partial void OnDisassemblyLengthChanged(int value) => OnPropertyChanged(nameof(DisassemblyAddressSpaceText));
    partial void OnLatestBreakpointHitChanged(BreakpointHit? value)
    {
        RefreshRegisterRows();
        RefreshDisassemblyDecorations();
        OnPropertyChanged(nameof(DebugExecutionStatus));
    }
    partial void OnIsExecutionStoppedChanged(bool value)
    {
        RefreshRegisterRows();
        OnPropertyChanged(nameof(DebugExecutionStatus));
    }

    private void MarkBreakpointRemoved(BreakpointRecord breakpoint)
    {
        _removedBreakpointIds.Add(breakpoint.Id);
        if (LatestBreakpointHit?.LogicalId == breakpoint.Id && IsExecutionStopped)
        {
            IsLatestBreakpointRemoved = true;
            DisassemblyStatus = $"断点 #{breakpoint.Id} 已取消；线程 {LatestBreakpointHit.Tid} 仍保持暂停，点击继续执行或单步后才会运行。";
        }
    }
    partial void OnShowAllRegistersChanged(bool value) => RefreshRegisterRows();
    partial void OnSelectedMemoryDisplayUnitChanged(MemoryDisplayUnitChoice value) => RefreshHexRows();
    partial void OnSmartRecognizePointersChanged(bool value) => RefreshHexRows();

    private void RefreshHexRows()
    {
        Replace(HexRows, Formatters.HexRows(
            MemoryResult,
            SelectedMemoryDisplayUnit.ByteCount,
            SmartRecognizePointers,
            Regions.ToArray()));
    }

    private IEnumerable<DisassemblyLine> DecorateDisassemblyLines(IEnumerable<DisassemblyLine> lines)
    {
        var executeBreakpoints = Breakpoints
            .Where(value => value.Type == BreakpointType.Execute)
            .Select(value => value.Address)
            .ToHashSet();
        var currentPc = LatestBreakpointHit?.Pc;
        return lines.Select(line => line with
        {
            HasBreakpoint = executeBreakpoints.Contains(line.AddressValue),
            IsCurrentInstruction = currentPc == line.AddressValue,
        });
    }

    private void RefreshDisassemblyDecorations()
    {
        if (DisassemblyLines.Count == 0) return;
        Replace(DisassemblyLines, DecorateDisassemblyLines(DisassemblyLines.ToArray()).ToArray());
    }

    private void RefreshRegisterRows()
    {
        if (LatestBreakpointHit is not { } hit)
        {
            RegisterRows.ReplaceAll([
                new RegisterValue("通用", "PC", "—", "等待断点事件"),
                new RegisterValue("通用", "SP", "—", "等待断点事件"),
                new RegisterValue("状态", "Target", "running", "等待硬件断点命中"),
            ]);
            return;
        }

        var rows = new List<RegisterValue>
        {
            new("通用", "PC", hit.PcText, "program counter"),
            new("通用", "SP", hit.SpText, "stack pointer"),
            new("状态", "Target",
                hit.IsExternalDebuggerHandoff ? "external" : IsExecutionStopped ? "stopped" : "running",
                hit.IsExternalDebuggerHandoff
                    ? "执行控制权已移交给外部调试器"
                    : IsExecutionStopped ? hit.StateText : "线程已恢复执行"),
        };

        if (hit.HasRegisterSnapshot)
            rows.AddRange(hit.GeneralRegisterRows);
        else
            rows.Add(new RegisterValue("通用", "X0-X30/PSTATE", "未捕获", "旧 bridge 或旧内核事件未提供寄存器快照"));

        rows.AddRange([
            new RegisterValue("事件", "BP", hit.AddressText, hit.TypeText),
            new RegisterValue("事件", "PID/TID", $"{hit.Pid}/{hit.Tid}", "命中线程"),
            new RegisterValue("事件", "SEQ", hit.Sequence.ToString(), hit.GapText),
        ]);

        if (ShowAllRegisters)
        {
            if (hit.ExtendedRegisterRows.Count != 0)
                rows.AddRange(hit.ExtendedRegisterRows);
            else
                rows.AddRange([
                    new RegisterValue("浮点", "V0-V31/FPSR/FPCR", "未捕获", "需要安全保存 fpsimd 上下文"),
                    new RegisterValue("系统", "EL0/线程系统寄存器", "未捕获", "需要新增内核 ioctl/事件字段"),
                ]);
        }
        RegisterRows.ReplaceAll(rows);
    }

    private void RestartFilterDebounce(ref CancellationTokenSource? source, Action filter)
    {
        source?.Cancel();
        source?.Dispose();
        source = new CancellationTokenSource();
        _ = ApplyFilterDebouncedAsync(source.Token, filter);
    }

    private void ApplyProcessFilter()
    {
        var query = ProcessSearch.Trim();
        Replace(FilteredProcesses, Processes.Where(process => query.Length == 0 ||
            $"{process.Name} {process.CommandLine} {process.Pid} {process.Uid}".Contains(query, StringComparison.OrdinalIgnoreCase)));
        OnPropertyChanged(nameof(ProcessCountText));
    }

    private void ApplyRegionFilter()
    {
        var query = RegionSearch.Trim();
        Replace(FilteredRegions, Regions.Where(region => query.Length == 0 ||
            region.MapsLine.Contains(query, StringComparison.OrdinalIgnoreCase) ||
            region.StartText.Contains(query, StringComparison.OrdinalIgnoreCase) ||
            region.EndText.Contains(query, StringComparison.OrdinalIgnoreCase)));
        OnPropertyChanged(nameof(FilteredRegionCountText));
    }

    private void RefreshMetadataRows()
    {
        if (Metadata is null)
        {
            MetadataRows.Clear();
            return;
        }
        MetadataRows.ReplaceAll([
            new("PGD Physical", Formatters.Hex(Metadata.PgdPhysical)),
            new("MM Cookie / TGID", $"{Metadata.MmCookie} / {Metadata.Tgid}"),
            new("主 ELF 代码（可继承）", $"{Formatters.Hex(Metadata.StartCode)} – {Formatters.Hex(Metadata.EndCode)}"),
            new("主 ELF 数据（可继承）", $"{Formatters.Hex(Metadata.StartData)} – {Formatters.Hex(Metadata.EndData)}"),
            new("Program break（非 ART 堆）", $"{Formatters.Hex(Metadata.StartBrk)} – {Formatters.Hex(Metadata.Brk)}"),
            new("初始栈地址（非当前 SP）", Formatters.Hex(Metadata.StartStack)),
            new("UID / PID", $"{Metadata.Uid} / {Metadata.Pid}"),
            new("Task state", Metadata.State),
        ]);
    }

    private async Task RunAsync(string status, Func<Task> operation)
    {
        if (!await _operationGate.WaitAsync(0)) return;
        ErrorMessage = null;
        BusyText = status;
        OnPropertyChanged(nameof(IsBusy));
        try { await operation(); }
        catch (Exception error) { ErrorMessage = Unwrap(error).Message; }
        finally
        {
            BusyText = null;
            OnPropertyChanged(nameof(IsBusy));
            _operationGate.Release();
        }
    }

    private void OnBreakpointHit(BreakpointHit hit)
    {
        ObserveBreakpointSequence(hit.Sequence);
        TaskCompletionSource<BreakpointHit>? traceWaiter = null;
        lock (_traceHitLock)
        {
            if (_traceHitWaiter is not null && hit.IsStopped &&
                hit.Tid == _traceExpectedTid &&
                hit.LogicalId == _traceExpectedLogicalId &&
                (_traceExpectedAddress is null || hit.Pc == _traceExpectedAddress))
            {
                traceWaiter = _traceHitWaiter;
            }
            else if (IsTraceRunning && hit.IsStopped && hit.Tid == _traceTargetTid)
            {
                _tracePendingHits[(hit.LogicalId, hit.Tid)] = hit;
                traceWaiter = _traceHitWaiter;
                if (traceWaiter is not null)
                    traceWaiter.TrySetException(new InvalidOperationException(
                        $"Trace 期间命中非预期断点 {hit.LogicalId} @ 0x{hit.Pc:x}"));
            }
        }
        if (traceWaiter is not null)
        {
            traceWaiter.TrySetResult(hit);
            return;
        }
        // Auto-complete injection if this hit is from our injected breakpoint.
        _ = CompleteInjectionIfPendingAsync(hit.LogicalId);
        if (hit.IsExternalDebuggerHandoff)
        {
            Dispatcher.UIThread.Post(() => SetStartupEventStatus(
                hit.Sequence,
                $"规则 #{hit.LogicalId} 已将 PID {hit.Pid} / TID {hit.Tid} 的执行控制权移交给外部调试器"));
            EnqueueBreakpointHit(hit);
            return;
        }
        if (hit.IsEarlyStop && hit.IsStopped && !hit.IsAutoResumed)
        {
            Dispatcher.UIThread.Post(() => _ = HandleEarlyStopAsync(hit));
            return;
        }
        EnqueueBreakpointHit(hit);
    }

    private void EnqueueBreakpointHit(BreakpointHit hit)
    {
        _pendingHits.Enqueue(hit);
        Interlocked.Increment(ref _pendingHitCount);
        while (Volatile.Read(ref _pendingHitCount) > MaximumPendingBreakpointHits &&
               _pendingHits.TryDequeue(out _))
        {
            Interlocked.Decrement(ref _pendingHitCount);
            Interlocked.Increment(ref _droppedHitCount);
        }
        ScheduleHitDrain();
    }

    private async Task HandleEarlyStopAsync(BreakpointHit hit)
    {
        var key = (hit.LogicalId, hit.Tid);
        if (!_handledEarlyStops.Add(key) ||
            Metadata is not null && Metadata.Pid == hit.Pid &&
            (hit.ProcessStartTimeTicks == 0 || Metadata.StartTimeTicks == hit.ProcessStartTimeTicks))
        {
            EnqueueBreakpointHit(hit);
            return;
        }

        await _operationGate.WaitAsync();
        ErrorMessage = null;
        BusyText = $"启动监听已命中，正在附加 PID {hit.Pid}";
        OnPropertyChanged(nameof(IsBusy));
        try
        {
            _queuedProcess = null;
            var allProcesses = await RequireSession().ListProcessesAsync(false);
            var target = allProcesses.FirstOrDefault(process =>
                process.Pid == hit.Pid &&
                (hit.ProcessStartTimeTicks == 0 || process.StartTimeTicks == hit.ProcessStartTimeTicks));
            if (target is null)
                throw new InvalidOperationException($"启动监听命中了 PID {hit.Pid}，但无法读取其 /proc 身份；线程仍保持暂停，请重新连接后继续或断开会话以释放");

            await OpenProcessCoreAsync(target, hit.Pid);
            OpenWorkspaceTab(BreakpointsTab);
            SidebarSection = "launch";
            IsSidebarVisible = true;
            await RefreshStartupRulesCoreAsync(updateStatus: false);
            SetStartupEventStatus(
                hit.Sequence,
                $"规则 #{hit.LogicalId} 已命中：{hit.StopReasonText} · PID {hit.Pid} / TID {hit.Tid}");
            EnqueueBreakpointHit(hit);
        }
        catch (Exception error)
        {
            ErrorMessage = Unwrap(error).Message;
            EnqueueBreakpointHit(hit);
        }
        finally
        {
            BusyText = null;
            OnPropertyChanged(nameof(IsBusy));
            _operationGate.Release();
        }
    }

    private void OnConnectionLost(string reason) => Dispatcher.UIThread.Post(() =>
    {
        ResolveConfirmation(false);
        ClearDeviceContext();
        ErrorMessage = $"设备连接已断开：{reason}";
    });

    private void OnTargetProcessLost(ProcessMetadata process, string reason) => Dispatcher.UIThread.Post(() =>
    {
        if (Metadata is not { } current || current.Pid != process.Pid || current.StartTimeTicks != process.StartTimeTicks) return;
        ResolveConfirmation(false);
        _queuedProcess = null;
        foreach (var item in Processes.Where(value => value.Pid == process.Pid && value.StartTimeTicks == process.StartTimeTicks).ToArray())
            Processes.Remove(item);
        foreach (var item in FilteredProcesses.Where(value => value.Pid == process.Pid && value.StartTimeTicks == process.StartTimeTicks).ToArray())
            FilteredProcesses.Remove(item);
        ClearProcessContext();
        ErrorMessage = $"目标进程 {process.Name}（PID {process.Pid}）已结束：{reason}";
        BusyText = null;
        OnPropertyChanged(nameof(IsBusy));
        OnPropertyChanged(nameof(FooterStatus));
        NotifyCounts();
    });

    private void OnWatchExpired(uint logicalId) => Dispatcher.UIThread.Post(() =>
    {
        var rule = StartupRules.FirstOrDefault(value => value.Id == logicalId);
        if (rule is not null) StartupRules.Remove(rule);
        StartupWatchStatus = $"规则 #{logicalId} 在等待期内未命中，已自动取消";
    });

    private void ClearProcessContext(int? preserveBreakpointPid = null)
    {
        _traceCts?.Cancel();
        CancelTraceHitWaiter();
        var preservedLatest = preserveBreakpointPid is int pid && LatestBreakpointHit?.Pid == pid
            ? LatestBreakpointHit
            : null;
        var preservedHits = preserveBreakpointPid is int hitPid
            ? Hits.Where(value => value.Pid == hitPid).ToArray()
            : [];
        var preservedPendingHits = new List<BreakpointHit>();
        while (_pendingHits.TryDequeue(out var pending))
            if (preserveBreakpointPid is int pendingPid && pending.Pid == pendingPid)
                preservedPendingHits.Add(pending);
        foreach (var pending in preservedPendingHits) _pendingHits.Enqueue(pending);
        Volatile.Write(ref _pendingHitCount, preservedPendingHits.Count);

        Metadata = null;
        Threads.Clear();
        Regions.Clear();
        FilteredRegions.Clear();
        Breakpoints.Clear();
        Hits.ReplaceAll(preservedHits);
        HexRows.Clear();
        DisassemblyLines.Clear();
        RegisterRows.Clear();
        MemorySearchResults.Clear();
        MetadataRows.Clear();
        AddressInfo = null;
        MemoryResult = null;
        LatestBreakpointHit = preservedLatest;
        IsLatestBreakpointRemoved = false;
        _removedBreakpointIds.Clear();
        IsExecutionStopped = preservedLatest?.IsStopped == true;
        MemoryOffset = "0";
        DisassemblyOffset = "0";
        DisassemblyStatus = "Capstone ARM64 · little endian";
        MemorySearchStatus = "等待首次扫描";
        _memorySearchCts?.Cancel();
        RegionSearch = "";
        while (_pendingHits.TryDequeue(out _)) { }
        NotifyProcessDetails();
        OnPropertyChanged(nameof(FilteredRegionCountText));
        OnPropertyChanged(nameof(BytesReadText));
        OnPropertyChanged(nameof(EffectiveMemoryAddressText));
        NotifyAddressSpaceText();
        OnPropertyChanged(nameof(MemorySearchFoundText));
    }

    private void ClearDeviceContext()
    {
        Interlocked.Exchange(ref _highestObservedBreakpointSequence, 0);
        _startupStatusEventSequence = 0;
        Connection = null;
        _queuedProcess = null;
        _handledEarlyStops.Clear();
        StartupRules.Clear();
        StartupWatchStatus = "尚未设置启动监听规则";
        Processes.Clear();
        FilteredProcesses.Clear();
        ClearProcessContext();
        OnPropertyChanged(nameof(FooterStatus));
        NotifyCounts();
    }

    private DebugSession RequireSession() => _session ?? throw new InvalidOperationException("ADB 尚未初始化");

    private async Task CopyToClipboardAsync(string? text)
    {
        if (string.IsNullOrEmpty(text)) return;
        try
        {
            var lifetime = Application.Current?.ApplicationLifetime as IClassicDesktopStyleApplicationLifetime;
            var clipboard = lifetime?.MainWindow?.Clipboard;
            if (clipboard is null) throw new InvalidOperationException("Clipboard is unavailable");
            await clipboard.SetTextAsync(text);
        }
        catch (Exception error) { ErrorMessage = Unwrap(error).Message; }
    }

    private ulong ResolveMemoryAddress()
    {
        return ResolveAddressWithOffset(MemoryAddress, MemoryOffset);
    }

    private ulong ResolveDisassemblyAddress()
    {
        return ResolveAddressWithOffset(DisassemblyAddress, DisassemblyOffset);
    }

    private ulong ResolveAddressWithOffset(string addressText, string offsetText)
    {
        var address = ParseAddress(addressText);
        var offset = ParseOffset(offsetText);
        if (offset >= 0)
        {
            var positive = checked((ulong)offset);
            return address <= ulong.MaxValue - positive
                ? address + positive
                : throw new OverflowException("地址 + 偏移 超出 64-bit 地址空间");
        }
        var negative = checked((ulong)-offset);
        return address >= negative
            ? address - negative
            : throw new OverflowException("地址 + 偏移 小于 0");
    }

    private bool TryResolveMemoryAddress(out ulong address)
    {
        try
        {
            address = ResolveMemoryAddress();
            return true;
        }
        catch
        {
            address = 0;
            return false;
        }
    }

    private bool TryResolveDisassemblyAddress(out ulong address)
    {
        try
        {
            address = ResolveDisassemblyAddress();
            return true;
        }
        catch
        {
            address = 0;
            return false;
        }
    }

    private string DescribeAddressSpace(ulong address, int requestedLength)
    {
        if (Metadata is null) return "当前地址空间：尚未打开进程";
        if (Regions.Count == 0) return $"当前地址空间：{Formatters.Hex(address)} · maps 尚未加载";

        var region = FindRegionForAddress(address);
        if (region is null)
            return $"当前地址空间：{Formatters.Hex(address)} · 未命中当前 maps，可能未映射或 maps 已变化";

        var offset = address - region.Start;
        var rangeSuffix = RequestedRangeCrossesRegion(address, requestedLength, region)
            ? " · 当前读取范围会跨出该 maps 区域"
            : "";
        return $"当前地址空间：{region.MapsLine} · 位置 +0x{offset:x}{rangeSuffix}";
    }

    private MemoryRegion? FindRegionForAddress(ulong address)
        => Regions.FirstOrDefault(region => address >= region.Start && address < region.End);

    private static bool RequestedRangeCrossesRegion(ulong address, int requestedLength, MemoryRegion region)
    {
        if (requestedLength <= 0) return false;
        var length = (ulong)requestedLength;
        var endExclusive = address > ulong.MaxValue - length ? ulong.MaxValue : address + length;
        return endExclusive > region.End;
    }

    private void NotifyAddressSpaceText()
    {
        OnPropertyChanged(nameof(MemoryAddressSpaceText));
        OnPropertyChanged(nameof(DisassemblyAddressSpaceText));
    }

    private static ulong ParseAddress(string value)
    {
        var text = value.Trim();
        if (text.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            return ulong.TryParse(text[2..], System.Globalization.NumberStyles.HexNumber, null, out var hex)
                ? hex
                : throw new FormatException("地址必须是十六进制或十进制");
        return ulong.TryParse(text, out var number)
            ? number
            : throw new FormatException("地址必须是十六进制或十进制");
    }

    private static bool TryParseRegisterAddress(RegisterValue? register, out ulong address)
    {
        address = 0;
        if (register is null) return false;
        var text = register.Value.Trim();
        return text.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
            ? text.Length > 2 && ulong.TryParse(
                text[2..], System.Globalization.NumberStyles.HexNumber, null, out address)
            : ulong.TryParse(text, out address);
    }

    private static bool TryParseAddress(string value, out ulong address)
    {
        try
        {
            address = ParseAddress(value);
            return true;
        }
        catch
        {
            address = 0;
            return false;
        }
    }

    private static long ParseOffset(string value)
    {
        var text = value.Trim();
        if (text.Length == 0) return 0;
        var negative = text[0] == '-';
        if (negative || text[0] == '+') text = text[1..].TrimStart();
        if (text.Length == 0) throw new FormatException("偏移必须是数字");
        var style = System.Globalization.NumberStyles.Integer;
        if (text.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            text = text[2..];
            style = System.Globalization.NumberStyles.HexNumber;
        }
        if (!ulong.TryParse(text, style, null, out var magnitude) || magnitude > long.MaxValue)
            throw new FormatException("偏移必须是有效的 64-bit 数值");
        return negative ? -(long)magnitude : (long)magnitude;
    }

    private static Exception Unwrap(Exception error) => error is AggregateException { InnerExceptions.Count: 1 } aggregate
        ? Unwrap(aggregate.InnerExceptions[0])
        : error;

    private static async Task ApplyFilterDebouncedAsync(CancellationToken cancellationToken, Action filter)
    {
        try
        {
            await Task.Delay(180, cancellationToken).ConfigureAwait(false);
            await Dispatcher.UIThread.InvokeAsync(filter);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { }
    }

    private void ScheduleHitDrain()
    {
        if (Interlocked.CompareExchange(ref _hitDrainScheduled, 1, 0) != 0) return;
        _ = DrainHitsAsync();
    }

    private async Task DrainHitsAsync()
    {
        try
        {
            await Task.Delay(75).ConfigureAwait(false);
            await Dispatcher.UIThread.InvokeAsync(() =>
            {
                var batch = new List<BreakpointHit>();
                while (batch.Count < MaximumHitBatch && _pendingHits.TryDequeue(out var hit))
                {
                    Interlocked.Decrement(ref _pendingHitCount);
                    batch.Add(hit);
                }
                if (batch.Count != 0)
                {
                    var ordered = batch.OrderByDescending(value => value.Sequence).ToArray();
                    Hits.PrependRange(ordered, 250);
                    var newest = ordered[0];
                    /*
                     * Early-stop handling opens the process asynchronously.  Its original
                     * STOPPED event can therefore be enqueued after a later handoff event.
                     * Never let that older event reclaim execution ownership in the UI.
                     */
                    if (newest.Sequence >= HighestObservedBreakpointSequence)
                    {
                        LatestBreakpointHit = newest;
                        IsLatestBreakpointRemoved = _removedBreakpointIds.Contains(newest.LogicalId);
                        IsExecutionStopped = newest.IsStopped;
                        DisassemblyStatus = $"{newest.StateText} · {newest.TypeText} · PC {newest.PcText} · TID {newest.Tid}";
                        if (newest.IsSingleStep && newest.IsStopped)
                        {
                            DisassemblyAddress = newest.PcText;
                            DisassemblyOffset = "0";
                            _ = DisassembleAsync();
                        }
                    }
                    var dropped = Interlocked.Exchange(ref _droppedHitCount, 0);
                    if (dropped != 0)
                        DisassemblyStatus += $" · 已丢弃 {dropped} 条过载事件";
                }
            });
        }
        finally
        {
            Interlocked.Exchange(ref _hitDrainScheduled, 0);
            if (!_pendingHits.IsEmpty) ScheduleHitDrain();
        }
    }

    private ulong HighestObservedBreakpointSequence =>
        unchecked((ulong)Math.Max(0, Volatile.Read(ref _highestObservedBreakpointSequence)));

    private void ObserveBreakpointSequence(ulong sequence)
    {
        var candidate = sequence > long.MaxValue ? long.MaxValue : (long)sequence;
        while (true)
        {
            var current = Volatile.Read(ref _highestObservedBreakpointSequence);
            if (candidate <= current) return;
            if (Interlocked.CompareExchange(
                    ref _highestObservedBreakpointSequence, candidate, current) == current)
                return;
        }
    }

    private void SetStartupEventStatus(ulong sequence, string status)
    {
        if (sequence < _startupStatusEventSequence) return;
        _startupStatusEventSequence = sequence;
        StartupWatchStatus = status;
    }

    private static async Task<(T? Value, Exception? Error)> CaptureAsync<T>(Task<T> task) where T : class
    {
        try { return (await task, null); }
        catch (Exception error) { return (null, Unwrap(error)); }
    }

    private static void Replace<T>(BulkObservableCollection<T> target, IEnumerable<T> values) => target.ReplaceAll(values);

    private void NotifyCounts()
    {
        OnPropertyChanged(nameof(DeviceCountText));
        OnPropertyChanged(nameof(ProcessCountText));
    }

    private void NotifyProcessDetails()
    {
        OnPropertyChanged(nameof(HasProcess));
        OnPropertyChanged(nameof(HasNoProcess));
        OnPropertyChanged(nameof(ThreadCountText));
        OnPropertyChanged(nameof(RegionCountText));
        OnPropertyChanged(nameof(FilteredRegionCountText));
        OnPropertyChanged(nameof(RssText));
        OnPropertyChanged(nameof(ExecutableText));
        OnPropertyChanged(nameof(SecurityContextText));
        OnPropertyChanged(nameof(CommandLineText));
        OnPropertyChanged(nameof(BreakpointCapacityText));
    }

    public async ValueTask DisposeAsync()
    {
        ResolveConfirmation(false);
        _processSearchDebounce?.Cancel();
        _processSearchDebounce?.Dispose();
        _regionSearchDebounce?.Cancel();
        _regionSearchDebounce?.Dispose();
        _memorySearchCts?.Cancel();
        _memorySearchCts?.Dispose();
        _traceCts?.Cancel();
        CancelTraceHitWaiter();
        if (_session is not null)
        {
            _session.BreakpointHit -= OnBreakpointHit;
            _session.WatchExpired -= OnWatchExpired;
            _session.ConnectionLost -= OnConnectionLost;
            _session.TargetProcessLost -= OnTargetProcessLost;
            await _session.DisposeAsync();
            _session = null;
        }
        _operationGate.Dispose();
    }
}

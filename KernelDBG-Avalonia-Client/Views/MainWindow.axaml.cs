using Avalonia;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Input;
using Avalonia.Platform.Storage;
using Avalonia.Threading;
using KernelDBG.Avalonia.Client.Models;
using KernelDBG.Avalonia.Client.ViewModels;
using System.ComponentModel;

namespace KernelDBG.Avalonia.Client.Views;

public partial class MainWindow : Window
{
    private enum MemoryColumnResizeMode { None, AddressValue, ValueAscii }

    private bool _initialized;
    private bool _closing;
    private double _expandedSidebarWidth = 330;
    private MemoryColumnResizeMode _memoryColumnResizeMode;
    private Point _lastMemoryColumnPointer;

    public MainWindow()
    {
        InitializeComponent();
        Loaded += OnLoaded;
        Closing += OnClosing;
    }

    private async void OnLoaded(object? sender, RoutedEventArgs eventArgs)
    {
        if (_initialized || DataContext is not MainViewModel viewModel) return;
        _initialized = true;
        viewModel.PropertyChanged += OnViewModelPropertyChanged;
        viewModel.TraceElfPathRequested += SelectTraceElfAsync;
        viewModel.TraceOutputPathRequested += SelectTraceOutputAsync;
        UpdateSidebarColumns(viewModel.IsSidebarVisible);
        await viewModel.InitializeAsync();
    }

    private async Task<string?> SelectTraceElfAsync()
    {
        var files = await StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = "选择目标进程对应的 AArch64 ELF",
            AllowMultiple = false,
            FileTypeFilter =
            [
                new FilePickerFileType("ELF 文件") { Patterns = ["*.so", "*.elf", "*.bin"] },
                FilePickerFileTypes.All,
            ],
        });
        return files.Count == 0 ? null : files[0].TryGetLocalPath();
    }

    private async Task<string?> SelectTraceOutputAsync()
    {
        var file = await StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
        {
            Title = "保存 Trace 日志",
            SuggestedFileName = "test_trace.log",
            DefaultExtension = "log",
            FileTypeChoices = [new FilePickerFileType("Trace 日志") { Patterns = ["*.log"] }],
        });
        return file?.TryGetLocalPath();
    }

    protected override void OnKeyDown(KeyEventArgs eventArgs)
    {
        if (eventArgs.Key == Key.Escape && DataContext is MainViewModel { IsConfirmationVisible: true } viewModel)
        {
            viewModel.CancelSwitchCommand.Execute(null);
            eventArgs.Handled = true;
            return;
        }
        base.OnKeyDown(eventArgs);
    }

    private void OnViewModelPropertyChanged(object? sender, PropertyChangedEventArgs eventArgs)
    {
        if (sender is not MainViewModel viewModel) return;
        if (eventArgs.PropertyName == nameof(MainViewModel.IsSidebarVisible))
            UpdateSidebarColumns(viewModel.IsSidebarVisible);
        else if (eventArgs.PropertyName == nameof(MainViewModel.IsConfirmationVisible) && viewModel.IsConfirmationVisible)
            Dispatcher.UIThread.Post(() => CancelConfirmationButton.Focus());
    }

    private void UpdateSidebarColumns(bool visible)
    {
        if (WorkbenchDock.ColumnDefinitions.Count < 3) return;

        var sidebarColumn = WorkbenchDock.ColumnDefinitions[0];
        var splitterColumn = WorkbenchDock.ColumnDefinitions[1];

        if (!visible)
        {
            if (sidebarColumn.ActualWidth > 0)
                _expandedSidebarWidth = Math.Clamp(sidebarColumn.ActualWidth, 230, 620);
            sidebarColumn.Width = new GridLength(0);
            splitterColumn.Width = new GridLength(0);
            return;
        }
        sidebarColumn.Width = new GridLength(_expandedSidebarWidth);
        splitterColumn.Width = new GridLength(7);
    }

    private void CopyHexAddress_OnClick(object? sender, RoutedEventArgs eventArgs)
    {
        if (DataContext is MainViewModel viewModel && sender is MenuItem { DataContext: HexRow row })
            viewModel.CopyHexAddressCommand.Execute(row);
    }

    private void CopyHexBytes_OnClick(object? sender, RoutedEventArgs eventArgs)
    {
        if (DataContext is MainViewModel viewModel && sender is MenuItem { DataContext: HexRow row })
            viewModel.CopyHexBytesCommand.Execute(row);
    }

    private void CopyHexAscii_OnClick(object? sender, RoutedEventArgs eventArgs)
    {
        if (DataContext is MainViewModel viewModel && sender is MenuItem { DataContext: HexRow row })
            viewModel.CopyHexAsciiCommand.Execute(row);
    }

    private void DisassembleHexRow_OnClick(object? sender, RoutedEventArgs eventArgs)
    {
        if (DataContext is MainViewModel viewModel && sender is MenuItem { DataContext: HexRow row })
            viewModel.DisassembleHexRowCommand.Execute(row);
    }

    private void CopyMemoryCellAddress_OnClick(object? sender, RoutedEventArgs eventArgs)
    {
        if (DataContext is MainViewModel viewModel && sender is MenuItem { DataContext: MemoryCell cell })
            viewModel.CopyMemoryCellAddressCommand.Execute(cell);
    }

    private void CopyMemoryCellValue_OnClick(object? sender, RoutedEventArgs eventArgs)
    {
        if (DataContext is MainViewModel viewModel && sender is MenuItem { DataContext: MemoryCell cell })
            viewModel.CopyMemoryCellValueCommand.Execute(cell);
    }

    private void CopyMemoryCellBytes_OnClick(object? sender, RoutedEventArgs eventArgs)
    {
        if (DataContext is MainViewModel viewModel && sender is MenuItem { DataContext: MemoryCell cell })
            viewModel.CopyMemoryCellBytesCommand.Execute(cell);
    }

    private void JumpMemoryCellPointer_OnClick(object? sender, RoutedEventArgs eventArgs)
    {
        if (DataContext is MainViewModel viewModel && sender is MenuItem { DataContext: MemoryCell cell })
            viewModel.JumpMemoryCellPointerCommand.Execute(cell);
    }

    private void DisassembleMemoryCell_OnClick(object? sender, RoutedEventArgs eventArgs)
    {
        if (DataContext is MainViewModel viewModel && sender is MenuItem { DataContext: MemoryCell cell })
            viewModel.DisassembleMemoryCellCommand.Execute(cell);
    }

    private void CopyDisassemblyInstruction_OnClick(object? sender, RoutedEventArgs eventArgs)
    {
        if (DataContext is MainViewModel viewModel && sender is MenuItem { DataContext: DisassemblyLine line })
            viewModel.CopyDisassemblyInstructionCommand.Execute(line);
    }

    private void CopyDisassemblyOperand_OnClick(object? sender, RoutedEventArgs eventArgs)
    {
        if (DataContext is MainViewModel viewModel && sender is MenuItem { DataContext: DisassemblyLine line })
            viewModel.CopyDisassemblyOperandCommand.Execute(line);
    }

    private void CopyDisassemblyAddress_OnClick(object? sender, RoutedEventArgs eventArgs)
    {
        if (DataContext is MainViewModel viewModel && sender is MenuItem { DataContext: DisassemblyLine line })
            viewModel.CopyDisassemblyAddressCommand.Execute(line);
    }

    private void CopyDisassemblyBytes_OnClick(object? sender, RoutedEventArgs eventArgs)
    {
        if (DataContext is MainViewModel viewModel && sender is MenuItem { DataContext: DisassemblyLine line })
            viewModel.CopyDisassemblyBytesCommand.Execute(line);
    }

    private void CopyRegisterValue_OnClick(object? sender, RoutedEventArgs eventArgs)
    {
        if (DataContext is MainViewModel viewModel && sender is MenuItem { DataContext: RegisterValue register })
            viewModel.CopyRegisterValueCommand.Execute(register);
    }

    private void ViewRegisterMemory_OnClick(object? sender, RoutedEventArgs eventArgs)
    {
        if (DataContext is MainViewModel viewModel && sender is MenuItem { DataContext: RegisterValue register })
            viewModel.ViewRegisterMemoryCommand.Execute(register);
    }

    private void JumpRegisterDisassembly_OnClick(object? sender, RoutedEventArgs eventArgs)
    {
        if (DataContext is MainViewModel viewModel && sender is MenuItem { DataContext: RegisterValue register })
            viewModel.JumpRegisterDisassemblyCommand.Execute(register);
    }

    private void MemoryAddressValueSplitter_OnPointerPressed(object? sender, PointerPressedEventArgs eventArgs)
        => BeginMemoryColumnResize(sender, eventArgs, MemoryColumnResizeMode.AddressValue);

    private void MemoryValueAsciiSplitter_OnPointerPressed(object? sender, PointerPressedEventArgs eventArgs)
        => BeginMemoryColumnResize(sender, eventArgs, MemoryColumnResizeMode.ValueAscii);

    private void BeginMemoryColumnResize(object? sender, PointerPressedEventArgs eventArgs, MemoryColumnResizeMode mode)
    {
        if (sender is not Control control) return;
        _memoryColumnResizeMode = mode;
        _lastMemoryColumnPointer = eventArgs.GetPosition(this);
        eventArgs.Pointer.Capture(control);
        eventArgs.Handled = true;
    }

    private void MemoryColumnSplitter_OnPointerMoved(object? sender, PointerEventArgs eventArgs)
    {
        if (_memoryColumnResizeMode == MemoryColumnResizeMode.None || DataContext is not MainViewModel viewModel) return;

        var position = eventArgs.GetPosition(this);
        var delta = position.X - _lastMemoryColumnPointer.X;
        _lastMemoryColumnPointer = position;

        if (_memoryColumnResizeMode == MemoryColumnResizeMode.AddressValue)
        {
            ApplyPairedColumnResize(
                viewModel.MemoryAddressColumnWidth,
                viewModel.MemoryValueColumnWidth,
                delta,
                minimumLeft: 170,
                minimumRight: 240,
                maximumLeft: 520,
                (left, right) =>
                {
                    viewModel.MemoryAddressColumnWidth = left;
                    viewModel.MemoryValueColumnWidth = right;
                });
        }
        else if (_memoryColumnResizeMode == MemoryColumnResizeMode.ValueAscii)
        {
            ApplyPairedColumnResize(
                viewModel.MemoryValueColumnWidth,
                viewModel.MemoryAsciiColumnWidth,
                delta,
                minimumLeft: 240,
                minimumRight: 90,
                maximumLeft: 1600,
                (left, right) =>
                {
                    viewModel.MemoryValueColumnWidth = left;
                    viewModel.MemoryAsciiColumnWidth = right;
                });
        }

        eventArgs.Handled = true;
    }

    private static void ApplyPairedColumnResize(
        double left,
        double right,
        double delta,
        double minimumLeft,
        double minimumRight,
        double maximumLeft,
        Action<double, double> apply)
    {
        var total = left + right;
        var nextLeft = Math.Clamp(left + delta, minimumLeft, Math.Min(maximumLeft, total - minimumRight));
        var nextRight = Math.Max(minimumRight, total - nextLeft);
        apply(nextLeft, nextRight);
    }

    private void MemoryColumnSplitter_OnPointerReleased(object? sender, PointerReleasedEventArgs eventArgs)
    {
        _memoryColumnResizeMode = MemoryColumnResizeMode.None;
        eventArgs.Pointer.Capture(null);
        eventArgs.Handled = true;
    }

    private async void OnClosing(object? sender, WindowClosingEventArgs eventArgs)
    {
        if (_closing || DataContext is not MainViewModel viewModel) return;
        eventArgs.Cancel = true;
        _closing = true;
        viewModel.PropertyChanged -= OnViewModelPropertyChanged;
        viewModel.TraceElfPathRequested -= SelectTraceElfAsync;
        viewModel.TraceOutputPathRequested -= SelectTraceOutputAsync;
        await viewModel.DisposeAsync();
        Dispatcher.UIThread.Post(Close);
    }
}

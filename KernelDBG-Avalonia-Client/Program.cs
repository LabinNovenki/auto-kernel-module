using Avalonia;
using System;
using System.IO;
using System.Runtime.InteropServices;

namespace KernelDBG.Avalonia.Client;

sealed class Program
{
    const uint MbIconError = 0x00000010;

    // Initialization code. Don't use any Avalonia, third-party APIs or any
    // SynchronizationContext-reliant code before AppMain is called: things aren't initialized
    // yet and stuff might break.
    [STAThread]
    public static int Main(string[] args)
    {
        try
        {
            using var instance = new System.Threading.Mutex(true, "KernelDBG.Avalonia.Client.SingleInstance", out var acquired);
            if (!acquired)
            {
                ShowError("KernelDBG 桌面客户端已经在运行。请检查任务栏或任务管理器中的现有窗口。", "KernelDBG");
                return 2;
            }

            BuildAvaloniaApp().StartWithClassicDesktopLifetime(args);
            return 0;
        }
        catch (Exception error)
        {
            var logPath = WriteStartupLog(error);
            ShowError($"KernelDBG 桌面客户端启动失败。\n\n{error.Message}\n\n详细日志：{logPath}", "KernelDBG 启动失败");
            return 1;
        }
    }

    static string WriteStartupLog(Exception error)
    {
        var directory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "KernelDBG");
        Directory.CreateDirectory(directory);
        var path = Path.Combine(directory, "startup.log");
        File.AppendAllText(path, $"[{DateTimeOffset.Now:O}] {error}\n\n");
        return path;
    }

    static void ShowError(string message, string title)
    {
        if (OperatingSystem.IsWindows()) MessageBox(IntPtr.Zero, message, title, MbIconError);
    }

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern int MessageBox(IntPtr window, string text, string caption, uint type);

    // Avalonia configuration, don't remove; also used by visual designer.
    public static AppBuilder BuildAvaloniaApp()
        => AppBuilder.Configure<App>()
            .UsePlatformDetect()
            .WithInterFont()
            .LogToTrace();
}

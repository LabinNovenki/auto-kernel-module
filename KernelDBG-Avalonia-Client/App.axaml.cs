using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using KernelDBG.Avalonia.Client.ViewModels;
using KernelDBG.Avalonia.Client.Views;

namespace KernelDBG.Avalonia.Client;

public partial class App : Application
{
    public override void Initialize()
    {
        AvaloniaXamlLoader.Load(this);
#if DEBUG
        this.AttachDeveloperTools();
#endif
    }

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            var viewModel = new MainViewModel();
            desktop.MainWindow = new MainWindow { DataContext = viewModel };
        }

        base.OnFrameworkInitializationCompleted();
    }

    public static void ApplyFontScale(int percent)
    {
        if (Current is null || percent is < 85 or > 200) return;
        var scale = percent / 100d;
        Current.Resources["FontXs"] = 10d * scale;
        Current.Resources["FontSm"] = 12d * scale;
        Current.Resources["FontBase"] = 14d * scale;
        Current.Resources["FontLg"] = 17d * scale;
        Current.Resources["FontXl"] = 22d * scale;
        Current.Resources["FontTitle"] = 28d * scale;
    }
}

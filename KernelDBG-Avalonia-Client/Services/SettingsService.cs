using System.Text.Json;

namespace KernelDBG.Avalonia.Client.Services;

internal sealed class SettingsService
{
    private sealed record SettingsData(int FontScale = 100);
    private readonly string _path = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
        "KernelDBG Avalonia Client", "settings.json");

    public int LoadFontScale()
    {
        try
        {
            var value = JsonSerializer.Deserialize<SettingsData>(File.ReadAllText(_path))?.FontScale ?? 100;
            return value is >= 85 and <= 200 ? (int)Math.Round(value / 5d) * 5 : 100;
        }
        catch { return 100; }
    }

    public void SaveFontScale(int value)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
            var temporary = _path + ".tmp";
            File.WriteAllText(temporary, JsonSerializer.Serialize(new SettingsData(value), new JsonSerializerOptions { WriteIndented = true }));
            File.Move(temporary, _path, true);
        }
        catch { }
    }
}

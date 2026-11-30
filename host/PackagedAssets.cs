namespace KernelDBG.Cli;

internal static class PackagedAssets
{
    public static Stream? Open(string name) => typeof(PackagedAssets).Assembly.GetManifestResourceStream(name);

    public static TemporaryAsset? Extract(string name, bool executable = false)
    {
        using var resource = Open(name);
        if (resource is null) return null;
        var directory = Directory.CreateTempSubdirectory("akdbg-asset-");
        var path = Path.Combine(directory.FullName, name);
        try
        {
            using (var output = File.Create(path)) resource.CopyTo(output);
            if (executable && OperatingSystem.IsMacOS())
                File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserExecute);
            return new TemporaryAsset(directory, path);
        }
        catch
        {
            directory.Delete(recursive: true);
            throw;
        }
    }

    public static string Read(string name)
    {
        using var resource = Open(name) ?? throw new FileNotFoundException($"Packaged asset {name} is missing.");
        using var reader = new StreamReader(resource);
        return reader.ReadToEnd();
    }
}

internal sealed record TemporaryAsset(DirectoryInfo Directory, string Path) : IDisposable
{
    public void Dispose() => Directory.Delete(recursive: true);
}

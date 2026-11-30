using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace KernelDBG.Cli.Modules;

internal sealed record ModuleCatalog(int SchemaVersion, int KernelAbi, int WireVersion, KernelTarget[] Modules)
{
    private static readonly JsonSerializerOptions CatalogOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
    };

    public static ModuleCatalog Read(string? manifest = null)
    {
        var text = manifest is null ? PackagedAssets.Read("kernel-modules.json") : File.ReadAllText(manifest);
        var catalog = JsonSerializer.Deserialize<ModuleCatalog>(text, CatalogOptions)
            ?? throw new ArgumentException("Kernel catalog must be a JSON object.");
        if (catalog is not { SchemaVersion: 1, KernelAbi: 11, WireVersion: 11, Modules.Length: > 0 })
            throw new ArgumentException("Kernel catalog requires schema 1 / ABI 11 / Wire 11 and at least one target.");
        var ids = new HashSet<string>(StringComparer.Ordinal);
        var targets = new HashSet<(string Series, int Generation, string Architecture)>();
        foreach (var module in catalog.Modules)
        {
            if (!Regex.IsMatch(module.Id, @"^[A-Za-z0-9][A-Za-z0-9._-]*$") || !ids.Add(module.Id)
                || module.Architecture != "aarch64" || module.AndroidGeneration < 1
                || !Regex.IsMatch(module.KernelSeries, @"^\d+\.\d+$")
                || !targets.Add((module.KernelSeries, module.AndroidGeneration, module.Architecture)))
                throw new ArgumentException($"Invalid or duplicate kernel target {module.Id}.");
        }
        return catalog;
    }

    public static (string Series, int Generation) KernelIdentity(string release)
    {
        var series = Regex.Match(release, @"^\d+\.\d+(?=\.)").Value;
        int.TryParse(Regex.Match(release, @"(?:^|-)android(\d+)(?:-|$)").Groups[1].Value, out var generation);
        return (series, generation);
    }

    public object[] CheckContracts(string root)
    {
        byte[]? baseline = null;
        var modulePaths = new HashSet<string>(StringComparer.Ordinal);
        return Modules.Select(module =>
        {
            var project = SourcePath(root, module.ProjectDirectory);
            var output = SourcePath(root, module.ModuleFile);
            var headerPath = SourcePath(root, module.UapiHeader);
            if (!IsBelow(project, output) || !IsBelow(project, headerPath) || !modulePaths.Add(output))
                throw new ArgumentException($"Invalid or duplicate project output/header paths for {module.Id}.");
            var headerBytes = File.ReadAllBytes(headerPath);
            baseline ??= headerBytes;
            if (!baseline.AsSpan().SequenceEqual(headerBytes))
                throw new ArgumentException($"Kernel UAPI headers differ byte-for-byte: {module.Id}.");
            string header = System.Text.Encoding.UTF8.GetString(headerBytes);
            string ioctlSource = File.ReadAllText(Path.Combine(project, "src", "ioctl.c"));
            if (Regex.Match(header, @"(?m)^\s*#define\s+AKDBG_ABI_VERSION\s+(\d+)\b").Groups[1].Value != KernelAbi.ToString())
                throw new ArgumentException($"Kernel UAPI ABI mismatch: {module.Id}.");
            var ioctls = MatchSet(header, @"(?m)^\s*#define\s+(AKDBG_IOC_\w+)\s+_IO\w*\(");
            var cases = MatchSet(ioctlSource, @"\bcase\s+(AKDBG_IOC_\w+)\s*:");
            var features = MatchSet(header, @"(?m)^\s*#define\s+(AKDBG_FEATURE_\w+)\b");
            var advertised = MatchSet(ioctlSource, @"\b(AKDBG_FEATURE_\w+)\b");
            if (ioctls.Count == 0 || !ioctls.SetEquals(cases))
                throw new ArgumentException($"Incomplete ioctl contract for {module.Id}.");
            if (features.Count == 0 || !features.SetEquals(advertised))
                throw new ArgumentException($"Feature contract mismatch for {module.Id}.");
            return (object)new { module.Id, uapi_sha256 = Convert.ToHexStringLower(SHA256.HashData(headerBytes)),
                ioctl_count = ioctls.Count, feature_count = features.Count };
        }).ToArray();
    }

    public ModuleValidation CheckModule(string path, KernelTarget target)
    {
        var bytes = File.ReadAllBytes(path);
        var elf = new KernelModuleElf(bytes);
        var info = elf.ReadMetadata();
        var version = info.GetValueOrDefault("version");
        var name = info.GetValueOrDefault("name");
        var vermagic = info.GetValueOrDefault("vermagic") ?? "";
        if (version != $"{KernelAbi}.0" || name is null || !Regex.IsMatch(name, @"^[A-Za-z0-9_][A-Za-z0-9._-]*$"))
            throw new ArgumentException($"Invalid module name/version for {target.Id}.");
        var release = vermagic.Split(' ', 2)[0];
        if (KernelIdentity(release) != (target.KernelSeries, target.AndroidGeneration))
            throw new ArgumentException($"Wrong kernel vermagic for {target.Id}: {release}.");
        var cfi = target.KernelSeries == "5.10" ? elf.CheckCfi() : null;
        return new ModuleValidation(target.Id, path, name, version, vermagic, Convert.ToHexStringLower(SHA256.HashData(bytes)), cfi);
    }

    public static async Task<CodegenValidation> CheckCodegenAsync(string path, string? objdump, CancellationToken token)
    {
        if (!File.Exists(path)) throw new FileNotFoundException("Kernel module was not found.", path);
        var start = new ProcessStartInfo(objdump ?? "/usr/bin/xcrun")
        {
            UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true,
        };
        if (objdump is null) start.ArgumentList.Add("llvm-objdump");
        foreach (var argument in new[] { "--disassemble", "--no-show-raw-insn", path }) start.ArgumentList.Add(argument);
        using var process = Process.Start(start) ?? throw new InvalidOperationException("Could not launch llvm-objdump.");
        using var cancellation = token.Register(() =>
        {
            try { if (!process.HasExited) process.Kill(entireProcessTree: true); }
            catch (InvalidOperationException) { }
        });
        var stderr = process.StandardError.ReadToEndAsync(token);
        var stdout = process.StandardOutput.ReadToEndAsync(token);
        await process.WaitForExitAsync(token);
        if (process.ExitCode != 0) throw new InvalidOperationException($"llvm-objdump failed: {(await stderr).Trim()}");
        var forbidden = (await stdout).Split('\n').Where(line =>
            Regex.IsMatch(line, @"^\s*[0-9a-f]+:\s+\w+\s+.*\b(?:v\d+\.|[bhsdqz]\d+\s*[,\]])")).ToArray();
        if (forbidden.Length > 0)
            throw new InvalidOperationException($"Kernel module contains {forbidden.Length} SIMD/FP instructions:\n{string.Join('\n', forbidden.Take(20))}");
        return new CodegenValidation(path, 0);
    }

    public static string SourcePath(string root, string relative)
    {
        var path = Path.GetFullPath(relative, root);
        if (!IsBelow(root, path)) throw new ArgumentException($"Catalog path escapes the repository: {relative}.");
        return path;
    }

    private static bool IsBelow(string directory, string path)
        => path.StartsWith(Path.TrimEndingDirectorySeparator(directory) + Path.DirectorySeparatorChar, StringComparison.Ordinal);

    private static HashSet<string> MatchSet(string text, string pattern)
        => Regex.Matches(text, pattern).Select(match => match.Groups[1].Value).ToHashSet(StringComparer.Ordinal);
}

internal sealed record KernelTarget(string Id, string DisplayName, string KernelSeries, int AndroidGeneration,
    string Architecture, string ProjectDirectory, string ModuleFile, string UapiHeader);

internal sealed record ModuleValidation(string Id, string Path, string Name, string Version, string Vermagic,
    string Sha256, object? Cfi);
internal sealed record CodegenValidation(string Path,
    [property: JsonPropertyName("simd_fp_instructions")] int SimdFpInstructions);

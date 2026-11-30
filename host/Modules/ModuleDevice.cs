using System.Security.Cryptography;
using System.Text.RegularExpressions;
using KernelDBG.Infrastructure.Adb;
using KernelDBG.Models;

namespace KernelDBG.Cli.Modules;

internal sealed partial class ModuleDevice(AdbClient adb, string serial)
{
    public static async Task<ModuleDevice> OpenAsync(string? serial, CancellationToken token)
    {
        var adb = await AdbClient.CreateAsync(token);
        var devices = await adb.ListDevicesAsync(token);
        if (serial is null)
        {
            var authorized = devices.Where(device => device.State == DeviceState.Device).ToArray();
            if (authorized.Length != 1)
                throw new InvalidOperationException("Specify serial when there is no unique authorized ADB device.");
            serial = authorized[0].Serial;
        }
        if (!devices.Any(device => device.Serial == serial && device.State == DeviceState.Device))
            throw new InvalidOperationException($"ADB device {serial} is absent or unauthorized.");
        await adb.VerifyRootAsync(serial, token);
        return new ModuleDevice(adb, serial);
    }

    public async Task<object> ProbeAsync(CancellationToken token)
    {
        var result = await adb.RunRootAsync(serial,
            "uname -r; uname -m; if [ -c /dev/akdbg ]; then echo ready; else echo missing; fi", token);
        var lines = result.Stdout.Trim().Split('\n', StringSplitOptions.TrimEntries);
        if (lines.Length != 3) throw new InvalidOperationException("Android returned incomplete kernel information.");
        string release = lines[0], architecture = lines[1];
        var identity = ModuleCatalog.KernelIdentity(release);
        var target = ModuleCatalog.Read().Modules.SingleOrDefault(module =>
            module.KernelSeries == identity.Series && module.AndroidGeneration == identity.Generation && module.Architecture == architecture);
        var abi = await adb.GetPropertyAsync(serial, "ro.product.cpu.abi", token);
        return new { serial, root = true, kernel_release = release, architecture, android_abi = abi,
            debugger_node_present = lines[2] == "ready", catalog_target = target?.Id };
    }

    public async Task<LoadedModule[]> ListAsync(CancellationToken token)
    {
        var result = await adb.RunRootAsync(serial, "cat /proc/modules", token);
        return result.Stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Select(line => line.Split(' ', StringSplitOptions.RemoveEmptyEntries))
            .Where(fields => fields.Length >= 6)
            .Select(fields => new LoadedModule(fields[0], fields[1], fields[2], fields[3], fields[4], fields[5]))
            .ToArray();
    }

    public async Task<object> LoadAsync(string path, bool forceReload, int dmesgLines, CancellationToken token)
    {
        var bytes = await File.ReadAllBytesAsync(path, token);
        var metadata = new KernelModuleElf(bytes).ReadMetadata();
        if (!metadata.TryGetValue("name", out var name) || !ModuleName().IsMatch(name))
            throw new ArgumentException("The module has no valid .modinfo name.");
        var architecture = await adb.RunRootAsync(serial, "uname -m", token);
        if (architecture.Stdout.Trim() != "aarch64") throw new InvalidOperationException("The connected kernel is not AArch64.");
        name = name.Replace('-', '_');
        bool loaded = (await ListAsync(token)).Any(module => module.Name == name);
        if (loaded && !forceReload)
            return new { serial, module = name, loaded = true, already_loaded = true };

        var digest = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
        var nonce = Guid.NewGuid().ToString("N");
        var staging = $"/data/local/tmp/.akdbg-upload-{nonce}";
        var directory = $"/data/local/tmp/.akdbg-module-{nonce}";
        var remote = $"{directory}/module.ko";
        var loader = $"if [ -x /data/adb/ksu/bin/ksud ] && /data/adb/ksu/bin/ksud debug insmod --help >/dev/null 2>&1; then /data/adb/ksu/bin/ksud debug insmod {remote}; " +
            $"elif [ -x /system/bin/insmod ]; then /system/bin/insmod {remote}; " +
            $"elif [ -x /vendor/bin/insmod ]; then /vendor/bin/insmod {remote}; else /system/bin/toybox insmod {remote}; fi";
        try
        {
            await adb.PushAsync(serial, path, staging, token);
            var reload = loaded ? $"/system/bin/toybox rmmod {name} || exit 1; " : "";
            var command = $"umask 077; mkdir {directory} || exit 1; " +
                $"cp {staging} {remote} && chmod 0600 {remote} || exit 1; " +
                $"hash=$(/system/bin/toybox sha256sum {remote}) && [ \"${{hash%% *}}\" = {digest} ] || exit 1; {reload}{loader}";
            await RunLoaderAsync(command, dmesgLines, token);
            if (!(await ListAsync(token)).Any(module => module.Name == name))
                throw new InvalidOperationException($"Loader succeeded but {name} is missing from /proc/modules.");
            return new { serial, module = name, loaded = true, already_loaded = false, reloaded = loaded,
                path, sha256 = digest, vermagic = metadata.GetValueOrDefault("vermagic"),
                dmesg = await ReadDmesgAsync(dmesgLines, token) };
        }
        finally
        {
            try { await adb.RunRootAsync(serial, $"rm -f {remote} {staging}; rmdir {directory} 2>/dev/null",
                CancellationToken.None, TimeSpan.FromSeconds(5)); }
            catch (AdbCommandException) { }
        }
    }

    public async Task<object> UnloadAsync(string name, int dmesgLines, CancellationToken token)
    {
        if (!ModuleName().IsMatch(name)) throw new ArgumentException("Invalid module name.");
        name = name.Replace('-', '_');
        if (!(await ListAsync(token)).Any(module => module.Name == name))
            return new { serial, module = name, loaded = false, already_unloaded = true };
        await RunLoaderAsync($"/system/bin/toybox rmmod {name}", dmesgLines, token);
        if ((await ListAsync(token)).Any(module => module.Name == name))
            throw new InvalidOperationException($"Module {name} is still loaded.");
        return new { serial, module = name, loaded = false, already_unloaded = false,
            dmesg = await ReadDmesgAsync(dmesgLines, token) };
    }

    private async Task RunLoaderAsync(string command, int dmesgLines, CancellationToken token)
    {
        try { await adb.RunRootAsync(serial, command, token, TimeSpan.FromSeconds(30)); }
        catch (AdbCommandException error)
        {
            var logs = await ReadDmesgAsync(dmesgLines, token);
            throw new InvalidOperationException(logs is null ? error.Message : $"{error.Message}\n{logs}", error);
        }
    }

    private async Task<string?> ReadDmesgAsync(int lines, CancellationToken token)
    {
        if (lines <= 0) return null;
        try
        {
            var result = await adb.RunRootAsync(serial, $"dmesg 2>&1 | tail -n {Math.Min(lines, 500)}", token,
                TimeSpan.FromSeconds(5));
            return result.Stdout.Trim();
        }
        catch (AdbCommandException) { return null; }
    }

    [GeneratedRegex(@"^[A-Za-z0-9_][A-Za-z0-9_-]{0,63}\z")]
    private static partial Regex ModuleName();
}

internal sealed record LoadedModule(string Name, string SizeBytes, string References, string Dependencies, string State, string Address);

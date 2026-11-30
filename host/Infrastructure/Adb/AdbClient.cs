using System.Diagnostics;
using System.Text.RegularExpressions;
using KernelDBG.Models;

namespace KernelDBG.Infrastructure.Adb;

internal sealed class AdbCommandException(string message, string stdout, string stderr) : Exception(message)
{
    public string Stdout { get; } = stdout;
    public string Stderr { get; } = stderr;
}

internal sealed partial class AdbClient
{
    private const int TokenSize = 32;
    private readonly string _executable;
    private AdbClient(string executable) => _executable = executable;

    public static async Task<AdbClient> CreateAsync(CancellationToken cancellationToken = default)
    {
        var client = new AdbClient(LocateAdb());
        await client.RunAsync(["version"], TimeSpan.FromSeconds(8), cancellationToken);
        return client;
    }

    public async Task<IReadOnlyList<AdbDevice>> ListDevicesAsync(CancellationToken cancellationToken = default)
    {
        var output = await RunAsync(["devices", "-l"], cancellationToken: cancellationToken);
        var devices = new List<AdbDevice>();
        foreach (var raw in output.Stdout.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries).Skip(1))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('*')) continue;
            var parts = Regex.Split(line, @"\s+");
            if (parts.Length < 2) continue;
            var attributes = parts.Skip(2).Select(value => value.Split(':', 2))
                .Where(value => value.Length == 2).ToDictionary(value => value[0], value => value[1]);
            var state = parts[1] switch
            {
                "device" => DeviceState.Device, "offline" => DeviceState.Offline,
                "unauthorized" => DeviceState.Unauthorized, _ => DeviceState.Unknown,
            };
            attributes.TryGetValue("model", out var model);
            attributes.TryGetValue("product", out var product);
            attributes.TryGetValue("device", out var device);
            attributes.TryGetValue("transport_id", out var transport);
            devices.Add(new AdbDevice(parts[0], state, (model ?? "").Replace('_', ' '),
                product ?? "", device ?? "", transport));
        }
        return devices;
    }

    public async Task<string> GetPropertyAsync(string serial, string property, CancellationToken cancellationToken = default)
    {
        ValidateSerial(serial);
        if (!PropertyRegex().IsMatch(property)) throw new ArgumentException("Invalid Android property name", nameof(property));
        return (await RunAsync(["-s", serial, "shell", "getprop", property], cancellationToken: cancellationToken)).Stdout.Trim();
    }

    public async Task VerifyRootAsync(string serial, CancellationToken cancellationToken = default)
    {
        ValidateSerial(serial);
        var result = await RunAsync(["-s", serial, "shell", "su", "-c", QuoteRemote("id")], TimeSpan.FromSeconds(12), cancellationToken);
        if (!result.Stdout.Contains("uid=0", StringComparison.Ordinal)) throw new InvalidOperationException("Root shell was not granted by /system/bin/su");
    }

    internal Task<(string Stdout, string Stderr)> RunRootAsync(string serial, string command, CancellationToken token,
        TimeSpan? timeout = null)
    {
        ValidateSerial(serial);
        return RunAsync(["-s", serial, "shell", "su", "-c", QuoteRemote(command)], timeout, token);
    }

    public async Task PushAsync(string serial, string localPath, string remotePath, CancellationToken cancellationToken = default)
    {
        ValidateSerial(serial); ValidateRemotePath(remotePath);
        var length = new FileInfo(localPath).Length;
        var timeout = TimeSpan.FromSeconds(Math.Clamp(30 + length / (2 * 1024 * 1024), 30, 1800));
        try
        {
            await RunAsync(["-s", serial, "push", localPath, remotePath], timeout, cancellationToken);
        }
        catch (AdbCommandException)
        {
            var temporaryPath = $"/data/local/tmp/.akdbg-upload-{Guid.NewGuid():N}";
            ValidateRemotePath(temporaryPath);
            try
            {
                await RunAsync(["-s", serial, "push", localPath, temporaryPath], timeout, cancellationToken);
                await RunAsync(
                    ["-s", serial, "shell", "su", "-c", QuoteRemote($"cp {temporaryPath} {remotePath} && chmod 0600 {remotePath}")],
                    timeout,
                    cancellationToken);
            }
            finally
            {
                try { await RunAsync(["-s", serial, "shell", "rm", "-f", temporaryPath], TimeSpan.FromSeconds(10), CancellationToken.None); } catch { }
            }
        }
    }

    public async Task<long?> GetRemoteAvailableBytesAsync(
        string serial,
        string remotePath,
        CancellationToken cancellationToken = default)
    {
        ValidateSerial(serial); ValidateRemotePath(remotePath);
        var directory = remotePath.EndsWith('/')
            ? remotePath.TrimEnd('/')
            : remotePath[..remotePath.LastIndexOf('/')];
        if (directory.Length == 0) directory = "/";
        (string Stdout, string Stderr) result;
        try
        {
            result = await RunAsync(
                ["-s", serial, "shell", "df", "-Pk", directory],
                TimeSpan.FromSeconds(10),
                cancellationToken);
        }
        catch
        {
            result = await RunAsync(
                ["-s", serial, "shell", "su", "-c", QuoteRemote($"df -Pk {directory}")],
                TimeSpan.FromSeconds(10),
                cancellationToken);
        }
        var lines = result.Stdout.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
        if (lines.Length < 2) return null;
        var fields = Regex.Split(lines[^1].Trim(), @"\s+");
        return fields.Length >= 4 && long.TryParse(fields[3], out var availableKilobytes)
            ? checked(availableKilobytes * 1024)
            : null;
    }

    public async Task HardenRootFileAsync(string serial, string mode, string remotePath, CancellationToken cancellationToken = default)
    {
        ValidateSerial(serial); ValidateRemotePath(remotePath);
        if (mode is not ("0400" or "0500" or "0600")) throw new ArgumentException("Invalid root file mode", nameof(mode));
        await RunAsync(["-s", serial, "shell", "chmod", mode, remotePath], cancellationToken: cancellationToken);
        await RunAsync(["-s", serial, "shell", "su", "-c", QuoteRemote($"chown 0:0 {remotePath}")], cancellationToken: cancellationToken);
    }

    public async Task<string> RootFileSha256Async(string serial, string remotePath, CancellationToken cancellationToken = default)
    {
        ValidateSerial(serial); ValidateRemotePath(remotePath);
        var result = await RunAsync(["-s", serial, "shell", "su", "-c", QuoteRemote($"/system/bin/toybox sha256sum {remotePath}")], cancellationToken: cancellationToken);
        var match = Regex.Match(result.Stdout.Trim(), @"^([0-9a-fA-F]{64})\s");
        if (!match.Success) throw new InvalidOperationException("Root shell returned an invalid bridge SHA-256");
        return match.Groups[1].Value.ToLowerInvariant();
    }

    public async Task<byte[]> CreateRootTokenAsync(string serial, string remotePath, CancellationToken cancellationToken = default)
    {
        ValidateSerial(serial); ValidateRemotePath(remotePath);
        var command = $"umask 377; /system/bin/toybox head -c {TokenSize} /dev/urandom > {remotePath} && chown 0:0 {remotePath} && /system/bin/toybox base64 {remotePath}";
        var result = await RunAsync(["-s", serial, "shell", "su", "-c", QuoteRemote(command)], TimeSpan.FromSeconds(12), cancellationToken);
        var encoded = Regex.Matches(result.Stdout, @"[A-Za-z0-9+/]{43}=").Select(match => match.Value).FirstOrDefault();
        if (encoded is null) throw new InvalidOperationException("Root shell returned an invalid bridge authentication token");
        var token = Convert.FromBase64String(encoded);
        if (token.Length != TokenSize) throw new InvalidOperationException("Root shell returned an invalid bridge authentication token");
        return token;
    }

    public async Task StartRootBridgeAsync(string serial, string command, CancellationToken cancellationToken = default)
    {
        ValidateSerial(serial);
        if (!LaunchRegex().IsMatch(command)) throw new ArgumentException("Unsafe bridge launch command", nameof(command));
        await RunAsync(["-s", serial, "shell", "su", "-c", QuoteRemote(command)], TimeSpan.FromSeconds(15), cancellationToken);
    }

    public async Task<TargetLaunchResult> LaunchRootTargetAsync(string serial, string executable, IReadOnlyList<string> arguments, CancellationToken cancellationToken = default)
        => await LaunchRootTargetAsync(serial, executable, arguments, null, null, true, true, false,
            "/data/local/tmp/akdbg-target.log", "/data/local/tmp/akdbg-target.log", cancellationToken).ConfigureAwait(false);

    public async Task<TargetLaunchResult> LaunchRootTargetAsync(string serial, string executable, IReadOnlyList<string> arguments,
        string? workingDirectory, IReadOnlyDictionary<string, string>? environment, bool useSetsid, bool useNohup,
        bool cleanupExisting, string? stdoutPath, string? stderrPath, CancellationToken cancellationToken = default)
    {
        ValidateSerial(serial); ValidateLaunchPath(executable);
        if (arguments.Any(argument => !TargetArgumentRegex().IsMatch(argument)))
            throw new ArgumentException("Target arguments may contain only letters, digits, spaces and ._/:+=,-", nameof(arguments));
        if (workingDirectory is not null) ValidateLaunchPath(workingDirectory);
        if (environment?.Any(pair => !EnvironmentNameRegex().IsMatch(pair.Key) || !EnvironmentValueRegex().IsMatch(pair.Value)) == true)
            throw new ArgumentException("Environment contains an unsafe name or value", nameof(environment));
        stdoutPath ??= "/data/local/tmp/akdbg-target.stdout"; stderrPath ??= "/data/local/tmp/akdbg-target.stderr";
        ValidateRemotePath(stdoutPath); ValidateRemotePath(stderrPath);
        var argv = string.Join(' ', arguments.Select(argument => $"\"{argument}\"").Prepend(executable));
        var env = environment is { Count: > 0 }
            ? "/system/bin/env " + string.Join(' ', environment.OrderBy(pair => pair.Key)
                .Select(pair => $"\"{pair.Key}={pair.Value}\"")) + " "
            : string.Empty;
        var cleanup = cleanupExisting ? $"for p in $(pidof {Path.GetFileName(executable)} 2>/dev/null); do [ \"$(readlink /proc/$p/exe 2>/dev/null)\" = \"{executable}\" ] && kill -TERM $p 2>/dev/null || true; done; " : string.Empty;
        var directory = workingDirectory is null ? string.Empty : $"cd {workingDirectory} && ";
        var launcher = $"{(useSetsid ? "setsid " : string.Empty)}{(useNohup ? "nohup " : string.Empty)}{env}{argv}";
        var command = $"{cleanup}{directory}{launcher} < /dev/null >{stdoutPath} 2>{stderrPath} & echo $!";
        var result = await RunAsync(["-s", serial, "shell", "su", "-c", QuoteRemote(command)], TimeSpan.FromSeconds(15), cancellationToken);
        return new TargetLaunchResult(int.TryParse(result.Stdout.Trim(), out var pid) ? pid : null, result.Stdout.Trim(), result.Stderr.Trim());
    }

    public async Task<int> ForwardAbstractAsync(string serial, string socketName, CancellationToken cancellationToken = default)
    {
        ValidateSerial(serial);
        if (!SocketRegex().IsMatch(socketName)) throw new ArgumentException("Invalid bridge socket name", nameof(socketName));
        var result = await RunAsync(["-s", serial, "forward", "tcp:0", $"localabstract:{socketName}"], cancellationToken: cancellationToken);
        if (!int.TryParse(result.Stdout.Trim(), out var port) || port is < 1 or > 65535)
            throw new InvalidOperationException($"ADB returned an invalid forwarded port: {result.Stdout.Trim()}");
        return port;
    }

    public async Task RemoveForwardAsync(string serial, int port)
    {
        ValidateSerial(serial);
        if (port is < 1 or > 65535) return;
        try { await RunAsync(["-s", serial, "forward", "--remove", $"tcp:{port}"]); } catch { }
    }

    public async Task<string> ReadRootFileAsync(string serial, string remotePath)
    {
        ValidateSerial(serial); ValidateRemotePath(remotePath);
        try
        {
            var result = await RunAsync(["-s", serial, "shell", "su", "-c", QuoteRemote($"cat {remotePath}")]);
            return $"{result.Stdout}{result.Stderr}".Trim();
        }
        catch (Exception error) { return error.Message; }
    }

    public async Task CleanupRootFilesAsync(string serial, IReadOnlyList<string> remotePaths)
    {
        ValidateSerial(serial); foreach (var path in remotePaths) ValidateRemotePath(path);
        if (remotePaths.Count == 0) return;
        try { await RunAsync(["-s", serial, "shell", "su", "-c", QuoteRemote($"rm -f {string.Join(' ', remotePaths)}")]); } catch { }
    }

    public async Task CleanupStaleBridgeArtifactsAsync(string serial, CancellationToken cancellationToken = default)
    {
        ValidateSerial(serial);
        // 精准清理：只有当设备端没有活跃的 bridge 连接时才清理残留。
        // ConnectionStateGuard 在 bridge 认证成功后写入 kerneldbg_pc_connected
        // （内容为 PID，进程退出时自动 unlink）。若该 PID 仍存活，说明有活跃会话，
        // 此时跳过清理，避免误杀其他进程刚部署好的 bridge。
        const string command =
            "connected_pid=\"$(cat /data/local/tmp/kerneldbg_pc_connected 2>/dev/null)\"; " +
            "if [ -n \"$connected_pid\" ] && [ -d \"/proc/$connected_pid\" ]; then exit 0; fi; " +
            "for file in /data/local/tmp/akdbg-bridge-*.pid; do " +
            "[ -f \"$file\" ] || continue; " +
            "pid=\"$(cat \"$file\" 2>/dev/null)\"; " +
            "case \"$pid\" in \"\"|*[!0-9]*) continue;; esac; " +
            "exe=\"$(readlink /proc/$pid/exe 2>/dev/null || true)\"; " +
            "case \"$exe\" in /data/local/tmp/akdbg-bridge-*) kill -TERM \"$pid\" 2>/dev/null || true;; esac; " +
            "done; " +
            "sleep 0.1; " +
            "rm -f /data/local/tmp/akdbg-bridge-* /data/local/tmp/.akdbg-token-* /data/local/tmp/.akdbg-bridge.lock /data/local/tmp/kerneldbg_pc_connected";
        try { await RunAsync(["-s", serial, "shell", "su", "-c", QuoteRemote(command)], TimeSpan.FromSeconds(8), cancellationToken); } catch { }
    }

    public async Task StopRootBridgeAsync(string serial, string pidFile, string expectedExecutable)
    {
        ValidateSerial(serial); ValidateRemotePath(pidFile); ValidateRemotePath(expectedExecutable);
        int? pid = null;
        for (var attempt = 0; attempt < 20 && pid is null; attempt++) { pid = await ReadRootPidAsync(serial, pidFile); if (pid is null) await Task.Delay(50); }
        if (pid is null || !await RootProcessMatchesAsync(serial, pid.Value, expectedExecutable)) return;
        await SignalVerifiedRootProcessAsync(serial, pid.Value, expectedExecutable, "TERM");
        for (var attempt = 0; attempt < 30; attempt++) { await Task.Delay(100); if (!await RootProcessMatchesAsync(serial, pid.Value, expectedExecutable)) return; }
        await SignalVerifiedRootProcessAsync(serial, pid.Value, expectedExecutable, "KILL");
    }

    private async Task<int?> ReadRootPidAsync(string serial, string pidFile)
    {
        try
        {
            var result = await RunAsync(["-s", serial, "shell", "su", "-c", QuoteRemote($"cat {pidFile} 2>/dev/null")], TimeSpan.FromSeconds(3));
            return int.TryParse(result.Stdout.Trim(), out var pid) && pid > 1 ? pid : null;
        }
        catch { return null; }
    }

    private async Task<bool> RootProcessMatchesAsync(string serial, int pid, string expected)
    {
        try
        {
            var result = await RunAsync(["-s", serial, "shell", "su", "-c", QuoteRemote($"readlink /proc/{pid}/exe 2>/dev/null")], TimeSpan.FromSeconds(3));
            return result.Stdout.Trim().Replace(" (deleted)", "", StringComparison.Ordinal) == expected;
        }
        catch { return false; }
    }

    private async Task SignalVerifiedRootProcessAsync(string serial, int pid, string expected, string signal)
    {
        var command = $"executable=\"$(readlink /proc/{pid}/exe 2>/dev/null)\" || exit 0; if [ \"$executable\" = \"{expected}\" ] || [ \"$executable\" = \"{expected} (deleted)\" ]; then kill -{signal} {pid} 2>/dev/null || true; fi";
        try { await RunAsync(["-s", serial, "shell", "su", "-c", QuoteRemote(command)], TimeSpan.FromSeconds(4)); } catch { }
    }

    private async Task<(string Stdout, string Stderr)> RunAsync(
        IReadOnlyList<string> arguments, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        using var process = new Process { StartInfo = new ProcessStartInfo(_executable) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true } };
        foreach (var argument in arguments) process.StartInfo.ArgumentList.Add(argument);
        try
        {
            if (!process.Start()) throw new InvalidOperationException("ADB process did not start");
            var stdout = process.StandardOutput.ReadToEndAsync(cancellationToken);
            var stderr = process.StandardError.ReadToEndAsync(cancellationToken);
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            linked.CancelAfter(timeout ?? TimeSpan.FromSeconds(15));
            try { await process.WaitForExitAsync(linked.Token); }
            catch (OperationCanceledException)
            {
                try { process.Kill(true); } catch { }
                cancellationToken.ThrowIfCancellationRequested();
                throw new TimeoutException($"ADB command timed out: {arguments.FirstOrDefault()}");
            }
            var output = (await stdout, await stderr);
            if (process.ExitCode != 0) throw new AdbCommandException(
                string.Join('\n', new[] { $"ADB exited with code {process.ExitCode}", output.Item2.Trim(), output.Item1.Trim() }.Where(value => value.Length > 0)),
                output.Item1, output.Item2);
            return output;
        }
        catch (OperationCanceledException) { throw; }
        catch (AdbCommandException) { throw; }
        catch (Exception error) { throw new AdbCommandException(error.Message, "", ""); }
    }

    private static string LocateAdb()
    {
        const string fileName = "adb";
        var configured = Environment.GetEnvironmentVariable("AKDBG_ADB_PATH");
        if (!string.IsNullOrWhiteSpace(configured))
        {
            if (!Path.IsPathFullyQualified(configured) || !File.Exists(configured))
                throw new FileNotFoundException("AKDBG_ADB_PATH must point to an existing absolute ADB path", configured);
            return configured;
        }
        var candidates = new List<string>();
        foreach (var variable in new[] { "ANDROID_SDK_ROOT", "ANDROID_HOME" })
        {
            var root = Environment.GetEnvironmentVariable(variable);
            if (!string.IsNullOrWhiteSpace(root) && Path.IsPathRooted(root)) candidates.Add(Path.Combine(root, "platform-tools", fileName));
        }
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (Path.IsPathRooted(home)) candidates.Add(Path.Combine(home, "Library", "Android", "sdk", "platform-tools", fileName));
        foreach (var directory in (Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator))
            if (Path.IsPathRooted(directory.Trim('"'))) candidates.Add(Path.Combine(directory.Trim('"'), fileName));
        foreach (var candidate in candidates.Distinct(StringComparer.OrdinalIgnoreCase))
            if (Path.IsPathRooted(candidate) && File.Exists(candidate)) return Path.GetFullPath(candidate);
        throw new FileNotFoundException("ADB was not found in a trusted absolute SDK or PATH location");
    }

    private static string QuoteRemote(string command)
    {
        if (command.Contains('\'')) throw new ArgumentException("Unsafe single quote in Android root command");
        return $"'{command}'";
    }
    private static void ValidateSerial(string serial) { if (!SerialRegex().IsMatch(serial)) throw new ArgumentException("Invalid ADB device serial", nameof(serial)); }
    private static void ValidateRemotePath(string path) { if (!RemotePathRegex().IsMatch(path)) throw new ArgumentException("Unsafe Android temporary path", nameof(path)); }
    private static void ValidateLaunchPath(string path)
    {
        if (!LaunchPathRegex().IsMatch(path) || path.Split('/').Any(part => part is "." or ".."))
            throw new ArgumentException("Launch paths must be absolute paths below /data/local/tmp or /data/adb", nameof(path));
    }

    [GeneratedRegex(@"^[A-Za-z0-9._:-]+\z")] private static partial Regex SerialRegex();
    [GeneratedRegex(@"^[a-zA-Z0-9._-]+\z")] private static partial Regex PropertyRegex();
    [GeneratedRegex(@"^/data/local/tmp/[A-Za-z0-9._-]+\z")] private static partial Regex RemotePathRegex();
    [GeneratedRegex(@"^/(?:data/local/tmp|data/adb)(?:/[A-Za-z0-9._-]+)*\z")] private static partial Regex LaunchPathRegex();
    [GeneratedRegex(@"^[A-Za-z_][A-Za-z0-9_]*\z")] private static partial Regex EnvironmentNameRegex();
    [GeneratedRegex(@"^[A-Za-z0-9 ._/:+=,@%{}\[\]-]*\z")] private static partial Regex EnvironmentValueRegex();
    [GeneratedRegex(@"^kerneldbg_[a-f0-9]{16}\z")] private static partial Regex SocketRegex();
    [GeneratedRegex(@"^/data/local/tmp/[A-Za-z0-9._/-]+(?: --[A-Za-z-]+ [A-Za-z0-9._/-]+)*\z")] private static partial Regex LaunchRegex();
    [GeneratedRegex(@"\A[A-Za-z0-9 ._/:+=,-]*\z")] private static partial Regex TargetArgumentRegex();
}

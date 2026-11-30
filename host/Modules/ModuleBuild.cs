using System.Diagnostics;
using System.IO.Compression;
using System.Net.Sockets;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using KernelDBG.Cli.Runtime;

namespace KernelDBG.Cli.Modules;

internal sealed class ModuleBuild(Uri endpoint, SshConfiguration? tunnel, int? configuredTimeout, bool verbose)
{
    private static readonly JsonSerializerOptions ConfigurationOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
    };

    public static ModuleBuild Create(string workingDirectory, string? configPath, string? server, bool noTunnel, bool verbose)
    {
        if (configPath is not null && !File.Exists(configPath))
            throw new FileNotFoundException("Build configuration was not found.", configPath);
        configPath ??= Path.Combine(workingDirectory, "config.json");
        var config = File.Exists(configPath)
            ? JsonSerializer.Deserialize<BuildConfiguration>(File.ReadAllText(configPath), ConfigurationOptions)
                ?? throw new ArgumentException("The build configuration must be a JSON object.")
            : new BuildConfiguration();
        if (!Uri.TryCreate(server ?? config.Server, UriKind.Absolute, out var endpoint) ||
            endpoint.Scheme is not ("http" or "https") || endpoint.Query.Length != 0 || endpoint.Fragment.Length != 0)
            throw new ArgumentException("server must be an HTTP(S) base URL without a query or fragment.");
        if (config.Timeout is <= 0 or > 86400) throw new ArgumentException("timeout must be 1..86400 seconds.");
        return new ModuleBuild(endpoint, noTunnel || config.SshTunnel is not { Enabled: true } ssh ? null : ssh, config.Timeout,
            verbose || config.Verbose);
    }

    public Task<JsonElement> EnvironmentsAsync(CancellationToken token)
        => RequestAsync(HttpMethod.Get, "envs", null, null, "application/json", 10, async (response, requestToken) =>
        {
            using var json = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(requestToken));
            return json.RootElement.GetProperty("envs").Clone();
        }, token);

    public async Task<BuildArtifact> BuildAsync(string source, string environment, string? output, CancellationToken token)
    {
        var directory = new DirectoryInfo(source);
        if (!directory.Exists) throw new DirectoryNotFoundException(source);
        var temporary = Directory.CreateTempSubdirectory("akdbg-build-");
        try
        {
            var archivePath = Path.Combine(temporary.FullName, "source.zip");
            using (var archive = ZipFile.Open(archivePath, ZipArchiveMode.Create))
            {
                var options = new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = FileAttributes.ReparsePoint };
                foreach (var file in directory.EnumerateFiles("*", options))
                {
                    token.ThrowIfCancellationRequested();
                    var relative = Path.GetRelativePath(directory.FullName, file.FullName);
                    if (relative.Split(Path.DirectorySeparatorChar).Any(part => part.StartsWith('.'))) continue;
                    archive.CreateEntryFromFile(file.FullName, $"{directory.Name}/{relative}");
                }
            }
            await using var zip = File.OpenRead(archivePath);
            return await RequestAsync(HttpMethod.Post, "build", environment, zip, "application/json", configuredTimeout ?? 120,
                async (response, requestToken) =>
                {
                    using var json = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(requestToken));
                    var result = json.RootElement;
                    var details = GetString(result, "build_output");
                    if (!result.TryGetProperty("success", out var success) || success.ValueKind != JsonValueKind.True)
                        throw new InvalidOperationException(details ?? GetString(result, "error") ?? "Remote compilation failed.");
                    var module = FileName(GetString(result, "module"), "module.ko");
                    var encoded = GetString(result, "ko_base64") ?? throw new InvalidOperationException("The build server did not return a .ko.");
                    output ??= Path.Combine(source, module);
                    var data = Convert.FromBase64String(encoded);
                    using var binary = new MemoryStream(data, writable: false);
                    await SaveAtomicAsync(binary, output, requestToken);
                    return new BuildArtifact(environment, module, output, data.Length, Convert.ToHexStringLower(SHA256.HashData(data)),
                        verbose ? details : null);
                }, token, readBuildErrors: true);
        }
        finally { temporary.Delete(recursive: true); }
    }

    public Task<object> HeadersAsync(string workingDirectory, string environment, string? output, CancellationToken token)
        => RequestAsync<object>(HttpMethod.Get, "headers", environment, null, "application/gzip", 600,
            async (response, requestToken) =>
            {
                output ??= Path.Combine(workingDirectory, FileName(
                    response.Content.Headers.ContentDisposition?.FileNameStar ?? response.Content.Headers.ContentDisposition?.FileName,
                    $"kernel-headers-{Uri.EscapeDataString(environment)}.tar.gz"));
                await using var body = await response.Content.ReadAsStreamAsync(requestToken);
                var size = await SaveAtomicAsync(body, output, requestToken);
                var version = response.Headers.TryGetValues("X-Kernel-Version", out var values) ? values.FirstOrDefault() : null;
                return new { environment, path = output, size_bytes = size, kernel_version = version };
            }, token);

    private async Task<T> RequestAsync<T>(HttpMethod method, string resource, string? environment, Stream? content, string accept,
        int seconds, Func<HttpResponseMessage, CancellationToken, Task<T>> read, CancellationToken token, bool readBuildErrors = false)
    {
        var url = new Uri(endpoint.AbsoluteUri.TrimEnd('/') + "/" + resource
            + (environment is null ? "" : $"?env={Uri.EscapeDataString(environment)}"));
        using var ssh = tunnel is null ? null : await StartTunnelAsync(tunnel, url, token);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(TimeSpan.FromSeconds(seconds));
        using var client = new HttpClient { Timeout = Timeout.InfiniteTimeSpan };
        using var request = new HttpRequestMessage(method, url);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue(accept));
        if (content is not null)
        {
            request.Content = new StreamContent(content);
            request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/zip");
        }
        try
        {
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
            if (!response.IsSuccessStatusCode && (!readBuildErrors || response.Content.Headers.ContentType?.MediaType != "application/json"))
            {
                var message = await response.Content.ReadAsStringAsync(timeout.Token);
                throw new HttpRequestException($"Build service HTTP {(int)response.StatusCode}: {message}");
            }
            return await read(response, timeout.Token);
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested)
        {
            throw new TimeoutException($"Build service request exceeded {seconds} seconds: {resource}.");
        }
        finally { StopTunnel(ssh); }
    }

    private static async Task<long> SaveAtomicAsync(Stream input, string target, CancellationToken token)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(target)!);
        var staged = $"{target}.{Guid.NewGuid():N}.partial";
        try
        {
            long size;
            await using (var file = new FileStream(staged, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                await input.CopyToAsync(file, token);
                size = file.Length;
            }
            token.ThrowIfCancellationRequested();
            File.Move(staged, target, overwrite: true);
            return size;
        }
        finally { File.Delete(staged); }
    }

    private static async Task<Process> StartTunnelAsync(SshConfiguration config, Uri url, CancellationToken token)
    {
        var port = config.LocalPort ?? config.RemotePort;
        if (port is < 1 or > 65535 || config.RemotePort is < 1 or > 65535
            || url.Host is not ("localhost" or "127.0.0.1") || url.Port != port)
            throw new ArgumentException("SSH tunnel requires server to point to localhost or 127.0.0.1 on local_port.");
        if (string.IsNullOrWhiteSpace(config.SshHost) || config.SshHost.StartsWith('-'))
            throw new ArgumentException("ssh_tunnel.ssh_host is required.");
        if (await LoopbackOpenAsync(port, token))
            throw new InvalidOperationException($"SSH tunnel port {port} is already in use. Set no_tunnel to use an existing forward.");

        var start = new ProcessStartInfo("/usr/bin/ssh") { UseShellExecute = false, RedirectStandardError = true };
        string[] args = ["-N", "-T", "-o", "BatchMode=yes", "-o", "ExitOnForwardFailure=yes", "-o",
            "ServerAliveInterval=30", "-o", "ServerAliveCountMax=3", "-o", "StrictHostKeyChecking=accept-new", "-L",
            $"127.0.0.1:{port}:{config.RemoteHost}:{config.RemotePort}"];
        foreach (var argument in args) start.ArgumentList.Add(argument);
        if (config.SshPort is { } sshPort) { start.ArgumentList.Add("-p"); start.ArgumentList.Add(sshPort.ToString()); }
        if (config.SshKey is { } key)
        {
            start.ArgumentList.Add("-i");
            start.ArgumentList.Add(key.StartsWith("~/", StringComparison.Ordinal)
                ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), key[2..]) : key);
        }
        foreach (var argument in config.ExtraArgs ?? []) start.ArgumentList.Add(argument);
        if (!string.IsNullOrWhiteSpace(config.SshUser))
        {
            start.ArgumentList.Add("-l");
            start.ArgumentList.Add(config.SshUser);
        }
        start.ArgumentList.Add("--");
        start.ArgumentList.Add(config.SshHost);
        var process = Process.Start(start) ?? throw new InvalidOperationException("Could not launch ssh.");
        var stderr = process.StandardError.ReadToEndAsync(token);
        try
        {
            var startTime = Stopwatch.StartNew();
            while (startTime.Elapsed < TimeSpan.FromSeconds(15))
            {
                if (process.HasExited) throw new InvalidOperationException($"SSH tunnel failed: {(await stderr).Trim()}");
                if (await LoopbackOpenAsync(port, token)) return process;
                await Task.Delay(200, token);
            }
            throw new TimeoutException("SSH tunnel did not open within 15 seconds.");
        }
        catch
        {
            StopTunnel(process);
            process.Dispose();
            throw;
        }
    }

    private static void StopTunnel(Process? process)
    {
        if (process is null) return;
        try
        {
            if (!process.HasExited) process.Kill(entireProcessTree: true);
            process.WaitForExit(3000);
        }
        catch (InvalidOperationException) { }
    }

    private static async Task<bool> LoopbackOpenAsync(int port, CancellationToken token)
    {
        using var socket = new TcpClient();
        try { await socket.ConnectAsync("127.0.0.1", port, token); return true; }
        catch (SocketException) { return false; }
    }

    private static string? GetString(JsonElement json, string key)
        => json.TryGetProperty(key, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static string FileName(string? candidate, string fallback)
    {
        var name = candidate?.Trim('"');
        return string.IsNullOrWhiteSpace(name) || name is "." or ".." || name.Contains('/') || name.Contains('\\')
            ? fallback : name;
    }

    private sealed record BuildConfiguration(string Server = "http://localhost:9000", int? Timeout = null,
        bool Verbose = false, SshConfiguration? SshTunnel = null);
}

internal sealed record SshConfiguration(bool Enabled = false, string? SshHost = null, int? SshPort = null,
    string? SshUser = null, string RemoteHost = "127.0.0.1", int RemotePort = 9000,
    int? LocalPort = null, string? SshKey = null, string[]? ExtraArgs = null);

internal sealed record BuildArtifact(
    string Environment, string Module, string Path, [property: JsonPropertyName("size_bytes")] long SizeBytes,
    string Sha256, [property: JsonPropertyName("build_output")] string? BuildOutput);

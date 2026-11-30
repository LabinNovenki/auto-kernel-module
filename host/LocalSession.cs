using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text.Json;
using KernelDBG.Cli.Runtime;
using Microsoft.Extensions.Logging;

namespace KernelDBG.Cli;

internal sealed record SessionRequest(string Command, JsonElement Input, string WorkingDirectory);

internal sealed record SessionReply(int ExitCode, string Json)
{
    public static SessionReply FromError(Exception error)
    {
        int code = error switch
        {
            OperationCanceledException => 130,
            ArgumentException or JsonException => 2,
            _ => 1,
        };
        return new(code, DebugJson.Serialize(new
        {
            ok = false, error = error.Message, error_type = error.GetType().Name,
        }));
    }
}

internal static partial class LocalSession
{
    private const int ExclusiveLock = 2;
    private const int NonBlockingLock = 4;
    private const int MaxRequestBytes = 8 * 1024 * 1024;
    private const int MaxReplyBytes = 128 * 1024 * 1024;
    private const UnixFileMode PrivateDirectoryMode =
        UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;

    private static string SessionDirectory => Environment.GetEnvironmentVariable("AKDBG_SESSION_DIR")
        ?? $"/tmp/kerneldbg-{GetEffectiveUserId()}";

    [LibraryImport("libSystem.B.dylib", EntryPoint = "geteuid")]
    private static partial uint GetEffectiveUserId();

    [LibraryImport("libSystem.B.dylib", EntryPoint = "flock", SetLastError = true)]
    private static partial int Flock(int fd, int operation);

    public static async Task<object> StartAsync(CancellationToken token)
    {
        var endpoint = PrepareDirectory();
        if (await IsRunningAsync(endpoint, token)) return new { running = true, already_running = true };

        var executable = Environment.ProcessPath ?? throw new InvalidOperationException("Cannot locate kerneldbg executable.");
        var start = new ProcessStartInfo("/bin/sh") { UseShellExecute = false };
        start.ArgumentList.Add("-c");
        start.ArgumentList.Add("umask 077; log=$1; shift; exec /usr/bin/nohup \"$@\" </dev/null >>\"$log\" 2>&1");
        start.ArgumentList.Add("kerneldbg");
        var logPath = Path.Combine(SessionDirectory, "session.log");
        start.ArgumentList.Add(logPath);
        start.ArgumentList.Add(executable);
        if (Path.GetFileName(executable) == "dotnet") start.ArgumentList.Add(Path.Combine(AppContext.BaseDirectory, "kerneldbg.dll"));
        start.ArgumentList.Add("session-serve");
        using var process = Process.Start(start) ?? throw new InvalidOperationException("Could not launch the session.");
        var elapsed = Stopwatch.StartNew();
        while (elapsed.Elapsed < TimeSpan.FromSeconds(8))
        {
            if (await IsRunningAsync(endpoint, token)) return new { running = true, already_running = process.HasExited };
            await Task.Delay(50, token);
        }
        throw new InvalidOperationException($"Session startup failed. See {logPath}.");
    }

    public static async Task<object> StopAsync(CancellationToken token)
    {
        var endpoint = PrepareDirectory();
        if (!await IsRunningAsync(endpoint, token)) return new { running = false, already_stopped = true };
        using var empty = JsonDocument.Parse("{}");
        var reply = await CallAsync(new SessionRequest("session-stop", empty.RootElement, Directory.GetCurrentDirectory()), token);
        if (reply.ExitCode != 0) throw new InvalidOperationException(reply.Json);

        var elapsed = Stopwatch.StartNew();
        while (File.Exists(endpoint.ToString()) && elapsed.Elapsed < TimeSpan.FromSeconds(60))
            await Task.Delay(100, token);
        if (File.Exists(endpoint.ToString())) throw new TimeoutException("Session cleanup is still in progress.");
        return new { running = false, already_stopped = false };
    }

    public static async Task<SessionReply> CallAsync(SessionRequest request, CancellationToken token)
    {
        using var socket = CreateSocket();
        try { await socket.ConnectAsync(PrepareDirectory(), token); }
        catch (SocketException error) when (error.SocketErrorCode is SocketError.ConnectionRefused or SocketError.AddressNotAvailable or SocketError.AddressFamilyNotSupported)
        {
            throw new InvalidOperationException("No local session is running. Run kerneldbg session-start.", error);
        }
        catch (SocketException error) when (!File.Exists(Path.Combine(SessionDirectory, "session.sock")))
        {
            throw new InvalidOperationException("No local session is running. Run kerneldbg session-start.", error);
        }
        await using var stream = new NetworkStream(socket);
        await WriteFrameAsync(stream, request, MaxRequestBytes, token);
        return await ReadFrameAsync<SessionReply>(stream, MaxReplyBytes, token);
    }

    public static async Task ServeAsync(CommandRegistry registry, CancellationToken token)
    {
        var endpoint = PrepareDirectory();
        using var lease = File.Open(Path.Combine(SessionDirectory, "session.lock"), FileMode.OpenOrCreate,
            FileAccess.ReadWrite, FileShare.ReadWrite);
        if (Flock(lease.SafeFileHandle.DangerousGetHandle().ToInt32(), ExclusiveLock | NonBlockingLock) != 0)
            throw new InvalidOperationException("Another session is running or shutting down.");

        var socketPath = endpoint.ToString();
        File.Delete(socketPath);
        using var listener = CreateSocket();
        using var shutdown = CancellationTokenSource.CreateLinkedTokenSource(token);
        using var logging = LoggerFactory.Create(builder => builder.AddConsole(options =>
            options.LogToStandardErrorThreshold = LogLevel.Trace));
        var clients = new HashSet<Task>();
        try
        {
            await using var host = new KernelDbgAgentHost(logging.CreateLogger<KernelDbgAgentHost>());
            listener.Bind(endpoint);
            listener.Listen(32);
            try
            {
                while (!shutdown.IsCancellationRequested)
                {
                    var client = await listener.AcceptAsync(shutdown.Token);
                    clients.RemoveWhere(task => task.IsCompleted);
                    clients.Add(HandleAsync(client, registry, host, shutdown));
                }
            }
            catch (OperationCanceledException) when (shutdown.IsCancellationRequested) { }
            finally
            {
                shutdown.Cancel();
                await Task.WhenAll(clients);
            }
        }
        finally
        {
            listener.Dispose();
            File.Delete(socketPath);
        }
    }

    private static async Task HandleAsync(Socket socket, CommandRegistry registry, KernelDbgAgentHost host,
        CancellationTokenSource shutdown)
    {
        using (socket)
        await using (var stream = new NetworkStream(socket))
        using (var canceled = CancellationTokenSource.CreateLinkedTokenSource(shutdown.Token))
        {
            try
            {
                SessionRequest request;
                using (var readTimeout = CancellationTokenSource.CreateLinkedTokenSource(shutdown.Token))
                {
                    readTimeout.CancelAfter(TimeSpan.FromSeconds(10));
                    request = await ReadFrameAsync<SessionRequest>(stream, MaxRequestBytes, readTimeout.Token);
                }

                if (request.Command == "session-stop")
                {
                    await WriteFrameAsync(stream, new SessionReply(0, "{}"), MaxReplyBytes, shutdown.Token);
                    shutdown.Cancel();
                    return;
                }

                var closed = WatchClientAsync(stream, canceled);
                try
                {
                    SessionReply reply;
                    try
                    {
                        var command = registry.Get(request.Command);
                        if (command.Local) throw new ArgumentException("Run this command directly.");
                        var inputs = command.Bind(request.Input, request.WorkingDirectory);
                        reply = new(0, await command.InvokeAsync(inputs, host, canceled.Token));
                    }
                    catch (Exception error) { reply = SessionReply.FromError(error); }
                    await WriteFrameAsync(stream, reply, MaxReplyBytes, canceled.Token);
                }
                finally
                {
                    await canceled.CancelAsync();
                    await closed;
                }
            }
            catch (Exception error) when (error is IOException or OperationCanceledException or SocketException or JsonException)
            {
                // A caller may disconnect before sending a request or reading its response.
            }
        }
    }

    private static async Task WatchClientAsync(Stream stream, CancellationTokenSource canceled)
    {
        try
        {
            await stream.ReadExactlyAsync(new byte[1], canceled.Token);
            await canceled.CancelAsync();
        }
        catch (Exception error) when (error is IOException or OperationCanceledException)
        {
            await canceled.CancelAsync();
        }
    }

    private static UnixDomainSocketEndPoint PrepareDirectory()
    {
        if (!OperatingSystem.IsMacOS()) throw new PlatformNotSupportedException("The local session requires macOS.");
        string directory = SessionDirectory;
        if (!Path.IsPathFullyQualified(directory))
            throw new ArgumentException("AKDBG_SESSION_DIR must be an absolute path.");
        Directory.CreateDirectory(directory, PrivateDirectoryMode);
        if (new DirectoryInfo(directory).LinkTarget != null || File.GetUnixFileMode(directory) != PrivateDirectoryMode)
            throw new InvalidOperationException($"Session directory must be a private directory with mode 0700: {directory}");
        return new UnixDomainSocketEndPoint(Path.Combine(directory, "session.sock"));
    }

    private static Socket CreateSocket() => new(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);

    private static async Task<bool> IsRunningAsync(EndPoint endpoint, CancellationToken token)
    {
        using var socket = CreateSocket();
        try { await socket.ConnectAsync(endpoint, token); return true; }
        catch (SocketException error) when (error.SocketErrorCode is SocketError.ConnectionRefused or SocketError.AddressNotAvailable
            || !File.Exists(endpoint.ToString())) { return false; }
    }

    private static async Task WriteFrameAsync<T>(Stream stream, T value, int maximum, CancellationToken token)
    {
        var payload = JsonSerializer.SerializeToUtf8Bytes(value);
        if (payload.Length > maximum) throw new IOException($"Session message exceeds {maximum} bytes.");
        var header = new byte[sizeof(int)];
        BinaryPrimitives.WriteInt32LittleEndian(header, payload.Length);
        await stream.WriteAsync(header, token);
        await stream.WriteAsync(payload, token);
    }

    private static async Task<T> ReadFrameAsync<T>(Stream stream, int maximum, CancellationToken token)
    {
        var header = new byte[sizeof(int)];
        await stream.ReadExactlyAsync(header, token);
        int length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length < 1 || length > maximum) throw new IOException("Invalid session message size.");
        var payload = new byte[length];
        await stream.ReadExactlyAsync(payload, token);
        return JsonSerializer.Deserialize<T>(payload) ?? throw new IOException("Invalid session message.");
    }
}

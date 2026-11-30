using System.Security.Cryptography;

namespace KernelDBG.Infrastructure.Adb;

internal sealed record BridgeDeployment(
    string Serial, string SocketName, byte[] Token, int LocalPort, string RemoteBinary,
    string RemoteToken, string RemoteLog, string RemotePid);

internal static class BridgeDeploymentService
{
    public static async Task<BridgeDeployment> DeployAsync(AdbClient adb, string serial, string localBinary, CancellationToken cancellationToken = default)
    {
        var abi = await adb.GetPropertyAsync(serial, "ro.product.cpu.abi", cancellationToken);
        if (abi != "arm64-v8a") throw new InvalidOperationException($"Unsupported Android ABI {(abi.Length == 0 ? "(unknown)" : abi)}; only arm64-v8a is built");
        await adb.VerifyRootAsync(serial, cancellationToken);
        var node = await adb.RunRootAsync(serial, "if [ -c /dev/akdbg ]; then echo ready; else echo missing; fi", cancellationToken);
        if (node.Stdout.Trim() != "ready")
            throw new InvalidOperationException("/dev/akdbg is missing. Load a compatible akdbg.ko with module-load first.");
        if (!File.Exists(localBinary)) throw new FileNotFoundException("Packaged Android bridge was not found", localBinary);
        await adb.CleanupStaleBridgeArtifactsAsync(serial, cancellationToken);

        var nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(8)).ToLowerInvariant();
        var socket = $"kerneldbg_{nonce}";
        var binary = $"/data/local/tmp/akdbg-bridge-{nonce}";
        var tokenPath = $"/data/local/tmp/.akdbg-token-{nonce}";
        var log = $"/data/local/tmp/akdbg-bridge-{nonce}.log";
        var pid = $"/data/local/tmp/akdbg-bridge-{nonce}.pid";
        var port = 0;
        try
        {
            await using var binaryStream = File.OpenRead(localBinary);
            var expectedHash = Convert.ToHexString(await SHA256.HashDataAsync(binaryStream, cancellationToken)).ToLowerInvariant();
            await adb.PushAsync(serial, localBinary, binary, cancellationToken);
            await adb.HardenRootFileAsync(serial, "0500", binary, cancellationToken);
            if (await adb.RootFileSha256Async(serial, binary, cancellationToken) != expectedHash)
                throw new InvalidOperationException("Android bridge binary failed its post-install SHA-256 verification");
            var token = await adb.CreateRootTokenAsync(serial, tokenPath, cancellationToken);
            await adb.StartRootBridgeAsync(serial, $"{binary} --socket {socket} --token-file {tokenPath} --log-file {log} --pid-file {pid}", cancellationToken);
            port = await adb.ForwardAbstractAsync(serial, socket, cancellationToken);
            return new BridgeDeployment(serial, socket, token, port, binary, tokenPath, log, pid);
        }
        catch (Exception error)
        {
            if (port != 0) await adb.RemoveForwardAsync(serial, port);
            await adb.StopRootBridgeAsync(serial, pid, binary);
            var diagnostics = await adb.ReadRootFileAsync(serial, log);
            await adb.CleanupRootFilesAsync(serial, [binary, tokenPath, log, pid]);
            throw new InvalidOperationException($"{error.Message}{(diagnostics.Length == 0 ? "" : $"\nBridge diagnostics:\n{diagnostics}")}", error);
        }
    }

    public static async Task CleanupAsync(AdbClient adb, BridgeDeployment deployment)
    {
        await adb.RemoveForwardAsync(deployment.Serial, deployment.LocalPort);
        await adb.StopRootBridgeAsync(deployment.Serial, deployment.RemotePid, deployment.RemoteBinary);
        await adb.CleanupRootFilesAsync(deployment.Serial,
            [deployment.RemoteBinary, deployment.RemoteToken, deployment.RemoteLog, deployment.RemotePid]);
    }
}

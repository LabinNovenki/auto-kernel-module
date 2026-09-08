namespace KernelDBG.Mcp.Server.Runtime;

internal sealed record VmTraceTransactionResult(Exception? Error, KernelDbgTraceCleanupResult Cleanup);

internal static class VmTraceTransaction
{
    // Phases are launch/open, breakpoint preparation, trace creation, startup resume, collect/export.
    // Cancellation cannot skip cleanup, including cancellation between create and startup resume.
    internal static async Task<VmTraceTransactionResult> ExecuteAsync(
        IReadOnlyList<Func<CancellationToken, Task>> phases,
        Func<Task<KernelDbgTraceCleanupResult>> cleanup, CancellationToken token)
    {
        Exception? failure = null;
        KernelDbgTraceCleanupResult result;
        try
        {
            foreach (var phase in phases)
            {
                token.ThrowIfCancellationRequested();
                await phase(token).ConfigureAwait(false);
            }
        }
        catch (Exception error) { failure = error; }
        finally
        {
            try { result = await cleanup().ConfigureAwait(false); }
            catch (Exception error) { result = new(false, [], [], [], [$"cleanup_failed: {error.Message}"]); }
        }
        return new(failure, result);
    }
}

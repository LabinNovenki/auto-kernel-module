using KernelDBG.Avalonia.Client.Infrastructure.Protocol;
using KernelDBG.Avalonia.Client.Models;
using KernelDBG.Avalonia.Client.Services;

namespace KernelDBG.Mcp.Server.Runtime;

internal sealed record MemorySearchSnapshot(
    string Id,
    MemorySearchPattern Pattern,
    MemoryReadMethod Method,
    List<MemorySearchResult> Results,
    DateTimeOffset CreatedAt)
{
    public object SyncRoot { get; } = new();
}

public sealed partial class KernelDbgAgentHost
{
    public Task<AddressInfo> QueryAddressAsync(ulong address, CancellationToken cancellationToken)
    {
        EnsureProcessOpen();
        return Session.QueryAddressAsync(address, cancellationToken);
    }

    public Task<MemoryReadResult> ReadMemoryAsync(ulong address, int length, MemoryReadMethod method, CancellationToken cancellationToken)
    {
        EnsureProcessOpen();
        return Session.ReadMemoryAsync(address, length, method, cancellationToken);
    }

    public async Task WriteMemoryAsync(ulong address, byte[] data, bool confirmed, CancellationToken cancellationToken)
    {
        EnsureProcessOpen();
        if (!confirmed) throw new InvalidOperationException("Memory writes require confirm_write=true");
        using var operation = EnterExclusiveOperation("memory write");
        await Session.WriteMemoryAsync(address, data, cancellationToken).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<DisassemblyLine>> DisassembleAsync(
        ulong address, int byteLength, int maximumInstructions,
        MemoryReadMethod method, CancellationToken cancellationToken)
    {
        EnsureProcessOpen();
        if (byteLength is < 4 or > DebugSession.MaximumMemoryReadLength) throw new ArgumentOutOfRangeException(nameof(byteLength));
        if (maximumInstructions is < 1 or > 100_000) throw new ArgumentOutOfRangeException(nameof(maximumInstructions));
        var memory = await Session.ReadMemoryAsync(address, byteLength, method, cancellationToken).ConfigureAwait(false);
        return new DisassemblyService().DisassembleArm64(memory.Data, address, maximumInstructions);
    }

    public async Task<object> MemorySearchFirstAsync(
        string value, MemorySearchValueType valueType, bool hex, MemoryReadMethod method,
        ulong start, ulong endExclusive, bool writableOnly, bool executableOnly,
        int alignment, int maxResults, ulong maxScanBytes, CancellationToken cancellationToken)
    {
        EnsureProcessOpen();
        var pattern = MemorySearchPattern.Parse(value, valueType, hex);
        if (pattern.Length > 256 * 1024)
            throw new ArgumentException("Memory search pattern must not exceed 256 KiB", nameof(value));
        if (_searches.Count >= 16)
            throw new InvalidOperationException("This session already owns 16 memory-search snapshots; clear an old search first");
        alignment = Math.Clamp(alignment, 1, 4096);
        maxResults = Math.Clamp(maxResults, 1, 100_000);
        maxScanBytes = Math.Clamp(maxScanBytes, 1UL, 4UL * 1024 * 1024 * 1024);
        if (endExclusive <= start) throw new ArgumentException("end_exclusive must be greater than start");
        var regions = await Session.ListMemoryRegionsAsync(cancellationToken).ConfigureAwait(false);
        var results = new List<MemorySearchResult>();
        ulong scanned = 0;
        var skipped = 0;
        foreach (var region in regions)
        {
            if (region.End <= start || region.Start >= endExclusive) continue;
            if (method == MemoryReadMethod.Kernel && !region.Readable) continue;
            if (writableOnly && !region.Writable) continue;
            if (executableOnly && !region.Executable) continue;
            var cursor = Math.Max(region.Start, start);
            var end = Math.Min(region.End, endExclusive);
            byte[] tail = [];
            while (cursor < end && results.Count < maxResults && scanned < maxScanBytes)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var length = (int)Math.Min((ulong)(64 * 1024), Math.Min(end - cursor, maxScanBytes - scanned));
                if (length <= 0) break;
                try
                {
                    var read = await Session.ReadMemoryAsync(cursor, length, method, cancellationToken).ConfigureAwait(false);
                    scanned += read.BytesRead;
                    var combined = new byte[tail.Length + read.Data.Length];
                    Buffer.BlockCopy(tail, 0, combined, 0, tail.Length);
                    Buffer.BlockCopy(read.Data, 0, combined, tail.Length, read.Data.Length);
                    var combinedBase = cursor - (ulong)tail.Length;
                    foreach (var offset in FindNewChunkMatches(pattern, tail, combined, combinedBase, alignment))
                    {
                        var address = combinedBase + (ulong)offset;
                        results.Add(new MemorySearchResult(address,
                            combined.AsSpan(offset, pattern.Length).ToArray(), null, region.Permissions, region.Path));
                        if (results.Count >= maxResults) break;
                    }
                    var tailLength = Math.Min(pattern.Length - 1, combined.Length);
                    tail = tailLength <= 0 ? [] : combined[^tailLength..];
                    cursor += (ulong)Math.Max(1, read.Data.Length);
                    if (read.Data.Length < length) cursor = Math.Min(end, cursor + 4096);
                }
                catch (BridgeResponseException error) when (error.Status is not (-3 or -116))
                {
                    skipped++;
                    tail = [];
                    cursor = Math.Min(end, cursor + (ulong)length);
                }
            }
            if (results.Count >= maxResults || scanned >= maxScanBytes) break;
        }
        var id = Guid.NewGuid().ToString("N");
        _searches[id] = new MemorySearchSnapshot(id, pattern, method, results, DateTimeOffset.UtcNow);
        return new
        {
            search_id = id,
            pattern = pattern.DisplayText,
            result_count = results.Count,
            scanned_bytes = scanned,
            skipped_chunks = skipped,
            truncated = results.Count >= maxResults || scanned >= maxScanBytes,
            results = results.Select(ProjectSearchResult).ToArray(),
        };
    }

    public async Task<object> MemorySearchNextAsync(string searchId, int maxResults, CancellationToken cancellationToken)
    {
        EnsureProcessOpen();
        if (!_searches.TryGetValue(searchId, out var snapshot)) throw new KeyNotFoundException($"Memory search {searchId} does not exist");
        maxResults = Math.Clamp(maxResults, 1, 100_000);
        List<MemorySearchResult> previousResults;
        lock (snapshot.SyncRoot) previousResults = snapshot.Results.ToList();
        var next = new List<MemorySearchResult>();
        var skipped = 0;
        foreach (var previous in previousResults)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                var read = await Session.ReadMemoryAsync(previous.Address, snapshot.Pattern.Length, snapshot.Method, cancellationToken).ConfigureAwait(false);
                if (snapshot.Pattern.Matches(read.Data))
                    next.Add(previous with { Previous = previous.Value, Value = read.Data[..snapshot.Pattern.Length] });
            }
            catch (BridgeResponseException error) when (error.Status is not (-3 or -116)) { skipped++; }
            if (next.Count >= maxResults) break;
        }
        lock (snapshot.SyncRoot)
        {
            snapshot.Results.Clear();
            snapshot.Results.AddRange(next);
        }
        return new { search_id = searchId, result_count = next.Count, skipped, results = next.Select(ProjectSearchResult).ToArray() };
    }

    internal static IReadOnlyList<int> FindNewChunkMatches(
        MemorySearchPattern pattern,
        byte[] tail,
        byte[] combined,
        ulong combinedBase,
        int alignment)
        => pattern.FindMatches(combined, combinedBase, alignment)
            .Where(offset => offset + pattern.Length > tail.Length)
            .ToArray();

    public bool ClearMemorySearch(string searchId) => _searches.TryRemove(searchId, out _);
}

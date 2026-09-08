using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using KernelDBG.Avalonia.Client.Models;

namespace KernelDBG.Mcp.Server.Runtime;

/// <summary>One writer per run; event cursors index immutable records, never consume export data.</summary>
internal sealed class DebugRecipeArtifacts : IAsyncDisposable
{
    private readonly object _gate = new();
    private readonly FileStream _events;
    private readonly List<(long Offset, int Length)> _index = [];
    private readonly long _quota;
    private long _bytes;
    private bool _closed;
    private string _eventPath;
    public string DirectoryPath { get; }
    public string EventsPath => _eventPath;
    public string ExportPath => Path.Combine(DirectoryPath, "snapshot.json");
    public int Count { get { lock (_gate) return _index.Count; } }
    public long BytesWritten { get { lock (_gate) return _bytes; } }

    public DebugRecipeArtifacts(DebugRecipe recipe, string runId)
    {
        DirectoryPath = Path.Combine(recipe.OutputDirectory, $"run-{runId}");
        _eventPath = Path.Combine(DirectoryPath, "events.jsonl.partial");
        Directory.CreateDirectory(DirectoryPath);
        Directory.CreateDirectory(Path.Combine(DirectoryPath, "pages"));
        _quota = recipe.DiskQuotaBytes;
        var serializedRecipe = JsonSerializer.Serialize(recipe, DebugRecipeJson.Options);
        _bytes = Encoding.UTF8.GetByteCount(serializedRecipe);
        if (_bytes > _quota) throw new IOException("Job recipe exceeds the disk quota");
        File.WriteAllText(Path.Combine(DirectoryPath, "recipe.json"), serializedRecipe);
        _events = new FileStream(EventsPath, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.Read,
            65536, FileOptions.SequentialScan);
    }

    public void Append(JsonObject evt)
    {
        lock (_gate)
        {
            foreach (var snapshot in evt["snapshots"]?.AsArray() ?? [])
            {
                if (snapshot is not JsonObject page || page["data_base64"]?.GetValue<string>() is not { } encoded) continue;
                var data = Convert.FromBase64String(encoded);
                var hash = Convert.ToHexStringLower(SHA256.HashData(data));
                var file = Path.Combine(DirectoryPath, "pages", hash + ".bin");
                if (!File.Exists(file))
                {
                    CheckQuota(data.Length);
                    using var blob = new FileStream(file + ".partial", FileMode.CreateNew, FileAccess.Write, FileShare.None);
                    blob.Write(data); blob.Flush(true); blob.Close();
                    File.Move(file + ".partial", file);
                    _bytes += data.Length;
                }
                page.Remove("data_base64");
                page["data_ref"] = $"pages/{hash}.bin";
                page["sha256"] = hash;
            }
            var bytes = Encoding.UTF8.GetBytes(evt.ToJsonString() + "\n");
            // Reserve a second metadata copy for snapshot.json while pages remain external.
            CheckQuota(bytes.Length * 2L + _events.Length);
            var offset = _events.Position;
            _events.Write(bytes);
            _events.Flush();
            _index.Add((offset, bytes.Length));
            _bytes += bytes.Length;
        }
    }

    private void CheckQuota(long additional)
    {
        if (_bytes + additional > _quota) throw new IOException("Job disk quota reached; collection stopped before writing an incomplete event");
    }

    public string WriteMaps(int revision, IReadOnlyList<MemoryRegion> maps)
    {
        lock (_gate)
        {
            var relative = $"maps/revision-{revision:D6}.json";
            var path = Path.Combine(DirectoryPath, relative);
            if (File.Exists(path)) return relative;
            var bytes = JsonSerializer.SerializeToUtf8Bytes(maps.Select(region => TraceSchema.ProjectModule(region, maps)).ToArray());
            CheckQuota(bytes.Length);
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            using (var stream = new FileStream(path + ".partial", FileMode.CreateNew, FileAccess.Write, FileShare.None))
            { stream.Write(bytes); stream.Flush(true); }
            File.Move(path + ".partial", path);
            _bytes += bytes.Length;
            return relative;
        }
    }

    public object Page(int cursor, int limit, bool includeSnapshots, string[]? fields)
    {
        lock (_gate)
        {
            if (cursor < 0 || cursor > _index.Count) throw new ArgumentOutOfRangeException(nameof(cursor));
            if (limit is < 1 or > 1000) throw new ArgumentOutOfRangeException(nameof(limit));
            var end = Math.Min(cursor + limit, _index.Count);
            var values = new List<JsonObject>();
            for (var index = cursor; index < end; index++)
            {
                var node = Read(index, includeSnapshots);
                if (fields is { Length: > 0 })
                    foreach (var name in node.Select(item => item.Key).ToArray())
                        if (!fields.Contains(name, StringComparer.Ordinal)) node.Remove(name);
                values.Add(node);
            }
            return new { cursor, next_cursor = end, has_more = end < _index.Count, total = _index.Count,
                page_start = cursor, page_end = end, events = values };
        }
    }

    private JsonObject Read(int index, bool includeSnapshots)
    {
        var record = _index[index];
        using var stream = new FileStream(EventsPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        stream.Position = record.Offset;
        var bytes = new byte[record.Length];
        stream.ReadExactly(bytes);
        var node = JsonNode.Parse(bytes)!.AsObject();
        if (includeSnapshots)
            foreach (var snapshot in node["snapshots"]?.AsArray() ?? [])
                if (snapshot is JsonObject page && page["data_ref"]?.GetValue<string>() is { } relative)
                    page["data_base64"] = Convert.ToBase64String(File.ReadAllBytes(Path.Combine(DirectoryPath, relative)));
        return node;
    }

    public void Complete(JsonObject header, object manifest)
    {
        lock (_gate)
        {
            var serializedManifest = McpJson.Serialize(manifest);
            CheckQuota(_events.Length + Encoding.UTF8.GetByteCount(header.ToJsonString()) + Encoding.UTF8.GetByteCount(serializedManifest) + 256);
            _events.Flush(true);
            _events.Dispose();
            _closed = true;
            var completeEvents = Path.Combine(DirectoryPath, "events.jsonl");
            File.Move(_eventPath, completeEvents);
            _eventPath = completeEvents;
            var pending = ExportPath + ".partial";
            using (var stream = new FileStream(pending, FileMode.Create, FileAccess.Write, FileShare.Read))
            {
                using (var writer = new Utf8JsonWriter(stream))
                {
                    writer.WriteStartObject();
                    foreach (var property in header.Where(property => property.Key != "events"))
                    {
                        writer.WritePropertyName(property.Key);
                        property.Value?.WriteTo(writer);
                        if (property.Value is null) writer.WriteNullValue();
                    }
                    writer.WritePropertyName("events"); writer.WriteStartArray();
                    for (var index = 0; index < _index.Count; index++) Read(index, false).WriteTo(writer);
                    writer.WriteEndArray(); writer.WriteEndObject();
                }
                stream.Flush(true);
            }
            File.Move(pending, ExportPath, true);
            _bytes += new FileInfo(ExportPath).Length;
            File.WriteAllText(Path.Combine(DirectoryPath, "manifest.json.partial"), serializedManifest);
            File.Move(Path.Combine(DirectoryPath, "manifest.json.partial"), Path.Combine(DirectoryPath, "manifest.json"), true);
            File.WriteAllText(Path.Combine(DirectoryPath, "artifacts.complete"), "1\n");
            _bytes += Encoding.UTF8.GetByteCount(serializedManifest) + 2;
        }
    }

    public ValueTask DisposeAsync()
    {
        lock (_gate)
        {
            if (!_closed)
                try { _events.Flush(true); }
                finally { _events.Dispose(); _closed = true; }
        }
        return ValueTask.CompletedTask;
    }
}

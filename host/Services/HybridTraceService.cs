using System.Diagnostics;
using System.Text;
using System.Text.Json;
using KernelDBG.Models;

namespace KernelDBG.Services;

internal sealed record TraceMachineState(
    IReadOnlyList<ulong> Registers,
    ulong Pc,
    ulong Sp,
    ulong Pstate);

internal sealed record TraceMemoryWrite(ulong Address, byte[] Data, byte[]? ExpectedData = null);

internal sealed record TraceBarrier(
    string Kind,
    ulong Address,
    ulong ReturnAddress,
    string Instruction,
    TraceMachineState State,
    IReadOnlyList<TraceMemoryWrite> Writes,
    long InstructionCount);

internal sealed record HybridTraceRequest(
    string? PythonExecutable,
    string ElfPath,
    string OutputPath,
    string ModuleName,
    ulong LoadBias,
    ulong Start,
    ulong End,
    long MaximumInstructions,
    TraceMachineState InitialState);

internal sealed record HybridTraceResult(
    string Reason,
    TraceMachineState State,
    IReadOnlyList<TraceMemoryWrite> Writes,
    long InstructionCount,
    long BytesWritten);

internal sealed class HybridTraceService
{
    private readonly DebugSession _session;

    public HybridTraceService(DebugSession session) => _session = session;

    public async Task<HybridTraceResult> RunAsync(
        HybridTraceRequest request,
        Func<TraceBarrier, CancellationToken, Task<TraceMachineState>> executeBarrier,
        Action<string>? reportStatus,
        CancellationToken cancellationToken)
    {
        using var worker = string.IsNullOrWhiteSpace(request.PythonExecutable)
            ? Cli.PackagedAssets.Extract("kerneldbg-hybrid-worker", executable: true) : null;
        var startInfo = new ProcessStartInfo
        {
            FileName = worker?.Path ?? (string.IsNullOrWhiteSpace(request.PythonExecutable) ? "python3" : request.PythonExecutable),
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        if (worker is null)
        {
            startInfo.ArgumentList.Add("-u");
            startInfo.ArgumentList.Add("-c");
            startInfo.ArgumentList.Add(Cli.PackagedAssets.Read("hybrid_trace_worker.py"));
        }

        using var process = new Process { StartInfo = startInfo };
        if (!process.Start())
            throw new InvalidOperationException("无法启动混合 Trace worker");
        using var cancellationRegistration = cancellationToken.Register(() =>
        {
            try
            {
                if (!process.HasExited) process.Kill(true);
            }
            catch { }
        });
        var stderrTask = process.StandardError.ReadToEndAsync(cancellationToken);

        await WriteMessageAsync(process, new
        {
            elf_path = Path.GetFullPath(request.ElfPath),
            output_path = Path.GetFullPath(request.OutputPath),
            module_name = request.ModuleName,
            load_bias = request.LoadBias,
            start = request.Start,
            end = request.End,
            max_instructions = request.MaximumInstructions,
            initial_state = ToJsonState(request.InitialState),
        }, cancellationToken).ConfigureAwait(false);

        try
        {
            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var line = await process.StandardOutput.ReadLineAsync(cancellationToken).ConfigureAwait(false);
                if (line is null)
                {
                    var stderr = await stderrTask.ConfigureAwait(false);
                    throw new InvalidOperationException($"Trace worker 意外退出。{stderr}".Trim());
                }
                using var document = JsonDocument.Parse(line);
                var root = document.RootElement;
                var eventName = root.GetProperty("event").GetString();
                switch (eventName)
                {
                    case "ready":
                        reportStatus?.Invoke($"ELF 已映射：{root.GetProperty("elf_pages").GetInt32()} 页，等待模拟执行");
                        break;
                    case "read_memory":
                        await HandleMemoryReadAsync(process, root, cancellationToken).ConfigureAwait(false);
                        break;
                    case "barrier":
                    {
                        var barrier = ReadBarrier(root);
                        reportStatus?.Invoke($"关键节点 0x{barrier.Address:x}：{barrier.Instruction}");
                        try
                        {
                            var state = await executeBarrier(barrier, cancellationToken).ConfigureAwait(false);
                            await WriteMessageAsync(process, new
                            {
                                ok = true,
                                registers = state.Registers,
                                pc = state.Pc,
                                sp = state.Sp,
                                pstate = state.Pstate,
                            }, cancellationToken).ConfigureAwait(false);
                        }
                        catch (Exception error)
                        {
                            await WriteMessageAsync(process, new { ok = false, message = error.Message }, CancellationToken.None).ConfigureAwait(false);
                            throw;
                        }
                        break;
                    }
                    case "complete":
                        await process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
                        return new HybridTraceResult(
                            root.GetProperty("reason").GetString() ?? "range_exit",
                            ReadState(root),
                            ReadWrites(root),
                            root.GetProperty("instruction_count").GetInt64(),
                            root.GetProperty("bytes_written").GetInt64());
                    case "fatal":
                        throw new InvalidOperationException(root.GetProperty("message").GetString() ?? "Trace worker 执行失败");
                    default:
                        throw new InvalidDataException($"Trace worker 返回未知事件：{eventName}");
                }
            }
        }
        finally
        {
            if (!process.HasExited)
            {
                try { process.Kill(true); } catch { }
            }
        }
    }

    private async Task HandleMemoryReadAsync(Process process, JsonElement root, CancellationToken cancellationToken)
    {
        var id = root.GetProperty("id").GetInt32();
        try
        {
            var address = root.GetProperty("address").GetUInt64();
            var length = root.GetProperty("length").GetInt32();
            var result = await _session.ReadMemoryAsync(address, length, MemoryReadMethod.Kernel, cancellationToken).ConfigureAwait(false);
            if (result.BytesRead != (uint)length)
                throw new IOException($"读取 0x{address:x} 时发生短读：{result.BytesRead}/{length}");
            await WriteMessageAsync(process, new
            {
                id,
                ok = true,
                data = Convert.ToBase64String(result.Data),
            }, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception error)
        {
            await WriteMessageAsync(process, new { id, ok = false, message = error.Message }, CancellationToken.None).ConfigureAwait(false);
        }
    }

    private static TraceBarrier ReadBarrier(JsonElement root) => new(
        root.GetProperty("kind").GetString() ?? "single_step",
        root.GetProperty("address").GetUInt64(),
        root.GetProperty("return_address").GetUInt64(),
        root.GetProperty("text").GetString() ?? "",
        ReadState(root),
        ReadWrites(root),
        root.GetProperty("instruction_count").GetInt64());

    private static TraceMachineState ReadState(JsonElement root)
    {
        var registers = root.GetProperty("registers").EnumerateArray().Select(value => value.GetUInt64()).ToArray();
        if (registers.Length != 31)
            throw new InvalidDataException("Trace worker 返回的 ARM64 通用寄存器数量不正确");
        return new TraceMachineState(
            registers,
            root.GetProperty("pc").GetUInt64(),
            root.GetProperty("sp").GetUInt64(),
            root.GetProperty("pstate").GetUInt64());
    }

    private static IReadOnlyList<TraceMemoryWrite> ReadWrites(JsonElement root)
    {
        var result = new List<TraceMemoryWrite>();
        foreach (var item in root.GetProperty("writes").EnumerateArray())
        {
            result.Add(new TraceMemoryWrite(
                item.GetProperty("address").GetUInt64(),
                Convert.FromBase64String(item.GetProperty("data").GetString() ?? ""),
                item.TryGetProperty("before", out var before)
                    ? Convert.FromBase64String(before.GetString() ?? "")
                    : null));
        }
        return result;
    }

    private static object ToJsonState(TraceMachineState state) => new
    {
        registers = state.Registers,
        pc = state.Pc,
        sp = state.Sp,
        pstate = state.Pstate,
    };

    private static async Task WriteMessageAsync(Process process, object message, CancellationToken cancellationToken)
    {
        var json = JsonSerializer.Serialize(message);
        await process.StandardInput.WriteLineAsync(json.AsMemory(), cancellationToken).ConfigureAwait(false);
        await process.StandardInput.FlushAsync(cancellationToken).ConfigureAwait(false);
    }
}

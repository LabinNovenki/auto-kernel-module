using System.ComponentModel;
using KernelDBG.Mcp.Server.Runtime;
using ModelContextProtocol.Server;

namespace KernelDBG.Mcp.Server.Tools;

[McpServerToolType]
public static class TraceAndInjectionTools
{
    [McpServerTool, Description("Start an asynchronous hybrid function Trace job. Captures real runtime context, simulates safe ARM64 instructions with Unicorn, falls back to hardware at unsafe nodes, commits state, and writes test_trace.log-compatible output.")]
    public static async Task<string> kerneldbg_trace_start(
        KernelDbgAgentHost host,
        [Description("Absolute local path to the exact AArch64 ELF mapped by the target.")] string elf_path,
        [Description("Absolute local .log output path.")] string output_path,
        [Description("Optional absolute Android output path. Null keeps only the local copy.")] string? device_output_path,
        [Description("Decimal or 0x-prefixed inclusive runtime function start.")] string start_address,
        [Description("Decimal or 0x-prefixed exclusive runtime function end.")] string end_address,
        [Description("Runtime ELF load bias used to map PT_LOAD segments.")] string load_bias,
        [Description("Exact target TID returned by thread_list.")] int tid,
        [Description("Optional decimal start_time_ticks from thread_list, strongly recommended.")] string? thread_start_time_ticks = null,
        [Description("Python executable containing unicorn, capstone and pyelftools.")] string python_executable = "python",
        long maximum_instructions = 1_000_000,
        [Description("Must be true: Trace advances and mutates the real target state.")] bool confirm_execution = false,
        [Description("Must be true when estimated output is at least 256 MiB.")] bool confirm_large_output = false,
        CancellationToken cancellationToken = default)
    {
        ulong? identity = null;
        if (!string.IsNullOrWhiteSpace(thread_start_time_ticks))
            identity = McpJson.Address(thread_start_time_ticks, nameof(thread_start_time_ticks));
        var options = new KernelDbgTraceOptions(
            elf_path, output_path, device_output_path, python_executable,
            start_address, end_address, load_bias, tid, identity,
            maximum_instructions, confirm_execution, confirm_large_output);
        return McpJson.Serialize(await host.StartTraceAsync(options, cancellationToken));
    }

    [McpServerTool, Description("Return the active or most recent Trace job status without waiting.")]
    public static string kerneldbg_trace_status(KernelDbgAgentHost host, string? job_id = null)
        => McpJson.Serialize(host.TraceStatus(job_id));

    [McpServerTool, Description("Wait for a Trace job to complete, fail or cancel, then return its final status.")]
    public static async Task<string> kerneldbg_trace_wait(
        KernelDbgAgentHost host,
        string job_id,
        int timeout_seconds = 600,
        CancellationToken cancellationToken = default)
        => McpJson.Serialize(await host.WaitTraceAsync(job_id,
            TimeSpan.FromSeconds(Math.Clamp(timeout_seconds, 1, 3600)), cancellationToken));

    [McpServerTool, Description("Request cancellation of a Trace job. The server attempts to clear temporary breakpoints and resume every owned stop.")]
    public static string kerneldbg_trace_cancel(KernelDbgAgentHost host, string job_id)
        => McpJson.Serialize(host.CancelTrace(job_id));

    [McpServerTool, Description("Experimental dynamic-library injection into the open process. Requires confirm_injection=true. Only known_pc=0 is currently safe; the main thread must be running and blocked in a syscall.")]
    public static async Task<string> kerneldbg_library_inject(
        KernelDbgAgentHost host,
        [Description("Absolute .so path on the Android device.")] string device_so_path,
        [Description("Known stopped PC, or 0 to let the bridge inspect /proc/<pid>/syscall.")] string known_pc = "0",
        bool confirm_injection = false,
        int timeout_seconds = 30,
        CancellationToken cancellationToken = default)
        => McpJson.Serialize(await host.InjectLibraryAsync(device_so_path,
            McpJson.Address(known_pc, nameof(known_pc)), confirm_injection,
            TimeSpan.FromSeconds(Math.Clamp(timeout_seconds, 1, 120)), cancellationToken));
}

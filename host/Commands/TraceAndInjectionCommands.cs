using System.ComponentModel;
using KernelDBG.Cli.Runtime;

namespace KernelDBG.Cli.Commands;

public static class TraceAndInjectionCommands
{
    [CliCommand, Description("Start an asynchronous hybrid function Trace job. Captures real runtime context, simulates safe ARM64 instructions with Unicorn, falls back to hardware at unsafe nodes, commits state, and writes test_trace.log-compatible output.")]
    public static async Task<string> trace_start(
        KernelDbgAgentHost host,
        [LocalPath, Description("Local path to the exact AArch64 ELF mapped by the target.")] string elf_path,
        [LocalPath, Description("Local .log output path.")] string output_path,
        [Description("Optional absolute Android output path. Null keeps only the local copy.")] string? device_output_path,
        [Description("Decimal or 0x-prefixed inclusive runtime function start.")] string start_address,
        [Description("Decimal or 0x-prefixed exclusive runtime function end.")] string end_address,
        [Description("Runtime ELF load bias used to map PT_LOAD segments.")] string load_bias,
        [Description("Exact target TID returned by thread-list.")] int tid,
        [Description("Optional decimal start_time_ticks from thread-list, strongly recommended.")] string? thread_start_time_ticks = null,
        [Description("Optional Python executable override for development. The published CLI uses its bundled worker by default.")] string? python_executable = null,
        long maximum_instructions = 1_000_000,
        [Description("Must be true: Trace advances and mutates the real target state.")] bool confirm_execution = false,
        [Description("Must be true when estimated output is at least 256 MiB.")] bool confirm_large_output = false,
        CancellationToken cancellationToken = default)
    {
        ulong? identity = null;
        if (!string.IsNullOrWhiteSpace(thread_start_time_ticks))
            identity = DebugJson.Address(thread_start_time_ticks, nameof(thread_start_time_ticks));
        var options = new KernelDbgTraceOptions(
            elf_path, output_path, device_output_path, python_executable,
            start_address, end_address, load_bias, tid, identity,
            maximum_instructions, confirm_execution, confirm_large_output);
        return DebugJson.Serialize(await host.StartTraceAsync(options, cancellationToken));
    }

    [CliCommand, Description("Return the active or most recent Trace job status without waiting.")]
    public static string trace_status(KernelDbgAgentHost host, string? job_id = null)
        => DebugJson.Serialize(host.TraceStatus(job_id));

    [CliCommand, Description("Wait for a Trace job to complete, fail or cancel, then return its final status.")]
    public static async Task<string> trace_wait(
        KernelDbgAgentHost host,
        string job_id,
        int timeout_seconds = 600,
        CancellationToken cancellationToken = default)
        => DebugJson.Serialize(await host.WaitTraceAsync(job_id,
            TimeSpan.FromSeconds(Math.Clamp(timeout_seconds, 1, 3600)), cancellationToken));

    [CliCommand, Description("Request cancellation of a Trace job. The server attempts to clear temporary breakpoints and resume every owned stop.")]
    public static string trace_cancel(KernelDbgAgentHost host, string job_id)
        => DebugJson.Serialize(host.CancelTrace(job_id));

    [CliCommand, Description("Experimental dynamic-library injection into the open process. Requires confirm_injection=true. Only known_pc=0 is currently safe; the main thread must be running and blocked in a syscall.")]
    public static async Task<string> library_inject(
        KernelDbgAgentHost host,
        [Description("Absolute .so path on the Android device.")] string device_so_path,
        [Description("Known stopped PC, or 0 to let the bridge inspect /proc/<pid>/syscall.")] string known_pc = "0",
        bool confirm_injection = false,
        int timeout_seconds = 30,
        CancellationToken cancellationToken = default)
        => DebugJson.Serialize(await host.InjectLibraryAsync(device_so_path,
            DebugJson.Address(known_pc, nameof(known_pc)), confirm_injection,
            TimeSpan.FromSeconds(Math.Clamp(timeout_seconds, 1, 120)), cancellationToken));
}

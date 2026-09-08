using System.ComponentModel;
using KernelDBG.Mcp.Server.Runtime;
using ModelContextProtocol.Server;

namespace KernelDBG.Mcp.Server.Tools;

[McpServerToolType]
public static class JobTools
{
    [McpServerTool, Description("Start a cancellable, file-first debug recipe job and immediately return job_id/run_id. recipe_json is a strict snake_case declarative JSON object (format_version=1): target launch/attach, stages, named breakpoints and capture_profile, limits, output_directory, permissions. Unknown fields, scripts, memory/register mutation actions are rejected. Requires confirm_execution=true and confirm_trace=true. Runs retain/resume their target after cleanup.")]
    public static string kerneldbg_job_start(KernelDbgAgentHost host, string recipe_json, bool confirm_execution = false, bool confirm_trace = false)
        => McpJson.Serialize(host.StartDebugJob(DebugRecipeJson.Parse(recipe_json), confirm_execution, confirm_trace));

    [McpServerTool, Description("Return job state, run artifacts, new event count since_cursor, integrity, resources, cleanup and next_action. Does not wait for completion.")]
    public static string kerneldbg_job_status(KernelDbgAgentHost host, string job_id, int since_cursor = 0)
        => McpJson.Serialize(host.DebugJobStatus(job_id, since_cursor));

    [McpServerTool, Description("Read immutable job event pages using an explicit zero-based cursor. Repeated reads do not consume events. fields selects top-level fields; page bytes are omitted unless include_snapshots=true.")]
    public static string kerneldbg_job_events(KernelDbgAgentHost host, string job_id, int cursor = 0, int limit = 100,
        bool include_snapshots = false, string[]? fields = null)
        => McpJson.Serialize(host.DebugJobEvents(job_id, cursor, limit, include_snapshots, fields));

    [McpServerTool, Description("Return the completed job's v2 snapshot.json, events.jsonl and manifest paths. Binary snapshots use relative SHA-256 page references. Export is prepared by the background job; this call never blocks or inlines pages.")]
    public static string kerneldbg_job_export(KernelDbgAgentHost host, string job_id)
        => McpJson.Serialize(host.DebugJobExport(job_id));

    [McpServerTool, Description("Request job cancellation immediately. Poll status until terminal to inspect idempotent cleanup and any remaining owned stops/breakpoints/watches.")]
    public static string kerneldbg_job_cancel(KernelDbgAgentHost host, string job_id)
        => McpJson.Serialize(host.CancelDebugJob(job_id));

    [McpServerTool, Description("Start a new run of the same completed recipe with replay failure repair requests, each containing replay_failure_id, trigger breakpoint name and requests memory windows. Creates a new run and snapshot_revision, preserving the prior run and process/address identity. Requires explicit execution and trace confirmation.")]
    public static string kerneldbg_job_repair(KernelDbgAgentHost host, string job_id, string repair_requests_json,
        bool confirm_execution = false, bool confirm_trace = false)
        => McpJson.Serialize(host.RepairDebugJob(job_id, repair_requests_json, confirm_execution, confirm_trace));
}

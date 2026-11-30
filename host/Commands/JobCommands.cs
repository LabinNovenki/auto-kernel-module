using System.ComponentModel;
using KernelDBG.Cli.Runtime;

namespace KernelDBG.Cli.Commands;

public static class JobCommands
{
    [CliCommand, Description("Start a cancellable, file-first debug recipe job and immediately return job_id/run_id. Supply recipe_path or recipe_json for a strict snake_case declarative JSON object (format_version=1): target launch/attach, stages, named breakpoints and capture_profile, limits, output_directory, permissions. Unknown fields, scripts, memory/register mutation actions are rejected. Requires confirm_execution=true and confirm_trace=true. Runs retain/resume their target after cleanup.")]
    public static async Task<string> job_start(KernelDbgAgentHost host, string? recipe_json = null,
        [LocalPath] string? recipe_path = null, bool confirm_execution = false, bool confirm_trace = false,
        CancellationToken cancellationToken = default)
    {
        if ((recipe_json is null) == (recipe_path is null))
            throw new ArgumentException("Provide exactly one of recipe_json and recipe_path.");
        var json = recipe_json ?? await File.ReadAllTextAsync(recipe_path!, cancellationToken);
        return DebugJson.Serialize(host.StartDebugJob(DebugRecipeJson.Parse(json), confirm_execution, confirm_trace));
    }

    [CliCommand, Description("Return job state, run artifacts, new event count since_cursor, integrity, resources, cleanup and next_action. Does not wait for completion.")]
    public static string job_status(KernelDbgAgentHost host, string job_id, int since_cursor = 0)
        => DebugJson.Serialize(host.DebugJobStatus(job_id, since_cursor));

    [CliCommand, Description("Read immutable job event pages using an explicit zero-based cursor. Repeated reads do not consume events. fields selects top-level fields; page bytes are omitted unless include_snapshots=true.")]
    public static string job_events(KernelDbgAgentHost host, string job_id, int cursor = 0, int limit = 100,
        bool include_snapshots = false, string[]? fields = null)
        => DebugJson.Serialize(host.DebugJobEvents(job_id, cursor, limit, include_snapshots, fields));

    [CliCommand, Description("Return the completed job's v2 snapshot.json, events.jsonl and manifest paths. Binary snapshots use relative SHA-256 page references. Export is prepared by the background job; this call never blocks or inlines pages.")]
    public static string job_export(KernelDbgAgentHost host, string job_id)
        => DebugJson.Serialize(host.DebugJobExport(job_id));

    [CliCommand, Description("Request job cancellation immediately. Poll status until terminal to inspect idempotent cleanup and any remaining owned stops/breakpoints/watches.")]
    public static string job_cancel(KernelDbgAgentHost host, string job_id)
        => DebugJson.Serialize(host.CancelDebugJob(job_id));

    [CliCommand, Description("Start a new run of the same completed recipe with replay failure repair requests, each containing replay_failure_id, trigger breakpoint name and requests memory windows. Creates a new run and snapshot_revision, preserving the prior run and process/address identity. Requires explicit execution and trace confirmation.")]
    public static string job_repair(KernelDbgAgentHost host, string job_id, string repair_requests_json,
        bool confirm_execution = false, bool confirm_trace = false)
        => DebugJson.Serialize(host.RepairDebugJob(job_id, repair_requests_json, confirm_execution, confirm_trace));
}

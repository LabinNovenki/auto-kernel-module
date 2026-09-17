using System.Text.Json;
using System.Text.Json.Serialization;

namespace KernelDBG.Mcp.Server.Runtime;

public sealed record DebugRecipe(
    string Name, string OutputDirectory, DebugRecipeTarget Target, DebugRecipeStage[] Stages,
    DebugRecipePermissions Permissions, int FormatVersion = 1, string? DeviceSerial = null,
    int MaxEvents = 5000, int MaxDurationMs = 300000, int StartupTimeoutSeconds = 30,
    string TargetExitPolicy = "complete", string CleanupPolicy = "resume_and_retain",
    long DiskQuotaBytes = 1024L * 1024 * 1024, DebugRepairRequest[]? Repairs = null,
    string? ParentRunId = null, int SnapshotRevision = 1);

public sealed record DebugRecipeTarget(string Mode, KernelDbgLaunchProfile? Launch = null,
    int? Pid = null, string? ProcessStartTimeTicks = null, string? ProcessName = null);
public sealed record DebugRecipePermissions(bool AllowExecution = false,
    bool AllowMemoryWrite = false, bool AllowRegisterWrite = false);
public sealed record DebugRecipeStage(string Name, DebugRecipeBreakpoint[] Breakpoints,
    string? Trigger = null, int TriggerHits = 1, int MaxDurationMs = 30000,
    bool ClearPrevious = true);
public sealed record DebugRecipeBreakpoint(string Name, KernelDbgBreakpointSpec Location,
    string CaptureProfile = "dispatch-lite", KernelDbgMemorySnapshotSpec[]? Memory = null,
    string[]? Registers = null, string? Role = null);
public sealed record DebugRepairRequest(string ReplayFailureId, string Trigger,
    KernelDbgMemorySnapshotSpec[] Requests);

public static class DebugRecipeJson
{
    public static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        PropertyNameCaseInsensitive = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        WriteIndented = true,
        MaxDepth = 32,
    };

    public static DebugRecipe Parse(string json)
    {
        if (json.Length > 1024 * 1024) throw new ArgumentException("recipe_json exceeds 1 MiB");
        var recipe = JsonSerializer.Deserialize<DebugRecipe>(json, Options)
            ?? throw new ArgumentException("recipe_json must be an object");
        Validate(recipe);
        return recipe;
    }

    public static void Validate(DebugRecipe recipe)
    {
        if (recipe.FormatVersion != 1) throw new ArgumentException("Unsupported recipe format_version; expected 1");
        if (string.IsNullOrWhiteSpace(recipe.Name) || recipe.Name.Length > 128) throw new ArgumentException("recipe name is required (1..128 characters)");
        if (string.IsNullOrWhiteSpace(recipe.OutputDirectory) || !Path.IsPathFullyQualified(recipe.OutputDirectory))
            throw new ArgumentException("output_directory must be absolute");
        if (recipe.Permissions is null || !recipe.Permissions.AllowExecution)
            throw new ArgumentException("Recipe requires permissions.allow_execution=true");
        if (recipe.Permissions.AllowMemoryWrite || recipe.Permissions.AllowRegisterWrite)
            throw new NotSupportedException("Recipes contain no memory/register mutation actions; keep those permissions false and use explicitly confirmed mutation tools");
        if (recipe.Target is null || recipe.Target.Mode is not ("launch" or "attach")) throw new ArgumentException("target.mode must be launch or attach");
        if (recipe.Target.Mode == "launch")
        {
            if (recipe.Target.Launch is not { StartupStop: true, OpenProcess: true } launch)
                throw new ArgumentException("launch requires launch profile with startup_stop=true and open_process=true");
            ValidateExecutable(launch.Executable);
            if (launch.PauseAt is not ("exec" or "user_entry")) throw new ArgumentException("pause_at must be exec or user_entry");
            if (launch.CleanupExisting) throw new ArgumentException("recipe launch cleanup_existing is not allowed; jobs own only their launched target");
            if (recipe.Target.Pid is not null || recipe.Target.ProcessName is not null || recipe.Target.ProcessStartTimeTicks is not null)
                throw new ArgumentException("launch target must not contain attach selectors");
        }
        else
        {
            if (recipe.Target.Launch is not null || (recipe.Target.Pid is null) == string.IsNullOrWhiteSpace(recipe.Target.ProcessName))
                throw new ArgumentException("attach requires exactly one of pid or process_name");
            if (recipe.Target.Pid is <= 1) throw new ArgumentException("target.pid must be greater than 1");
            if (recipe.Target.ProcessStartTimeTicks is { } ticks && (!ulong.TryParse(ticks, out var identity) || identity == 0))
                throw new ArgumentException("process_start_time_ticks must be a nonzero decimal string");
        }
        if (recipe.TargetExitPolicy is not ("complete" or "fail")) throw new ArgumentException("target_exit_policy must be complete or fail");
        if (recipe.CleanupPolicy != "resume_and_retain") throw new NotSupportedException("cleanup_policy currently supports resume_and_retain only");
        if (recipe.MaxEvents is < 1 or > 99999 || recipe.MaxDurationMs is < 1 or > 3590000 || recipe.StartupTimeoutSeconds is < 1 or > 300)
            throw new ArgumentException("Invalid recipe event/duration/startup limits");
        if (recipe.DiskQuotaBytes is < 1048576 or > 107374182400) throw new ArgumentException("disk_quota_bytes must be between 1 MiB and 100 GiB");
        if (recipe.SnapshotRevision < 1) throw new ArgumentException("snapshot_revision must be positive");
        if (recipe.Stages is not { Length: > 0 and <= 32 }) throw new ArgumentException("stages must contain 1..32 items");
        var names = new HashSet<string>(StringComparer.Ordinal);
        var stageNames = new HashSet<string>(StringComparer.Ordinal);
        foreach (var stage in recipe.Stages)
        {
            if (stage is null || string.IsNullOrWhiteSpace(stage.Name) || !stageNames.Add(stage.Name)) throw new ArgumentException("stage names must be nonempty and unique");
            if (stage.Breakpoints is not { Length: > 0 and <= BreakpointLimits.BatchRequestSize }) throw new ArgumentException("each stage must contain 1..64 breakpoints");
            if (stage.TriggerHits < 1 || stage.TriggerHits > recipe.MaxEvents || stage.MaxDurationMs is < 1 or > 3600000)
                throw new ArgumentException("Invalid stage trigger_hits/max_duration_ms");
            foreach (var breakpoint in stage.Breakpoints)
            {
                if (breakpoint is null || string.IsNullOrWhiteSpace(breakpoint.Name) || !names.Add(breakpoint.Name)) throw new ArgumentException("breakpoint names must be globally unique");
                if (breakpoint.Location is null) throw new ArgumentException("breakpoint.location is required");
                _ = McpJson.Address(breakpoint.Location.Address, "address");
                if (breakpoint.CaptureProfile is not ("dispatch-lite" or "entry-full" or "external-call" or "repair-page"))
                    throw new ArgumentException("Unsupported capture_profile");
                if (breakpoint.Role is not (null or "dispatcher" or "handler" or "external-call")) throw new ArgumentException("role must be dispatcher, handler or external-call");
                if (breakpoint.Registers is { } registers && registers.Any(name => !IsRegister(name))) throw new ArgumentException("registers must contain x0..x30");
                ValidateMemory(breakpoint.Memory ?? []);
            }
            if (stage.Trigger is not null && !stage.Breakpoints.Any(item => item.Name == stage.Trigger))
                throw new ArgumentException("stage trigger must name a breakpoint in that stage");
        }
        foreach (var repair in recipe.Repairs ?? [])
        {
            if (repair is null || string.IsNullOrWhiteSpace(repair.ReplayFailureId) ||
                recipe.Stages.SelectMany(stage => stage.Breakpoints).Count(breakpoint => MatchesRepairTrigger(breakpoint, repair.Trigger)) != 1)
                throw new ArgumentException("repair requires replay_failure_id and an unambiguous breakpoint name or module+0xRVA trigger");
            if (repair.Requests is not { Length: > 0 and <= 32 }) throw new ArgumentException("repair requests must contain 1..32 memory windows");
            ValidateMemory(repair.Requests);
        }
        if ((recipe.Repairs?.Sum(request => request.Requests.Length) ?? 0) > 128) throw new ArgumentException("repair total is limited to 128 windows");
        foreach (var breakpoint in recipe.Stages.SelectMany(stage => stage.Breakpoints))
        {
            var effective = new List<KernelDbgMemorySnapshotSpec>();
            if (breakpoint.CaptureProfile == "entry-full") effective.AddRange([new(Base: "sp", Length: 4096), new(Base: "tpidr_el0", Length: 4096), new(Base: "pc", Length: 4096)]);
            if (breakpoint.CaptureProfile == "external-call") effective.Add(new(Base: "sp", Length: 4096));
            effective.AddRange(breakpoint.Memory ?? []);
            effective.AddRange((recipe.Repairs ?? []).Where(repair => MatchesRepairTrigger(breakpoint, repair.Trigger)).SelectMany(repair => repair.Requests));
            ValidateMemory(effective);
        }
    }

    private static void ValidateExecutable(string executable)
    {
        if (string.IsNullOrWhiteSpace(executable) || !(executable.StartsWith("/data/local/tmp/", StringComparison.Ordinal) || executable.StartsWith("/data/adb/", StringComparison.Ordinal)) ||
            executable.Split('/').Any(part => part is "." or "..") || executable.Any(char.IsControl))
            throw new ArgumentException("launch executable must be a native target under /data/local/tmp or /data/adb");
        var name = executable.Split('/')[^1].ToLowerInvariant();
        if (name is "sh" or "bash" or "dash" or "zsh" or "busybox" or "toybox" || name.StartsWith("python") || name is "node" or "perl" or "ruby" ||
            new[] { ".sh", ".py", ".js", ".ps1", ".bat", ".cmd" }.Any(name.EndsWith))
            throw new ArgumentException("recipe launch does not allow shell/script interpreters or script files");
    }

    internal static bool IsRegister(string name) => name is not null && name.StartsWith('x') && int.TryParse(name[1..], out var index) && index is >= 0 and <= 30;

    internal static bool MatchesRepairTrigger(DebugRecipeBreakpoint breakpoint, string trigger)
    {
        if (trigger == breakpoint.Name) return true;
        var separator = trigger?.LastIndexOf('+') ?? -1;
        if (separator <= 0 || breakpoint.Location.AddressMode != "module_relative" || breakpoint.Location.Module is not { } module) return false;
        try
        {
            return (trigger![..separator] == module || trigger[..separator] == module.Split('/')[^1]) &&
                McpJson.Address(trigger[(separator + 1)..], "trigger") == McpJson.Address(breakpoint.Location.Address, "address");
        }
        catch (ArgumentException) { return false; }
    }

    internal static void ValidateMemory(IReadOnlyList<KernelDbgMemorySnapshotSpec> memory)
    {
        if (memory.Count > 32) throw new ArgumentException("Maximum 32 memory windows per breakpoint");
        long total = 0;
        foreach (var request in memory)
        {
            if (request is null || (request.Address is null) == (request.Base is null)) throw new ArgumentException("memory request requires exactly one of address or base");
            if (request.Address is not null) _ = McpJson.Address(request.Address, "address");
            if (request.Base is not null && !IsRegister(request.Base) && request.Base is not ("pc" or "sp" or "tpidr_el0"))
                throw new ArgumentException("memory base must be x0..x30, pc, sp or tpidr_el0");
            if (request.Before < 0 || request.After < 0 || request.Length is < 1 or > 262144 || (long)request.Before + request.After > 262144)
                throw new ArgumentException("memory windows are limited to 256 KiB");
            if (request.Length is not null && (request.Before != 0 || request.After != 0))
                throw new ArgumentException("Specify length or before/after, not both");
            if (request.PointerOffsets is { Length: > 4 }) throw new ArgumentException("pointer chain depth is limited to 4");
            total += (request.Length ?? (request.Before + request.After == 0 ? 4096 : request.Before + request.After)) + (request.PointerOffsets?.Length ?? 0) * 8L;
        }
        if (total > 4L * 1024 * 1024) throw new ArgumentException("Total memory capture per profile is limited to 4 MiB including pointer reads");
    }
}

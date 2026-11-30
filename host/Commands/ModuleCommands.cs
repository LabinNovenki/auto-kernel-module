using System.ComponentModel;
using System.Text.Json;
using KernelDBG.Cli.Modules;
using KernelDBG.Cli.Runtime;

namespace KernelDBG.Cli.Commands;

internal static class ModuleCommands
{
    [CliCommand(local: true), Description("Read the Android kernel release, architecture, root status and /dev/akdbg availability. No module is required.")]
    public static async Task<string> device_probe(string? serial = null, CancellationToken cancellationToken = default)
        => DebugJson.Serialize(await (await ModuleDevice.OpenAsync(serial, cancellationToken)).ProbeAsync(cancellationToken));

    [CliCommand(local: true), Description("List supported kernel targets and ABI versions from the built-in catalog.")]
    public static string module_catalog() => PackagedAssets.Read("kernel-modules.json");

    [CliCommand(local: true), Description("List the kernel modules currently loaded on the device.")]
    public static async Task<string> module_list(string? serial = null, CancellationToken cancellationToken = default)
        => DebugJson.Serialize(await (await ModuleDevice.OpenAsync(serial, cancellationToken)).ListAsync(cancellationToken));

    [CliCommand, Description("Load a local AArch64 kernel module through ADB. Use force_reload=true to replace a loaded instance.")]
    public static async Task<string> module_load(KernelDbgAgentHost host, [LocalPath] string path, string? serial = null,
        bool force_reload = false, int dmesg_lines = 30, CancellationToken cancellationToken = default)
        => DebugJson.Serialize(await host.RunModuleMutationAsync(async () =>
            await (await ModuleDevice.OpenAsync(serial, cancellationToken)).LoadAsync(path, force_reload, dmesg_lines, cancellationToken),
            cancellationToken));

    [CliCommand, Description("Unload a kernel module by its kernel name.")]
    public static async Task<string> module_unload(KernelDbgAgentHost host, string name, string? serial = null,
        int dmesg_lines = 30, CancellationToken cancellationToken = default)
        => DebugJson.Serialize(await host.RunModuleMutationAsync(async () =>
            await (await ModuleDevice.OpenAsync(serial, cancellationToken)).UnloadAsync(name, dmesg_lines, cancellationToken),
            cancellationToken));

    [CliCommand(local: true), Description("List the kernel environments available from the build service.")]
    public static async Task<string> module_environments(CommandContext context, string? server = null, [LocalPath] string? config = null,
        bool no_tunnel = false, CancellationToken cancellationToken = default)
        => DebugJson.Serialize(await ModuleBuild.Create(context.WorkingDirectory, config, server, no_tunnel, false)
            .EnvironmentsAsync(cancellationToken));

    [CliCommand(local: true), Description("Download the build service's kernel headers archive for an environment.")]
    public static async Task<string> module_headers(CommandContext context, string env, [LocalPath] string? output = null,
        string? server = null, [LocalPath] string? config = null, bool no_tunnel = false, CancellationToken cancellationToken = default)
        => DebugJson.Serialize(await ModuleBuild.Create(context.WorkingDirectory, config, server, no_tunnel, false)
            .HeadersAsync(context.WorkingDirectory, env, output, cancellationToken));

    [CliCommand(local: true), Description("Package a module source directory and download the .ko from the remote build service.")]
    public static async Task<string> module_build(CommandContext context, [LocalPath] string module_dir, string env,
        [LocalPath] string? output = null, string? server = null, [LocalPath] string? config = null,
        bool no_tunnel = false, bool verbose = false, CancellationToken cancellationToken = default)
        => DebugJson.Serialize(await ModuleBuild.Create(context.WorkingDirectory, config, server, no_tunnel, verbose)
            .BuildAsync(module_dir, env, output, cancellationToken));

    [CliCommand, Description("Compile a module remotely and load the resulting .ko on the rooted Android device.")]
    public static async Task<string> module_build_install(KernelDbgAgentHost host, CommandContext context, [LocalPath] string module_dir,
        string env, [LocalPath] string? output = null, string? server = null, [LocalPath] string? config = null, bool no_tunnel = false,
        bool verbose = false, string? serial = null, bool force_reload = false, int dmesg_lines = 30,
        CancellationToken cancellationToken = default)
    {
        var build = await ModuleBuild.Create(context.WorkingDirectory, config, server, no_tunnel, verbose)
            .BuildAsync(module_dir, env, output, cancellationToken);
        var deployment = await host.RunModuleMutationAsync(async () =>
            await (await ModuleDevice.OpenAsync(serial, cancellationToken)).LoadAsync(build.Path, force_reload, dmesg_lines, cancellationToken),
            cancellationToken);
        return DebugJson.Serialize(new { build, deployment });
    }
}

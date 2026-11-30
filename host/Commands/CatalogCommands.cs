using System.ComponentModel;
using KernelDBG.Cli.Modules;
using KernelDBG.Cli.Runtime;

namespace KernelDBG.Cli.Commands;

internal static class CatalogCommands
{
    [CliCommand(local: true), Description("Check kernel UAPI/ioctl parity and optionally validate built catalog modules, including 5.10 CFI.")]
    public static string module_check_contracts(CommandContext context, [LocalPath] string? repository = null,
        [LocalPath] string? manifest = null, bool modules = false)
    {
        string root = repository ?? context.WorkingDirectory;
        var catalog = ModuleCatalog.Read(manifest ?? Path.Combine(root, "kernel-modules.json"));
        var contracts = catalog.CheckContracts(root);
        return DebugJson.Serialize(new
        {
            contracts,
            modules = modules ? catalog.Modules.Select(target =>
                catalog.CheckModule(ModuleCatalog.SourcePath(root, target.ModuleFile), target)).ToArray() : null,
        });
    }

    [CliCommand(local: true), Description("Check an AArch64 kernel module for SIMD/FP instructions with llvm-objdump.")]
    public static async Task<string> module_check_codegen([LocalPath] string path, [LocalPath] string? objdump = null,
        CancellationToken cancellationToken = default)
        => DebugJson.Serialize(await ModuleCatalog.CheckCodegenAsync(path, objdump, cancellationToken));

    [CliCommand(local: true), Description("Build or download headers for selected catalog targets (default all). Validate modules before replacing existing .ko files.")]
    public static async Task<string> module_build_catalog(CommandContext context, string[]? ids = null,
        [LocalPath] string? repository = null, [LocalPath] string? manifest = null, bool headers = false, bool dry_run = false,
        string? server = null, [LocalPath] string? config = null, bool no_tunnel = false, bool verbose = false,
        [LocalPath] string? objdump = null, CancellationToken cancellationToken = default)
    {
        string root = repository ?? context.WorkingDirectory;
        var catalog = ModuleCatalog.Read(manifest ?? Path.Combine(root, "kernel-modules.json"));
        catalog.CheckContracts(root);
        var targets = ids is null ? catalog.Modules : catalog.Modules.Where(target => ids.Contains(target.Id, StringComparer.Ordinal)).ToArray();
        var unknown = (ids ?? []).Except(targets.Select(target => target.Id), StringComparer.Ordinal).ToArray();
        if (unknown.Length != 0 || targets.Length == 0)
            throw new ArgumentException($"No selected targets or unknown ids: {string.Join(", ", unknown)}.");
        var build = dry_run ? null : ModuleBuild.Create(root, config, server, no_tunnel, verbose);
        var results = new List<object>();
        foreach (var target in targets)
        {
            var source = ModuleCatalog.SourcePath(root, target.ProjectDirectory);
            var output = headers ? Path.Combine(root, "kernel-headers", target.Id, "kernel-headers.tar.gz")
                : ModuleCatalog.SourcePath(root, target.ModuleFile);
            if (dry_run)
            {
                results.Add(new { target.Id, source, output, headers });
                continue;
            }
            if (headers)
            {
                results.Add(await build!.HeadersAsync(root, target.Id, output, cancellationToken));
                continue;
            }
            var staged = Path.Combine(Path.GetDirectoryName(output)!, $".{Path.GetFileName(output)}.{Guid.NewGuid():N}.pending");
            try
            {
                var artifact = await build!.BuildAsync(source, target.Id, staged, cancellationToken);
                var validation = catalog.CheckModule(staged, target);
                var codegen = await ModuleCatalog.CheckCodegenAsync(staged, objdump, cancellationToken);
                cancellationToken.ThrowIfCancellationRequested();
                File.Move(staged, output, overwrite: true);
                results.Add(new { target.Id, build = artifact with { Path = output },
                    validation = validation with { Path = output }, codegen = codegen with { Path = output } });
            }
            finally { File.Delete(staged); }
        }
        return DebugJson.Serialize(results);
    }
}

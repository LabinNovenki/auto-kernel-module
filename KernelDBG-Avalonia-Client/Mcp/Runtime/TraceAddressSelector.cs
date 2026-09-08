using System.Text.RegularExpressions;
using KernelDBG.Avalonia.Client.Models;

namespace KernelDBG.Mcp.Server.Runtime;

internal static class TraceAddressSelector
{
    internal static IReadOnlyList<MemoryRegion> Select(KernelDbgBreakpointSpec spec, IReadOnlyList<MemoryRegion> regions)
    {
        IEnumerable<MemoryRegion> selected = regions;
        if (spec.RegionAlias is not null)
            selected = selected.Where(region => Alias(region, regions) == spec.RegionAlias ||
                $"{region.Device}:{region.Inode}:{region.Start:x}:{region.Offset:x}" == spec.RegionAlias);
        else if (!string.IsNullOrWhiteSpace(spec.Module))
        {
            var pattern = spec.Module;
            var mode = spec.ModuleMatch ?? (pattern.Contains('/') ? "exact" : "basename");
            if (pattern.Length > 512) throw new ArgumentException("module selector is limited to 512 characters");
            selected = mode switch
            {
                "exact" => selected.Where(region => region.Path == pattern),
                "basename" => selected.Where(region => Path.GetFileName(region.Path.Replace(" (deleted)", "")) == pattern),
                "glob" => FilterRegex(selected, "\\A" + Regex.Escape(pattern).Replace("\\*", ".*").Replace("\\?", ".") + "\\z"),
                "regex" => FilterRegex(selected, pattern),
                _ => throw new ArgumentException("module_match must be exact, basename, glob or regex"),
            };
        }
        else if (spec.ModuleDevice is null && spec.ModuleInode is null)
            throw new ArgumentException("module, region_alias or device/inode selector is required");
        if (spec.ModuleDevice is not null) selected = selected.Where(region => region.Device == spec.ModuleDevice);
        if (spec.ModuleInode is not null)
        {
            var inode = McpJson.Address(spec.ModuleInode, "module_inode");
            selected = selected.Where(region => region.Inode == inode);
        }
        var result = selected.OrderBy(region => region.Start).ToArray();
        if (result.Length == 0) throw new InvalidOperationException("Module/region selector did not match a mapping");
        if (result.Select(region => (region.Path, region.Device, region.Inode)).Distinct().Count() > 1)
            throw new InvalidOperationException("Module selector is ambiguous; specify an exact path, device/inode or region_alias");
        return result;
    }

    private static IEnumerable<MemoryRegion> FilterRegex(IEnumerable<MemoryRegion> regions, string pattern)
    {
        var regex = new Regex(pattern, RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100));
        return regions.Where(region => regex.IsMatch(region.Path));
    }

    internal static string Alias(MemoryRegion region, IReadOnlyList<MemoryRegion> regions)
    {
        if (!region.Anonymous || !region.Executable) return $"{region.Device}:{region.Inode}:{region.Start:x}:{region.Offset:x}";
        var anonymous = regions.Where(candidate => candidate.Anonymous && candidate.Executable).OrderBy(candidate => candidate.Start).ToArray();
        return $"anonymous-exec:{Array.IndexOf(anonymous, region)}";
    }
}

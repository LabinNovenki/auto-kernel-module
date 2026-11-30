using System.ComponentModel;
using System.Text;
using KernelDBG.Models;
using KernelDBG.Cli.Runtime;

namespace KernelDBG.Cli.Commands;

public static class MemoryCommands
{
    [CliCommand, Description("List /proc/<pid>/maps regions for the open process. Filter by a case-insensitive path substring and/or executable mappings to avoid full map dumps.")]
    public static async Task<string> memory_regions(
        KernelDbgAgentHost host,
        [Description("Optional case-insensitive substring matched against region path.")] string? path = null,
        bool executable_only = false,
        CancellationToken cancellationToken = default)
    {
        var regions = await host.ListRegionsAsync(cancellationToken);
        if (!string.IsNullOrWhiteSpace(path)) regions = regions.Where(value => value.Path.Contains(path.Trim(), StringComparison.OrdinalIgnoreCase)).ToArray();
        if (executable_only) regions = regions.Where(value => value.Executable).ToArray();
        return DebugJson.Serialize(regions.Select(value => new
        {
            start = DebugJson.Hex(value.Start), end = DebugJson.Hex(value.End),
            offset = DebugJson.Hex(value.Offset), inode = value.Inode.ToString(),
            value.Permissions, value.Device, value.Path,
            value.Readable, value.Writable, value.Executable, value.Shared, value.Private,
        }));
    }

    [CliCommand, Description("Query whether an address is mapped and return its containing VMA range and raw vm_flags.")]
    public static async Task<string> memory_query_address(
        KernelDbgAgentHost host,
        [Description("Decimal or 0x-prefixed address.")] string address,
        CancellationToken cancellationToken = default)
    {
        var result = await host.QueryAddressAsync(DebugJson.Address(address, nameof(address)), cancellationToken);
        return DebugJson.Serialize(new
        {
            address = DebugJson.Hex(result.Address), result.Mapped,
            vma_start = DebugJson.Hex(result.VmaStart), vma_end = DebugJson.Hex(result.VmaEnd),
            vm_flags = $"0x{result.VmFlags:x}",
        });
    }

    [CliCommand, Description("Read up to 262144 bytes from the open process. format selects exactly one payload encoding: hex (default), ascii or base64.")]
    public static async Task<string> memory_read(
        KernelDbgAgentHost host,
        [Description("Decimal or 0x-prefixed start address.")] string address,
        [Description("Byte count, 1..262144.")] int length,
        [Description("hex, ascii or base64. Only the selected encoding is returned.")] string format = "hex",
        [Description("kernel or process_vm_read.")] string method = "kernel",
        CancellationToken cancellationToken = default)
    {
        var result = await host.ReadMemoryAsync(DebugJson.Address(address, nameof(address)), length, ParseMethod(method), cancellationToken);
        var normalized = format.Trim().ToLowerInvariant();
        var data = normalized switch
        {
            "hex" => Convert.ToHexString(result.Data).ToLowerInvariant(),
            "base64" => Convert.ToBase64String(result.Data),
            "ascii" => new string(result.Data.Select(value => value is >= 32 and <= 126 ? (char)value : '.').ToArray()),
            _ => throw new ArgumentException("format must be hex, ascii or base64", nameof(format)),
        };
        return DebugJson.Serialize(new
        {
            address = DebugJson.Hex(result.Address),
            bytes_read = result.BytesRead,
            format = normalized,
            data,
        });
    }

    [CliCommand, Description("Write bytes into the open process. This mutates the target and requires confirm_write=true.")]
    public static async Task<string> memory_write(
        KernelDbgAgentHost host,
        [Description("Decimal or 0x-prefixed target address.")] string address,
        [Description("Bytes as hexadecimal pairs; spaces, '-' and ':' are accepted.")] string hex_data,
        [Description("Must be true to acknowledge target memory mutation.")] bool confirm_write = false,
        CancellationToken cancellationToken = default)
    {
        var bytes = DebugJson.HexBytes(hex_data, nameof(hex_data));
        await host.WriteMemoryAsync(DebugJson.Address(address, nameof(address)), bytes, confirm_write, cancellationToken);
        return DebugJson.Serialize(new { written = bytes.Length, address });
    }

    [CliCommand, Description("Disassemble ARM64 code read from the open process using Capstone. fields selects returned fields; default is address,mnemonic,operands and omits redundant instruction/bytes.")]
    public static async Task<string> disassemble(
        KernelDbgAgentHost host,
        [Description("Decimal or 0x-prefixed code address.")] string address,
        [Description("Bytes to read, 4..262144.")] int byte_length = 256,
        [Description("Maximum instructions returned.")] int maximum_instructions = 512,
        [Description("Optional subset of address, bytes, mnemonic, operands, instruction.")] string[]? fields = null,
        [Description("kernel or process_vm_read.")] string method = "kernel",
        CancellationToken cancellationToken = default)
    {
        var selected = (fields is { Length: > 0 } ? fields : ["address", "mnemonic", "operands"])
            .Select(value => value.Trim().ToLowerInvariant()).ToHashSet(StringComparer.Ordinal);
        var allowed = new HashSet<string>(["address", "bytes", "mnemonic", "operands", "instruction"], StringComparer.Ordinal);
        if (!selected.IsSubsetOf(allowed)) throw new ArgumentException("fields may contain only address, bytes, mnemonic, operands or instruction", nameof(fields));
        var lines = await host.DisassembleAsync(DebugJson.Address(address, nameof(address)), byte_length,
            maximum_instructions, ParseMethod(method), cancellationToken);
        return DebugJson.Serialize(lines.Select(line => ProjectDisassembly(line, selected)));
    }

    private static IReadOnlyDictionary<string, string> ProjectDisassembly(DisassemblyLine line, ISet<string> fields)
    {
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        if (fields.Contains("address")) result["address"] = DebugJson.Hex(line.AddressValue);
        if (fields.Contains("bytes")) result["bytes"] = line.Bytes;
        if (fields.Contains("mnemonic")) result["mnemonic"] = line.Mnemonic;
        if (fields.Contains("operands")) result["operands"] = line.Operand;
        if (fields.Contains("instruction")) result["instruction"] = line.Instruction;
        return result;
    }

    [CliCommand, Description("Start a bounded first memory scan and retain results under search_id for memory-search-next. Default max_scan_bytes is 64 MiB.")]
    public static async Task<string> memory_search_first(
        KernelDbgAgentHost host,
        [Description("Value or AOB pattern. Byte arrays support ? and ?? wildcards.")] string value,
        [Description("byte, int16, int32, int64, float, double, byte_array or utf8_string.")] string value_type,
        [Description("Treat integer input as hexadecimal.")] bool hex = false,
        [Description("kernel or process_vm_read.")] string method = "kernel",
        [Description("Inclusive scan start address.")] string start = "0x0",
        [Description("Exclusive scan end address.")] string end_exclusive = "0x0000800000000000",
        bool writable_only = false,
        bool executable_only = false,
        int alignment = 1,
        int max_results = 1000,
        [Description("Maximum bytes read before returning.")] string max_scan_bytes = "0x4000000",
        CancellationToken cancellationToken = default)
        => DebugJson.Serialize(await host.MemorySearchFirstAsync(
            value, ParseValueType(value_type), hex, ParseMethod(method),
            DebugJson.Address(start, nameof(start)), DebugJson.Address(end_exclusive, nameof(end_exclusive)),
            writable_only, executable_only, alignment, max_results,
            DebugJson.Address(max_scan_bytes, nameof(max_scan_bytes)), cancellationToken));

    [CliCommand, Description("Re-scan addresses retained by a previous memory-search-first and keep values that still match.")]
    public static async Task<string> memory_search_next(
        KernelDbgAgentHost host,
        [Description("ID returned by memory-search-first.")] string search_id,
        int max_results = 1000,
        CancellationToken cancellationToken = default)
        => DebugJson.Serialize(await host.MemorySearchNextAsync(search_id, max_results, cancellationToken));

    [CliCommand, Description("Delete one retained memory-search snapshot.")]
    public static string memory_search_clear(KernelDbgAgentHost host, string search_id)
        => DebugJson.Serialize(new { search_id, removed = host.ClearMemorySearch(search_id) });

    private static MemoryReadMethod ParseMethod(string value) => value.Trim().ToLowerInvariant() switch
    {
        "kernel" => MemoryReadMethod.Kernel,
        "process_vm_read" or "process_vm_readv" or "process_vm" => MemoryReadMethod.ProcessVmRead,
        _ => throw new ArgumentException("method must be kernel or process_vm_read", nameof(value)),
    };

    private static MemorySearchValueType ParseValueType(string value) => value.Trim().ToLowerInvariant() switch
    {
        "byte" => MemorySearchValueType.Byte,
        "int16" => MemorySearchValueType.Int16,
        "int32" => MemorySearchValueType.Int32,
        "int64" => MemorySearchValueType.Int64,
        "float" => MemorySearchValueType.Float,
        "double" => MemorySearchValueType.Double,
        "byte_array" or "aob" => MemorySearchValueType.ByteArray,
        "utf8_string" or "string" => MemorySearchValueType.Utf8String,
        _ => throw new ArgumentException("Unsupported value_type", nameof(value)),
    };
}

using System.Buffers.Binary;
using System.Text;

namespace KernelDBG.Cli.Modules;

internal sealed class KernelModuleElf
{
    private static readonly string[] CfiCallbacks =
    [
        "akdbg_fork_probe", "akdbg_exit_probe", "akdbg_single_step_hit", "akdbg_bp_hit",
        "akdbg_ioctl", "akdbg_read", "akdbg_poll", "akdbg_open", "akdbg_release",
        "akdbg_group_expire", "akdbg_watch_expire", "akdbg_exec_probe", "akdbg_rename_probe",
        "akdbg_mmap_probe", "akdbg_future_work_run", "akdbg_bp_work_run",
        "akdbg_reg_patch_run", "akdbg_watch_work_run",
    ];

    private readonly byte[] _bytes;
    private readonly Section[] _sections;
    private readonly int _stringsIndex;

    public KernelModuleElf(byte[] bytes)
    {
        ReadOnlySpan<byte> data = bytes;
        if (data.Length < 64 || !data[..6].SequenceEqual(new byte[] { 0x7f, 0x45, 0x4c, 0x46, 2, 1 })
            || U16(data[16..]) != 1 || U16(data[18..]) != 183)
            throw new ArgumentException("Expected a little-endian AArch64 ELF relocatable .ko.");

        ulong offset = U64(data[40..]);
        int size = U16(data[58..]), count = U16(data[60..]);
        _stringsIndex = U16(data[62..]);
        if (size < 64 || _stringsIndex <= 0 || _stringsIndex >= count || offset < 64 || offset > (ulong)data.Length
            || (ulong)size * (ulong)count > (ulong)data.Length - offset)
            throw new ArgumentException("Invalid ELF section table.");

        _bytes = bytes;
        _sections = new Section[count];
        for (int index = 0; index < count; index++)
        {
            var header = data[((int)offset + index * size)..];
            _sections[index] = new Section(U32(header), U32(header[4..]), U64(header[8..]),
                U64(header[24..]), U64(header[32..]), U32(header[40..]), U64(header[56..]));
        }
    }

    public Dictionary<string, string> ReadMetadata()
    {
        var modinfo = _sections.Skip(1).Where(section => section.Type == 1)
            .Where(section => StringAt(Contents(_sections[_stringsIndex]), section.Name) == ".modinfo").ToArray();
        if (modinfo.Length != 1) throw new ArgumentException("Kernel module must contain exactly one .modinfo section.");
        return Encoding.UTF8.GetString(Contents(modinfo[0])).Split('\0', StringSplitOptions.RemoveEmptyEntries)
            .Select(field => field.Split('=', 2))
            .Where(field => field.Length == 2 && field[0] is "name" or "vermagic" or "version")
            .ToDictionary(field => field[0], field => field[1], StringComparer.Ordinal);
    }

    public object CheckCfi()
    {
        var functions = new HashSet<string>(StringComparer.Ordinal);
        var unsupported = new SortedSet<string>(StringComparer.Ordinal);
        var tables = _sections.Where(section => section.Type == 2).ToArray(); // SHT_SYMTAB
        if (tables.Length == 0) throw new ArgumentException("5.10 module must retain its symbol table for CFI validation.");

        foreach (var table in tables)
        {
            if (table.Link < 1 || table.Link >= _sections.Length || _sections[table.Link].Type != 3 || table.EntrySize != 24)
                throw new ArgumentException("Invalid ELF symbol table.");
            var symbols = Contents(table);
            var strings = Contents(_sections[table.Link]);
            if (symbols.Length % 24 != 0) throw new ArgumentException("Incomplete ELF symbol table entry.");
            for (int offset = 0; offset < symbols.Length; offset += 24)
            {
                var symbol = symbols[offset..];
                string name = StringAt(strings, U32(symbol));
                int section = U16(symbol[6..]);
                if (name.StartsWith("__cfi_slowpath", StringComparison.Ordinal)
                    || (section == 0 && name == "__ubsan_handle_cfi_check_fail_abort"))
                    unsupported.Add(name);
                if (section <= 0 || section >= _sections.Length || (symbol[4] & 0xf) != 2) continue;
                var code = _sections[section];
                ulong start = U64(symbol[8..]), size = U64(symbol[16..]);
                // LLVM may retain the original function size on a jump-table alias.
                ulong minimumSize = name.EndsWith(".cfi_jt", StringComparison.Ordinal) ? 4 : size;
                if (code.Type != 1 || (code.Flags & 0x4) == 0 || size == 0 || start > code.Length || minimumSize > code.Length - start)
                    continue;
                _ = Contents(code);
                functions.Add(name);
            }
        }
        if (unsupported.Count > 0)
            throw new ArgumentException($"5.10 module contains unsupported CFI imports or adapters: {string.Join(", ", unsupported)}.");
        var callbacks = CfiCallbacks.Select(name => name + ".cfi_jt").Order(StringComparer.Ordinal).ToArray();
        var missing = callbacks.Prepend("__cfi_check").Where(name => !functions.Contains(name)).ToArray();
        if (missing.Length > 0)
            throw new ArgumentException($"5.10 module lacks executable CFI definitions: {string.Join(", ", missing)}.");
        return new { dispatcher = "__cfi_check", callback_jump_tables = callbacks,
            unsupported_cfi_imports = Array.Empty<string>(), unsupported_cfi_adapters = Array.Empty<string>() };
    }

    private static string StringAt(ReadOnlySpan<byte> strings, uint offset)
    {
        if (offset >= strings.Length) throw new ArgumentException("Invalid ELF string offset.");
        var content = strings[(int)offset..];
        int end = content.IndexOf((byte)0);
        if (end < 0) throw new ArgumentException("Unterminated ELF string.");
        return Encoding.UTF8.GetString(content[..end]);
    }

    private ReadOnlySpan<byte> Contents(Section section)
    {
        if (section.Offset > (ulong)_bytes.Length || section.Length > (ulong)_bytes.Length - section.Offset)
            throw new ArgumentException("ELF section lies outside the file.");
        return _bytes.AsSpan((int)section.Offset, (int)section.Length);
    }

    private static ushort U16(ReadOnlySpan<byte> bytes) => BinaryPrimitives.ReadUInt16LittleEndian(bytes);
    private static uint U32(ReadOnlySpan<byte> bytes) => BinaryPrimitives.ReadUInt32LittleEndian(bytes);
    private static ulong U64(ReadOnlySpan<byte> bytes) => BinaryPrimitives.ReadUInt64LittleEndian(bytes);

    private sealed record Section(uint Name, uint Type, ulong Flags, ulong Offset, ulong Length, uint Link, ulong EntrySize);
}

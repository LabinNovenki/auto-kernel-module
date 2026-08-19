using KernelDBG.Avalonia.Client.Models;
using KernelDBG.Avalonia.Client.Services;
using KernelDBG.Avalonia.Client.ViewModels;

namespace KernelDBG.Avalonia.Client.Tests;

public sealed class FormatterTests
{
    [Theory]
    [InlineData(0ul, "0 B")]
    [InlineData(1024ul, "1 KB")]
    [InlineData(1572864ul, "1.5 MB")]
    public void Formats_bytes(ulong value, string expected) => Assert.Equal(expected, Formatters.FormatBytes(value));

    [Fact]
    public void Hex_viewer_uses_sixteen_bytes_per_row_and_printable_ascii()
    {
        var bytes = Enumerable.Range(0, 20).Select(index => (byte)(index + 0x20)).ToArray();
        var rows = Formatters.HexRows(new MemoryReadResult(0x1000, (uint)bytes.Length, bytes));

        Assert.Equal(2, rows.Count);
        Assert.Equal("0x0000000000001000", rows[0].Address);
        Assert.StartsWith("0x0000000000001000  20 21 22", rows[0].Line);
        Assert.Equal(" !\"#$%&'()*+,-./", rows[0].Ascii);
        Assert.Equal("0x0000000000001010", rows[1].Address);
        Assert.Equal(16, rows[0].Cells.Count);
        Assert.Equal("20", rows[0].Cells[0].DisplayText);
    }

    [Fact]
    public void Hex_viewer_groups_memory_by_selected_unit_size()
    {
        var rows = Formatters.HexRows(new MemoryReadResult(0x2000, 8, [1, 2, 3, 4, 5, 6, 7, 8]), displayUnitBytes: 4);

        var row = Assert.Single(rows);
        Assert.Equal(["04030201", "08070605"], row.Cells.Select(cell => cell.DisplayText));
        Assert.Equal("01 02 03 04 05 06 07 08", row.Cells[0].RawHex + " " + row.Cells[1].RawHex);
    }

    [Fact]
    public void Hex_viewer_marks_qword_values_that_fall_inside_maps()
    {
        var pointer = BitConverter.GetBytes(0x7000_1234ul);
        var region = new MemoryRegion(0x7000_0000, 0x7000_ffff, 0, 0, "rw-p", "00:00", "[heap]");

        var rows = Formatters.HexRows(
            new MemoryReadResult(0x3000, 8, pointer),
            displayUnitBytes: 8,
            smartPointers: true,
            regions: [region]);

        var cell = Assert.Single(Assert.Single(rows).Cells);
        Assert.True(cell.IsPointerCandidate);
        Assert.Equal("0x0000000070001234", cell.PointerTargetText);
        Assert.Equal("[heap]", cell.PointerRegion);
    }

    [Fact]
    public void Memory_region_preserves_proc_maps_fields()
    {
        var region = new MemoryRegion(
            0x64e4de0000,
            0x64e4df0000,
            0x1234,
            9876,
            "r-xp",
            "103:45",
            "/system/bin/app_process64");

        Assert.Equal("64e4de0000-64e4df0000 r-xp 00001234 103:45 9876 /system/bin/app_process64", region.MapsLine);
        Assert.True(region.Readable);
        Assert.True(region.Executable);
    }

    [Fact]
    public void Memory_search_pattern_parses_int32_as_little_endian()
    {
        var pattern = MemorySearchPattern.Parse("305419896", MemorySearchValueType.Int32, hex: false);

        Assert.Equal([0x78, 0x56, 0x34, 0x12], pattern.Bytes);
        Assert.Equal([true, true, true, true], pattern.Mask);
        Assert.True(pattern.Matches([0x78, 0x56, 0x34, 0x12]));
    }

    [Fact]
    public void Memory_search_pattern_supports_aob_wildcards_and_alignment()
    {
        var pattern = MemorySearchPattern.Parse("de ad ?? ef", MemorySearchValueType.ByteArray, hex: true);
        var data = new byte[] { 0xde, 0xad, 0x11, 0xef, 0x00, 0xde, 0xad, 0x22, 0xef };

        Assert.Equal([0, 5], pattern.FindMatches(data, baseAddress: 0x1000, alignment: 1));
        Assert.Equal([0], pattern.FindMatches(data, baseAddress: 0x1000, alignment: 4));
    }

    [Fact]
    public void Arm64_disassembler_decodes_basic_instruction()
    {
        var service = new DisassemblyService();
        var lines = service.DisassembleArm64([0x1f, 0x20, 0x03, 0xd5], 0x1000);

        var line = Assert.Single(lines);
        Assert.Equal("0x0000000000001000", line.Address);
        Assert.Equal("nop", line.Mnemonic);
    }

    [Fact]
    public async Task Trace_without_selected_elf_is_rejected_before_session_access()
    {
        var viewModel = new MainViewModel();
        viewModel.TraceElfPath = "   ";

        var error = await Assert.ThrowsAsync<InvalidOperationException>(viewModel.StartTraceCoreAsync);

        Assert.Contains("本地 AArch64 ELF", error.Message);
        Assert.False(viewModel.IsTraceRunning);
    }

    [Fact]
    public async Task Trace_with_missing_elf_is_rejected_before_session_access()
    {
        var viewModel = new MainViewModel();
        viewModel.TraceElfPath = Path.Combine(Path.GetTempPath(), $"missing-{Guid.NewGuid():N}.so");

        var error = await Assert.ThrowsAsync<FileNotFoundException>(viewModel.StartTraceCoreAsync);

        Assert.Contains("ELF 文件不存在", error.Message);
        Assert.False(viewModel.IsTraceRunning);
    }

    [Theory]
    [InlineData("0x0000007f12345678", true)]
    [InlineData("4096", true)]
    [InlineData("stopped", false)]
    [InlineData("17340/17340", false)]
    [InlineData("未捕获", false)]
    public void Register_value_only_enables_address_actions_for_numeric_values(string value, bool expected)
        => Assert.Equal(expected, new RegisterValue("测试", "X0", value, "").IsAddressValue);
}

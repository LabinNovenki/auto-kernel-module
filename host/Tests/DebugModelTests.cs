using KernelDBG.Models;
using KernelDBG.Services;

namespace KernelDBG.Cli.Tests;

public sealed class DebugModelTests
{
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

    [Theory]
    [InlineData("0x0000007f12345678", true)]
    [InlineData("4096", true)]
    [InlineData("stopped", false)]
    [InlineData("17340/17340", false)]
    [InlineData("未捕获", false)]
    public void Register_value_only_enables_address_actions_for_numeric_values(string value, bool expected)
        => Assert.Equal(expected, new RegisterValue("测试", "X0", value, "").IsAddressValue);
}

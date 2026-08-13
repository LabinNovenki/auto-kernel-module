using Gee.External.Capstone.Arm64;
using KernelDBG.Avalonia.Client.Models;

namespace KernelDBG.Avalonia.Client.Services;

internal sealed class DisassemblyService
{
    public IReadOnlyList<DisassemblyLine> DisassembleArm64(byte[] code, ulong address, int maxInstructions = 512)
    {
        if (code.Length == 0) return [];
        using var disassembler = new CapstoneArm64Disassembler(Arm64DisassembleMode.LittleEndian)
        {
            EnableSkipDataMode = true,
        };

        var instructions = disassembler.Disassemble(code, unchecked((long)address), maxInstructions);
        var lines = new List<DisassemblyLine>(instructions.Length);
        foreach (var instruction in instructions)
        {
            lines.Add(new DisassemblyLine(
                unchecked((ulong)instruction.Address),
                BitConverter.ToString(instruction.Bytes).Replace('-', ' ').ToLowerInvariant(),
                instruction.Mnemonic,
                instruction.Operand));
        }
        return lines;
    }
}

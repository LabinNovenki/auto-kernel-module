using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using KernelDBG.Avalonia.Client.Models;

namespace KernelDBG.Avalonia.Client.Services;

internal sealed record MemorySearchPattern(byte[] Bytes, bool[] Mask, string DisplayText)
{
    public int Length => Bytes.Length;

    public static MemorySearchPattern Parse(string input, MemorySearchValueType valueType, bool hex)
    {
        var text = input.Trim();
        if (text.Length == 0) throw new FormatException("请输入要搜索的值");

        return valueType switch
        {
            MemorySearchValueType.ByteArray => ParseByteArray(text),
            MemorySearchValueType.Utf8String => FromBytes(Encoding.UTF8.GetBytes(text), text),
            MemorySearchValueType.Float => FromBytes(BitConverter.GetBytes(float.Parse(text, CultureInfo.InvariantCulture)), text),
            MemorySearchValueType.Double => FromBytes(BitConverter.GetBytes(double.Parse(text, CultureInfo.InvariantCulture)), text),
            MemorySearchValueType.Byte => FromInteger(text, hex, 1),
            MemorySearchValueType.Int16 => FromInteger(text, hex, 2),
            MemorySearchValueType.Int32 => FromInteger(text, hex, 4),
            MemorySearchValueType.Int64 => FromInteger(text, hex, 8),
            _ => throw new NotSupportedException("不支持的搜索值类型"),
        };
    }

    public IReadOnlyList<int> FindMatches(ReadOnlySpan<byte> data, ulong baseAddress, int alignment)
    {
        var matches = new List<int>();
        if (Length == 0 || data.Length < Length) return matches;
        alignment = Math.Max(1, alignment);
        for (var offset = 0; offset <= data.Length - Length; offset++)
        {
            if (((baseAddress + (ulong)offset) % (ulong)alignment) != 0) continue;
            var matched = true;
            for (var index = 0; index < Length; index++)
            {
                if (!Mask[index]) continue;
                if (data[offset + index] == Bytes[index]) continue;
                matched = false;
                break;
            }
            if (matched) matches.Add(offset);
        }
        return matches;
    }

    public bool Matches(ReadOnlySpan<byte> data)
    {
        if (data.Length < Length) return false;
        for (var index = 0; index < Length; index++)
        {
            if (Mask[index] && data[index] != Bytes[index]) return false;
        }
        return true;
    }

    private static MemorySearchPattern FromBytes(byte[] bytes, string display)
    {
        if (bytes.Length == 0) throw new FormatException("搜索模式不能为空");
        return new MemorySearchPattern(bytes, Enumerable.Repeat(true, bytes.Length).ToArray(), display);
    }

    private static MemorySearchPattern FromInteger(string input, bool hex, int size)
    {
        Span<byte> bytes = stackalloc byte[8];
        if (hex)
        {
            var text = input.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? input[2..] : input;
            var value = ulong.Parse(text, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
            WriteUnsigned(bytes, value);
        }
        else
        {
            var value = long.Parse(input, NumberStyles.Integer, CultureInfo.InvariantCulture);
            WriteSigned(bytes, value);
        }
        return FromBytes(bytes[..size].ToArray(), input);
    }

    private static MemorySearchPattern ParseByteArray(string input)
    {
        var normalized = input.Replace(',', ' ').Trim();
        string[] tokens;
        if (!normalized.Contains(' ') && normalized.Length % 2 == 0)
            tokens = Enumerable.Range(0, normalized.Length / 2).Select(index => normalized.Substring(index * 2, 2)).ToArray();
        else
            tokens = normalized.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

        if (tokens.Length == 0) throw new FormatException("Array of Bytes 不能为空");
        var bytes = new byte[tokens.Length];
        var mask = new bool[tokens.Length];
        for (var index = 0; index < tokens.Length; index++)
        {
            var token = tokens[index];
            if (token is "?" or "??")
            {
                mask[index] = false;
                continue;
            }
            if (token.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) token = token[2..];
            bytes[index] = byte.Parse(token, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
            mask[index] = true;
        }
        return new MemorySearchPattern(bytes, mask, input);
    }

    private static void WriteUnsigned(Span<byte> destination, ulong value)
        => BinaryPrimitives.WriteUInt64LittleEndian(destination, value);

    private static void WriteSigned(Span<byte> destination, long value)
        => BinaryPrimitives.WriteInt64LittleEndian(destination, value);
}

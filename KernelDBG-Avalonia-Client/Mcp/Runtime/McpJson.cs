using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace KernelDBG.Mcp.Server.Runtime;

public static class McpJson
{
    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.SnakeCaseLower) },
    };

    public static string Serialize(object? value) => JsonSerializer.Serialize(value, Options);

    public static ulong Address(string value, string parameterName)
    {
        if (string.IsNullOrWhiteSpace(value))
            throw new ArgumentException($"{parameterName} is required", parameterName);
        var text = value.Trim();
        var style = NumberStyles.Integer;
        if (text.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            text = text[2..];
            style = NumberStyles.HexNumber;
        }
        if (!ulong.TryParse(text, style, CultureInfo.InvariantCulture, out var result))
            throw new ArgumentException($"{parameterName} must be a 64-bit decimal or 0x-prefixed hexadecimal value", parameterName);
        return result;
    }

    public static string Hex(ulong value) => $"0x{value:x16}";

    public static byte[] HexBytes(string value, string parameterName)
    {
        var normalized = value.Replace("0x", "", StringComparison.OrdinalIgnoreCase)
            .Replace(" ", "").Replace("-", "").Replace(":", "").Trim();
        if (normalized.Length == 0 || normalized.Length % 2 != 0)
            throw new ArgumentException($"{parameterName} must contain an even number of hexadecimal digits", parameterName);
        try { return Convert.FromHexString(normalized); }
        catch (FormatException error) { throw new ArgumentException($"{parameterName} contains invalid hexadecimal data", parameterName, error); }
    }
}

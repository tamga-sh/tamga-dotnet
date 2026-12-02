using System.Collections.Concurrent;
using System.Text.Json;
using Xunit;

namespace Tamga.Sdk.Tests.Hardware;

/// <summary>
/// Loads the frozen shared vectors (Fixtures/HardwareFingerprint, a byte-for-byte copy of the plan's
/// <c>vectors/</c>). Tests iterate the files, never name cases inline, so a re-copy that adds a case
/// is picked up with no test edit. See PROVENANCE.md there.
/// </summary>
internal static class HardwareVectors
{
    private static readonly ConcurrentDictionary<string, JsonDocument> Cache = new();

    internal static string Directory { get; } = Path.Combine(AppContext.BaseDirectory, "Fixtures", "HardwareFingerprint");

    internal static JsonElement Load(string relativeFile) =>
        Cache.GetOrAdd(relativeFile, static file => JsonDocument.Parse(File.ReadAllBytes(Path.Combine(Directory, file)))).RootElement;

    internal static IEnumerable<JsonElement> Cases(string file, string array = "cases") =>
        Load(file).GetProperty(array).EnumerateArray();

    internal static string Name(JsonElement vectorCase) => vectorCase.GetProperty("name").GetString()!;

    internal static TheoryData<string> Names(string file, string array = "cases", Func<JsonElement, bool>? where = null)
    {
        var data = new TheoryData<string>();
        foreach (var vectorCase in Cases(file, array).Where(c => where?.Invoke(c) ?? true))
        {
            data.Add(Name(vectorCase));
        }

        return data;
    }

    internal static JsonElement Case(string file, string name, string array = "cases") =>
        Cases(file, array).Single(c => Name(c) == name);

    internal static byte[] FromHex(string hex) => Convert.FromHexString(hex);

    /// <summary>A JSON string is taken as its UTF-8 bytes; bytes that are not text travel as lowercase hex.</summary>
    internal static byte[] TextOrHex(JsonElement vectorCase, string textProperty, string hexProperty) =>
        vectorCase.TryGetProperty(hexProperty, out var hex)
            ? FromHex(hex.GetString()!)
            : System.Text.Encoding.UTF8.GetBytes(vectorCase.GetProperty(textProperty).GetString()!);

    /// <summary>The vectors' result form of a read: <c>{"value": …}</c> or <c>{"reason": …}</c>.</summary>
    internal static string Describe(SourceRead read) =>
        read.IsUsable ? $"value:{read.Value}" : $"reason:{HardwareFingerprintWire.Label(read.Reason)}";

    internal static string Describe(JsonElement expect) =>
        expect.TryGetProperty("value", out var value) ? $"value:{value.GetString()}" : $"reason:{expect.GetProperty("reason").GetString()}";

    internal static SourceRead ToRead(JsonElement result) =>
        result.TryGetProperty("value", out var value)
            ? SourceRead.Ok(value.GetString()!)
            : SourceRead.Fail(ParseReason(result.GetProperty("reason").GetString()!));

    internal static HardwareFingerprintUnavailableReason ParseReason(string label) =>
        Enum.GetValues<HardwareFingerprintUnavailableReason>().Single(r => HardwareFingerprintWire.Label(r) == label);

    internal static bool TryParseSource(string label, out HardwareFingerprintSource source)
    {
        foreach (var candidate in Enum.GetValues<HardwareFingerprintSource>())
        {
            if (HardwareFingerprintWire.Label(candidate) == label)
            {
                source = candidate;
                return true;
            }
        }

        source = default;
        return false;
    }

    /// <summary>Order-insensitive deep comparison of two JSON values (object key order is not significant).</summary>
    internal static bool JsonEquals(JsonElement a, JsonElement b)
    {
        if (a.ValueKind != b.ValueKind)
        {
            return false;
        }

        switch (a.ValueKind)
        {
            case JsonValueKind.Object:
                var left = a.EnumerateObject().ToDictionary(p => p.Name, p => p.Value);
                var right = b.EnumerateObject().ToDictionary(p => p.Name, p => p.Value);
                return left.Count == right.Count && left.All(p => right.TryGetValue(p.Key, out var other) && JsonEquals(p.Value, other));
            case JsonValueKind.Array:
                var xs = a.EnumerateArray().ToArray();
                var ys = b.EnumerateArray().ToArray();
                return xs.Length == ys.Length && xs.Zip(ys).All(pair => JsonEquals(pair.First, pair.Second));
            case JsonValueKind.String:
                return a.GetString() == b.GetString();
            case JsonValueKind.Number:
                return a.GetRawText() == b.GetRawText();
            default:
                return true;
        }
    }

    internal static HardwarePlatform ParsePlatform(string platform) => platform switch
    {
        "windows" => HardwarePlatform.Windows,
        "macos" => HardwarePlatform.MacOs,
        "linux" => HardwarePlatform.Linux,
        "ios" => HardwarePlatform.Ios,
        "android" => HardwarePlatform.Android,
        "other" => HardwarePlatform.Other,
        _ => throw new InvalidOperationException($"Unknown vector platform '{platform}'."),
    };

    /// <summary>
    /// The pin of a vector, or <see langword="false"/> when a label is not one of the six this SDK's
    /// enum can express (an unknown label cannot be passed through a typed API; vectors/README allows
    /// skipping such a case).
    /// </summary>
    internal static bool TryReadPin(JsonElement sources, out IReadOnlyList<HardwareFingerprintSource>? pin)
    {
        if (sources.ValueKind == JsonValueKind.Null)
        {
            pin = null;
            return true;
        }

        var result = new List<HardwareFingerprintSource>();
        foreach (var label in sources.EnumerateArray())
        {
            if (!TryParseSource(label.GetString()!, out var source))
            {
                pin = null;
                return false;
            }

            result.Add(source);
        }

        pin = result;
        return true;
    }
}

/// <summary>Runs on Unix hosts only: the Linux trees need symlinks and <c>:</c> in names, and the Linux reader is not used on Windows.</summary>
public sealed class UnixOnlyTheoryAttribute : TheoryAttribute
{
    public UnixOnlyTheoryAttribute()
    {
        if (OperatingSystem.IsWindows())
        {
            Skip = "The Linux trees need symlinks and ':' in file names; the Linux reader is not used on Windows.";
        }
    }
}

/// <summary>As <see cref="UnixOnlyTheoryAttribute"/>, for a single fact.</summary>
public sealed class UnixOnlyFactAttribute : FactAttribute
{
    public UnixOnlyFactAttribute()
    {
        if (OperatingSystem.IsWindows())
        {
            Skip = "Needs symlinks and ':' in file names; the Linux reader is not used on Windows.";
        }
    }
}

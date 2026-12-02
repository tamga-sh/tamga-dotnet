using System.Text.Json;
using Xunit;

namespace Tamga.Sdk.Tests.Hardware;

public class HardwareValueRulesTests
{
    public static TheoryData<string> NormaliseCases { get; } = HardwareVectors.Names("normalise.json");

    public static TheoryData<string> PlaceholderCases { get; } = HardwareVectors.Names("placeholders.json");

    private static string? Normalise(JsonElement vector)
    {
        var kind = vector.GetProperty("kind").GetString();
        var input = vector.TryGetProperty("input", out var inputValue) ? inputValue : default;
        return kind switch
        {
            "uuid-bytes" => HardwareValueRules.NormaliseUuidBytes(
                vector.GetProperty("version")[0].GetInt32(),
                vector.GetProperty("version")[1].GetInt32(),
                HardwareVectors.FromHex(input.GetString()!)),
            "serial-bytes" => HardwareValueRules.NormaliseSerial(HardwareVectors.FromHex(vector.GetProperty("input_hex").GetString()!)),
            "machine-id-bytes" => HardwareValueRules.NormaliseMachineId(HardwareVectors.FromHex(vector.GetProperty("input_hex").GetString()!)),
            "uuid-text" => HardwareValueRules.NormaliseUuidText(HardwareValueRules.Utf8(input.GetString()!)),
            "serial" => HardwareValueRules.NormaliseSerial(HardwareValueRules.Utf8(input.GetString()!)),
            "mac-text" => HardwareValueRules.NormaliseMacText(HardwareValueRules.Utf8(input.GetString()!)),
            "mac-bytes" => HardwareValueRules.NormaliseMacBytes(HardwareVectors.FromHex(input.GetString()!)),
            "machine-id" => HardwareValueRules.NormaliseMachineId(HardwareValueRules.Utf8(input.GetString()!)),
            _ => throw new InvalidOperationException($"Unknown normalise kind '{kind}'."),
        };
    }

    [Theory]
    [MemberData(nameof(NormaliseCases))]
    public void Normalisation_MatchesTheVectors(string name)
    {
        var vector = HardwareVectors.Case("normalise.json", name);
        var expected = vector.GetProperty("expect");

        var actual = Normalise(vector);

        Assert.Equal(
            HardwareVectors.Describe(expected),
            actual is null ? "reason:missing" : $"value:{actual}");
    }

    [Theory]
    [MemberData(nameof(PlaceholderCases))]
    public void ThePlaceholderGate_MatchesTheVectors(string name)
    {
        var vector = HardwareVectors.Case("placeholders.json", name);
        var value = vector.GetProperty("value").GetString()!;

        var actual = vector.GetProperty("kind").GetString() switch
        {
            "uuid" => HardwareValueRules.IsPlaceholderUuid(value),
            "string" => HardwareValueRules.IsPlaceholderString(value),
            var kind => throw new InvalidOperationException($"Unknown placeholder kind '{kind}'."),
        };

        Assert.Equal(vector.GetProperty("expect").GetString() == "placeholder", actual);
    }

    [Fact]
    public void EveryListedPlaceholder_IsRejected_ByItsOwnGate()
    {
        // The vectors' "lists" cross-check this SDK's own tables (never read at run time by the SDK).
        var lists = HardwareVectors.Load("placeholders.json").GetProperty("lists");
        foreach (var uuid in lists.GetProperty("uuids").EnumerateArray())
        {
            Assert.True(HardwareValueRules.IsPlaceholderUuid(uuid.GetString()!), uuid.GetString());
        }

        foreach (var text in lists.GetProperty("strings").EnumerateArray())
        {
            Assert.True(HardwareValueRules.IsPlaceholderString(text.GetString()!), text.GetString());
            Assert.True(HardwareValueRules.IsPlaceholderString(text.GetString()!.ToUpperInvariant()), text.GetString());
        }
    }

    [Fact]
    public void TheScratchBufferWipe_ZeroesWhatItIsGiven()
    {
        var chars = "RAW-SECRET-VALUE".ToCharArray();

        HardwareValueRules.Wipe(chars);

        Assert.All(chars, c => Assert.Equal('\0', c));
        HardwareValueRules.Wipe([]);
    }

    [Fact]
    public void AnEmptyString_IsNotAPlaceholder_ItIsMissingBeforeTheGateIsReached()
    {
        Assert.False(HardwareValueRules.IsPlaceholderString(string.Empty));
        Assert.False(HardwareValueRules.IsPlaceholderUuid(string.Empty));
        Assert.Equal("reason:missing", HardwareVectors.Describe(HardwareValueRules.Serial(""u8)));
    }

    [Fact]
    public void ThePipeline_NormalisesThenGates()
    {
        Assert.Equal("value:aabbccdd-eeff-0011-2233-445566778899", HardwareVectors.Describe(HardwareValueRules.Uuid("AABBCCDD-EEFF-0011-2233-445566778899\n"u8)));
        Assert.Equal("reason:placeholder", HardwareVectors.Describe(HardwareValueRules.Uuid("00000000-0000-0000-0000-000000000000"u8)));
        Assert.Equal("reason:missing", HardwareVectors.Describe(HardwareValueRules.Uuid("not a uuid"u8)));
        Assert.Equal("reason:placeholder", HardwareVectors.Describe(HardwareValueRules.Serial(" To Be Filled By O.E.M. "u8)));
        Assert.Equal("reason:placeholder", HardwareVectors.Describe(HardwareValueRules.MachineId("NONE"u8)));
        Assert.Equal("value:abc123", HardwareVectors.Describe(HardwareValueRules.MachineId(" ABC123\n"u8)));
        Assert.Equal(
            "value:03000200-0400-0500-0006-000700080010",
            HardwareVectors.Describe(HardwareValueRules.UuidFromSmbios(2, 4, [0x03, 0x00, 0x02, 0x00, 0x04, 0x00, 0x05, 0x00, 0x00, 0x06, 0x00, 0x07, 0x00, 0x08, 0x00, 0x10])));
    }

    [Fact]
    public void ArbitraryBytes_NeverThrow_InAnyRule()
    {
        var random = new Random(3);
        var buffer = new byte[64];
        for (var i = 0; i < 20_000; i++)
        {
            random.NextBytes(buffer);
            var span = buffer.AsSpan(0, random.Next(0, buffer.Length));
            _ = HardwareValueRules.Uuid(span);
            _ = HardwareValueRules.Serial(span);
            _ = HardwareValueRules.MachineId(span);
            _ = HardwareValueRules.NormaliseMacText(span);
            _ = HardwareValueRules.NormaliseMacBytes(span);
            _ = HardwareValueRules.UuidFromSmbios(random.Next(0, 4), random.Next(0, 9), span);
        }
    }
}

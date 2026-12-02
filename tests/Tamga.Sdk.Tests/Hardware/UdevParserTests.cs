using Xunit;

namespace Tamga.Sdk.Tests.Hardware;

public class UdevParserTests
{
    public static TheoryData<string> Cases { get; } = HardwareVectors.Names("linux-udev.json");

    [Theory]
    [MemberData(nameof(Cases))]
    public void TheDiskSerial_MatchesTheVectors(string name)
    {
        var vector = HardwareVectors.Case("linux-udev.json", name);

        var actual = UdevParser.Serial(HardwareVectors.TextOrHex(vector, "text", "text_hex"));

        Assert.Equal(HardwareVectors.Describe(vector.GetProperty("expect")), HardwareVectors.Describe(actual));
    }

    [Fact]
    public void ArbitraryBytes_NeverThrow()
    {
        var random = new Random(11);
        var buffer = new byte[400];
        for (var i = 0; i < 20_000; i++)
        {
            random.NextBytes(buffer);
            _ = UdevParser.Serial(buffer.AsSpan(0, random.Next(0, buffer.Length)).ToArray());
        }
    }

    [Fact]
    public void AKeyOnlyLine_WithoutAnEquals_IsNotAValue()
    {
        Assert.False(UdevParser.TryGetValue("E:ID_SERIAL_SHORT\n"u8, UdevParser.SerialShortKey, out _));
        Assert.True(UdevParser.TryGetValue("E:ID_SERIAL_SHORT=\n"u8, UdevParser.SerialShortKey, out var empty));
        Assert.True(empty.IsEmpty);
    }
}

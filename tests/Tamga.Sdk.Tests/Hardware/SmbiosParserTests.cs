using System.Text.Json;
using Xunit;

namespace Tamga.Sdk.Tests.Hardware;

public class SmbiosParserTests
{
    public static TheoryData<string> TableCases { get; } = HardwareVectors.Names("smbios.json");

    public static TheoryData<string> RawCases { get; } = HardwareVectors.Names("smbios-raw.json");

    private static void AssertFields(JsonElement expect, SmbiosFields actual)
    {
        Assert.Equal(HardwareVectors.Describe(expect.GetProperty("system_uuid")), HardwareVectors.Describe(actual.SystemUuid));
        Assert.Equal(HardwareVectors.Describe(expect.GetProperty("system_serial")), HardwareVectors.Describe(actual.SystemSerial));
        Assert.Equal(HardwareVectors.Describe(expect.GetProperty("board_serial")), HardwareVectors.Describe(actual.BoardSerial));
    }

    [Theory]
    [MemberData(nameof(TableCases))]
    public void TheTableWalk_MatchesTheVectors(string name)
    {
        var vector = HardwareVectors.Case("smbios.json", name);
        var version = vector.GetProperty("version");

        var actual = SmbiosParser.Parse(
            HardwareVectors.FromHex(vector.GetProperty("table_hex").GetString()!),
            version[0].GetInt32(),
            version[1].GetInt32());

        AssertFields(vector.GetProperty("expect"), actual);
    }

    [Theory]
    [MemberData(nameof(RawCases))]
    public void TheRawBufferWalk_MatchesTheVectors(string name)
    {
        var vector = HardwareVectors.Case("smbios-raw.json", name);

        var actual = SmbiosParser.ParseRaw(HardwareVectors.FromHex(vector.GetProperty("raw_hex").GetString()!));

        AssertFields(vector.GetProperty("expect"), actual);
    }

    [Fact]
    public void ArbitraryBytes_NeverThrow_InEitherEntryPoint()
    {
        var random = new Random(20261202);
        var buffer = new byte[600];
        for (var i = 0; i < 30_000; i++)
        {
            random.NextBytes(buffer);
            var span = buffer.AsSpan(0, random.Next(0, buffer.Length));
            _ = SmbiosParser.Parse(span, random.Next(0, 5), random.Next(0, 9));
            _ = SmbiosParser.ParseRaw(span);
        }
    }

    [Fact]
    public void StructureShapedBytes_NeverThrow_AndNeverReadPastTheTable()
    {
        // Random bytes rarely form a believable structure, so build tables of plausible headers whose
        // lengths, types and string sets are then corrupted at random.
        var random = new Random(7);
        for (var i = 0; i < 20_000; i++)
        {
            var table = new List<byte>();
            var structures = random.Next(1, 6);
            for (var s = 0; s < structures; s++)
            {
                var length = random.Next(0, 40);
                table.Add((byte)random.Next(0, 4));
                table.Add((byte)length);
                table.AddRange([0, 0]);
                for (var b = 4; b < length; b++)
                {
                    table.Add((byte)random.Next(0, 256));
                }

                table.AddRange("SN\0X\0"u8.ToArray());
                table.AddRange([0]);
            }

            var bytes = table.ToArray();
            if (bytes.Length > 0 && random.Next(0, 3) == 0)
            {
                bytes = bytes[..random.Next(0, bytes.Length)];
            }

            _ = SmbiosParser.Parse(bytes, 3, 0);
        }
    }

    [Fact]
    public void ARawBufferShorterThanItsHeader_IsMissingForEveryField()
    {
        var fields = SmbiosParser.ParseRaw(new byte[7]);

        Assert.Equal("reason:missing", HardwareVectors.Describe(fields.SystemUuid));
        Assert.Equal("reason:missing", HardwareVectors.Describe(fields.SystemSerial));
        Assert.Equal("reason:missing", HardwareVectors.Describe(fields.BoardSerial));
    }
}

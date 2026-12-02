using System.Runtime.Versioning;
using System.Text;
using System.Text.Json;
using Xunit;

namespace Tamga.Sdk.Tests.Hardware;

/// <summary>
/// No raw value read from the machine reaches a result, an error, an exception chain or a formatted
/// string: not on success, and not on any failure path. The fakes carry recognisable raw markers so a
/// leak is a plain substring hit.
/// </summary>
public sealed class HardwareRedactionTests : IDisposable
{
    private const string Namespace = "3f2b8c1e-9d4a-4e6f-a1b2-c3d4e5f60718";
    private const string Marker = "RAWSECRET-7Q3Z";

    private readonly string _root = Path.Combine(Path.GetTempPath(), "tamga-hwfp-redact-" + Guid.NewGuid().ToString("N"));

    public HardwareRedactionTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        try
        {
            Directory.Delete(_root, recursive: true);
        }
        catch (IOException)
        {
            // Left to the OS temp cleaner.
        }
    }

    private static string Everything(Exception ex)
    {
        var all = new StringBuilder();
        for (var current = ex; current is not null; current = current.InnerException!)
        {
            all.AppendLine(current.Message).AppendLine(current.ToString()).AppendLine(current.StackTrace);
            foreach (var key in current.Data.Keys)
            {
                all.AppendLine(key.ToString()).AppendLine(current.Data[key]?.ToString());
            }

            if (current is NoUsableFingerprintSourceException noUsable)
            {
                foreach (var tried in noUsable.Tried)
                {
                    all.AppendLine(tried.ToString()).AppendLine(JsonSerializer.Serialize(tried.OsErrorCode));
                }
            }

            if (current.InnerException is null)
            {
                break;
            }
        }

        return all.ToString();
    }

    private static void AssertNoMarker(string text, params string[] markers)
    {
        foreach (var marker in markers.Append(Marker))
        {
            Assert.DoesNotContain(marker, text, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(Convert.ToHexString(Encoding.UTF8.GetBytes(marker)), text, StringComparison.OrdinalIgnoreCase);
        }
    }

    private sealed class FakeReader(Func<HardwareFingerprintSource, SourceRead> read) : IHardwareSourceReader
    {
        public SourceRead Read(HardwareFingerprintSource source) => read(source);
    }

    private static byte[] SmbiosTable(string systemSerial, string boardSerial)
    {
        var table = new List<byte>();
        table.AddRange(new byte[] { 1, 0x1B, 0, 0, 0, 0, 0, 1 });
        table.AddRange(new byte[0x1B - 8]);
        table.AddRange(Encoding.Latin1.GetBytes(systemSerial));
        table.AddRange(new byte[] { 0, 0 });
        table.AddRange(new byte[] { 2, 0x0F, 0, 0, 0, 0, 0, 1 });
        table.AddRange(new byte[0x0F - 8]);
        table.AddRange(Encoding.Latin1.GetBytes(boardSerial));
        table.AddRange(new byte[] { 0, 0 });
        return [.. table];
    }

    [Fact]
    [SupportedOSPlatform("windows")]
    public void ASuccessfulDetection_NeverShowsTheRawValue_InAnyFormatting()
    {
        var table = SmbiosTable(Marker, "BOARD");
        var fields = SmbiosParser.Parse(table, 3, 0);
        var reader = new FakeReader(_ => WindowsHardwareReader.SerialChain(fields));

        var result = HardwareDetector.Detect(
            Namespace, new HardwareFingerprintOptions { Sources = [HardwareFingerprintSource.SmbiosSerial] }, HardwarePlatform.Windows, reader);

        Assert.Equal(HardwareFingerprintSource.SmbiosSerial, result.Source);
        AssertNoMarker(result.ToString() + JsonSerializer.Serialize(result.ToMetadata()) + result.Value + result.SourceLabel + result.StrengthLabel);
        AssertNoMarker(fields.ToString());
    }

    [Fact]
    [SupportedOSPlatform("windows")]
    public void AFailedDetection_FromUnusableRawValues_NeverCarriesThemInTheErrorChain()
    {
        // Both serials hold the marker plus a control character, so each is `missing`.
        var fields = SmbiosParser.Parse(SmbiosTable(Marker + "\u0001", Marker + "\u0002"), 3, 0);
        var reader = new FakeReader(_ => WindowsHardwareReader.SerialChain(fields));

        var ex = Assert.Throws<NoUsableFingerprintSourceException>(() => HardwareDetector.Detect(
            Namespace,
            new HardwareFingerprintOptions { Sources = [HardwareFingerprintSource.SmbiosSerial] },
            HardwarePlatform.Windows,
            reader));

        AssertNoMarker(Everything(ex));
    }

    [Fact]
    public void APlaceholderRawValue_IsReportedAsAReasonOnly()
    {
        var read = HardwareValueRules.Serial(Encoding.ASCII.GetBytes("To be filled by O.E.M."));

        Assert.Equal("reason:placeholder", HardwareVectors.Describe(read));
        Assert.DoesNotContain("filled", read.ToString(), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    [SupportedOSPlatform("windows")]
    public void TheWindowsDecoders_NeverEchoARawValue_OnAnyFailurePath()
    {
        // A descriptor whose serial holds the marker and a non-ASCII byte, a registry value likewise.
        var descriptor = new byte[64];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(descriptor.AsSpan(24), 40);
        Encoding.ASCII.GetBytes(Marker).CopyTo(descriptor, 40);
        descriptor[40 + Marker.Length] = 0xE9;

        var serial = HardwareValueRules.Serial(WindowsStructs.DeviceSerial(descriptor)!);
        var guid = WindowsHardwareReader.FromRegistryValue(Marker + "é");
        var adapter = new WindowsStructs.Adapter(Encoding.ASCII.GetBytes(Marker), 6, [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);

        Assert.Equal("reason:missing", HardwareVectors.Describe(serial));
        Assert.Equal("reason:missing", HardwareVectors.Describe(guid));
        AssertNoMarker(serial.ToString() + guid + adapter, "AABBCC");
        Assert.DoesNotContain("AA", adapter.ToString(), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void TheLinuxReader_NeverEchoesARawValue_OnSuccessOrFailure()
    {
        Directory.CreateDirectory(Path.Join(_root, "etc"));
        File.WriteAllText(Path.Join(_root, "etc/machine-id"), Marker + "\u0001\n");
        Directory.CreateDirectory(Path.Join(_root, "sys/class/dmi/id"));
        File.WriteAllText(Path.Join(_root, "sys/class/dmi/id/product_serial"), Marker + "\u0002\n");
        File.WriteAllText(Path.Join(_root, "sys/class/dmi/id/board_serial"), Marker + "\u0003\n");
        File.WriteAllText(Path.Join(_root, "sys/class/dmi/id/product_uuid"), Marker + "\n");
        var reader = new LinuxHardwareReader(_root);

        var ex = Assert.Throws<NoUsableFingerprintSourceException>(() => HardwareDetector.Detect(
            Namespace,
            new HardwareFingerprintOptions
            {
                Sources = [HardwareFingerprintSource.OsMachineId, HardwareFingerprintSource.SmbiosSerial, HardwareFingerprintSource.SmbiosSystemUuid],
                AllowOsInstallIds = true,
            },
            HardwarePlatform.Linux,
            reader));

        Assert.Equal(3, ex.Tried.Count);
        AssertNoMarker(Everything(ex));

        File.WriteAllText(Path.Join(_root, "etc/machine-id"), Marker + "\n");
        var ok = HardwareDetector.Detect(
            Namespace, new HardwareFingerprintOptions { Sources = [HardwareFingerprintSource.OsMachineId], AllowOsInstallIds = true }, HardwarePlatform.Linux, reader);
        AssertNoMarker(ok.ToString() + JsonSerializer.Serialize(ok.ToMetadata()) + ok.Value);
    }
}

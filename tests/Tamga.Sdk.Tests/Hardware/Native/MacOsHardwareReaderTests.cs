using System.Runtime.Versioning;
using Xunit;

namespace Tamga.Sdk.Tests.Hardware.Native;

[SupportedOSPlatform("macos")]
public class MacOsHardwareReaderTests
{
    [MacOnlyFact]
    public void ThePlatformUuid_IsReadThroughTheFullPipeline_AndIsUsable()
    {
        var read = new MacOsHardwareReader().Read(HardwareFingerprintSource.PlatformUuid);

        // Shape only; the value itself is never asserted on or printed.
        Assert.True(read.IsUsable, HardwareVectors.Describe(read));
        Assert.Equal(36, read.Value!.Length);
        Assert.Equal(read.Value, read.Value.ToLowerInvariant());
    }

    [MacOnlyFact]
    public void TheSerial_IsUsableOrAnExplainedReason()
    {
        var read = new MacOsHardwareReader().Read(HardwareFingerprintSource.SmbiosSerial);

        Assert.True(read.IsUsable || read.Reason is HardwareFingerprintUnavailableReason.Missing or HardwareFingerprintUnavailableReason.Placeholder);
    }

    [MacOnlyFact]
    public void EveryOtherSource_DoesNotExistOnMacOs()
    {
        foreach (var source in new[]
        {
            HardwareFingerprintSource.SmbiosSystemUuid,
            HardwareFingerprintSource.BootDiskSerial,
            HardwareFingerprintSource.PermanentMac,
            HardwareFingerprintSource.OsMachineId,
        })
        {
            Assert.Equal("reason:not-on-this-platform", HardwareVectors.Describe(new MacOsHardwareReader().Read(source)));
        }
    }

    [MacOnlyFact]
    public void TheFullDetection_OnARealMac_UsesThePlatformUuid()
    {
        var result = MachineFingerprint.Detect(Guid.Parse("3f2b8c1e-9d4a-4e6f-a1b2-c3d4e5f60718"));

        Assert.Equal(HardwareFingerprintSource.PlatformUuid, result.Source);
        Assert.Equal(HardwareFingerprintStrength.Hardware, result.Strength);
    }

    [MacOnlyFact]
    public void ANativeFailure_MapsToExactlyOneReason_AndNeverRunsTheRule()
    {
        Func<byte[], SourceRead> rule = _ => throw new InvalidOperationException("the rule must not run on a failed read");

        Assert.Equal("reason:io-error", HardwareVectors.Describe(MacOsHardwareReader.FromNative(MacOsNative.ReadFailure.NoService, null, rule)));
        Assert.Equal("reason:missing", HardwareVectors.Describe(MacOsHardwareReader.FromNative(MacOsNative.ReadFailure.NoValue, null, rule)));
        Assert.Equal("reason:missing", HardwareVectors.Describe(MacOsHardwareReader.FromNative(MacOsNative.ReadFailure.TooLarge, null, rule)));
    }

    [MacOnlyFact]
    public void ABufferHandedToTheRule_IsWipedAfterwards()
    {
        var bytes = "SECRET-VALUE"u8.ToArray();

        var read = MacOsHardwareReader.FromNative(MacOsNative.ReadFailure.None, bytes, static b => HardwareValueRules.Serial(b));

        Assert.Equal("value:SECRET-VALUE", HardwareVectors.Describe(read));
        Assert.All(bytes, b => Assert.Equal(0, b));
    }

    [MacOnlyFact]
    public void ABufferHandedToTheRule_IsWipedOnTheFailurePathToo_AndTheResultNeverEchoesIt()
    {
        var failing = "RAWSECRET-7Q3Z\u0001"u8.ToArray();

        var read = MacOsHardwareReader.FromNative(MacOsNative.ReadFailure.None, failing, static b => HardwareValueRules.Serial(b));

        Assert.Equal("reason:missing", HardwareVectors.Describe(read));
        Assert.All(failing, b => Assert.Equal(0, b));
        Assert.DoesNotContain("RAWSECRET", read.ToString(), StringComparison.Ordinal);
    }
}

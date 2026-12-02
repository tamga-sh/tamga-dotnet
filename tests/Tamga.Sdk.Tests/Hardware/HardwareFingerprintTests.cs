using Xunit;

namespace Tamga.Sdk.Tests.Hardware;

public class HardwareFingerprintTests
{
    [Theory]
    [InlineData(HardwareFingerprintSource.SmbiosSystemUuid, "smbios-system-uuid", "hardware")]
    [InlineData(HardwareFingerprintSource.SmbiosSerial, "smbios-serial", "hardware")]
    [InlineData(HardwareFingerprintSource.PlatformUuid, "platform-uuid", "hardware")]
    [InlineData(HardwareFingerprintSource.BootDiskSerial, "boot-disk-serial", "hardware")]
    [InlineData(HardwareFingerprintSource.PermanentMac, "permanent-mac", "hardware-weak")]
    [InlineData(HardwareFingerprintSource.OsMachineId, "os-machine-id", "os-install")]
    public void EverySource_HasItsStableWireLabel_AndStrength(HardwareFingerprintSource source, string label, string strength)
    {
        Assert.Equal(label, HardwareFingerprintWire.Label(source));
        Assert.Equal(strength, HardwareFingerprintWire.Label(HardwareFingerprintWire.StrengthOf(source)));
    }

    [Theory]
    [InlineData(HardwareFingerprintUnavailableReason.NotOnThisPlatform, "not-on-this-platform")]
    [InlineData(HardwareFingerprintUnavailableReason.PermissionDenied, "permission-denied")]
    [InlineData(HardwareFingerprintUnavailableReason.Missing, "missing")]
    [InlineData(HardwareFingerprintUnavailableReason.Placeholder, "placeholder")]
    [InlineData(HardwareFingerprintUnavailableReason.IoError, "io-error")]
    public void EveryReason_HasItsStableWireString(HardwareFingerprintUnavailableReason reason, string label) =>
        Assert.Equal(label, HardwareFingerprintWire.Label(reason));

    [Fact]
    public void AnUndefinedMember_IsRefused_NotMappedToAGuessedLabel()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => HardwareFingerprintWire.Label((HardwareFingerprintSource)99));
        Assert.Throws<ArgumentOutOfRangeException>(() => HardwareFingerprintWire.Label((HardwareFingerprintStrength)99));
        Assert.Throws<ArgumentOutOfRangeException>(() => HardwareFingerprintWire.Label((HardwareFingerprintUnavailableReason)99));
        Assert.Throws<ArgumentOutOfRangeException>(() => HardwareFingerprintWire.StrengthOf((HardwareFingerprintSource)99));
    }

    [Fact]
    public void TheResult_FormatsSourceAndStrengthOnly_NeverTheValue()
    {
        var value = new string('a', 64);
        var fingerprint = new HardwareFingerprint(value, HardwareFingerprintSource.PermanentMac);

        var text = fingerprint.ToString();

        Assert.Contains("permanent-mac", text, StringComparison.Ordinal);
        Assert.Contains("hardware-weak", text, StringComparison.Ordinal);
        Assert.DoesNotContain(value, text, StringComparison.Ordinal);
        Assert.Equal(value, fingerprint.Value);
        Assert.Equal(HardwareFingerprintStrength.HardwareWeak, fingerprint.Strength);
    }

    [Fact]
    public void TheUnavailableEntry_FormatsAsSourceColonReason_AndCarriesAnOsCodeOnlyForIoErrors()
    {
        Assert.Equal(
            "boot-disk-serial: missing",
            new HardwareFingerprintUnavailable(HardwareFingerprintSource.BootDiskSerial, HardwareFingerprintUnavailableReason.Missing).ToString());
        Assert.Equal(
            "permanent-mac: io-error (os error 5)",
            new HardwareFingerprintUnavailable(HardwareFingerprintSource.PermanentMac, HardwareFingerprintUnavailableReason.IoError, 5).ToString());
    }

    [Fact]
    public void NoUsableSource_ListsEverySourceTriedWithItsReason_AndHasAStableCode()
    {
        var tried = new[]
        {
            new HardwareFingerprintUnavailable(HardwareFingerprintSource.BootDiskSerial, HardwareFingerprintUnavailableReason.Missing),
            new HardwareFingerprintUnavailable(HardwareFingerprintSource.PermanentMac, HardwareFingerprintUnavailableReason.PermissionDenied),
        };

        var ex = new NoUsableFingerprintSourceException(tried, hint: null);

        Assert.Equal("no-usable-source", ex.Code);
        Assert.Equal(tried, ex.Tried);
        Assert.Contains("boot-disk-serial: missing", ex.Message, StringComparison.Ordinal);
        Assert.Contains("permanent-mac: permission-denied", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void NoUsableSource_OnAPlatformWithNoSources_SaysNotOnThisPlatform()
    {
        var ex = new NoUsableFingerprintSourceException([], hint: "Use Compute.");

        Assert.Empty(ex.Tried);
        Assert.Contains("not-on-this-platform", ex.Message, StringComparison.Ordinal);
        Assert.Contains("Use Compute.", ex.Message, StringComparison.Ordinal);
    }
}

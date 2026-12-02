using System.Runtime.Versioning;
using System.Security;
using Xunit;

namespace Tamga.Sdk.Tests.Hardware.Native;

/// <summary>Runs on Windows only: the CI <c>windows-latest</c> leg is the first real execution of the native code.</summary>
public sealed class WindowsOnlyFactAttribute : FactAttribute
{
    public WindowsOnlyFactAttribute()
    {
        if (!OperatingSystem.IsWindows())
        {
            Skip = "Win32 exists on Windows only.";
        }
    }
}

[SupportedOSPlatform("windows")]
public class WindowsHardwareReaderTests
{
    private static string Describe(HardwareFingerprintSource source) =>
        HardwareVectors.Describe(new WindowsHardwareReader().Read(source));

    // None of these asserts a value (the machine's real identifiers are never printed or compared):
    // a source is either usable, or fails with an explained reason that is not "not-on-this-platform".

    [WindowsOnlyFact]
    public void EveryImplementedSource_IsUsableOrFailsWithAnExplainedReason_AndIsRepeatable()
    {
        foreach (var source in new[]
        {
            HardwareFingerprintSource.SmbiosSystemUuid,
            HardwareFingerprintSource.SmbiosSerial,
            HardwareFingerprintSource.BootDiskSerial,
            HardwareFingerprintSource.PermanentMac,
            HardwareFingerprintSource.OsMachineId,
        })
        {
            var first = new WindowsHardwareReader().Read(source);
            var second = new WindowsHardwareReader().Read(source);

            Assert.Equal(HardwareVectors.Describe(first), HardwareVectors.Describe(second));
            Assert.True(
                first.IsUsable || first.Reason != HardwareFingerprintUnavailableReason.NotOnThisPlatform,
                $"{HardwareFingerprintWire.Label(source)} must exist on Windows");
        }
    }

    [WindowsOnlyFact]
    public void ThePermanentMac_IsAMacAddressWhenUsable()
    {
        var read = new WindowsHardwareReader().Read(HardwareFingerprintSource.PermanentMac);

        if (read.IsUsable)
        {
            Assert.Matches("^([0-9a-f]{2}:){5}[0-9a-f]{2}$", read.Value);
            Assert.NotEqual("00:00:00:00:00:00", read.Value);
            Assert.NotEqual("ff:ff:ff:ff:ff:ff", read.Value);
        }
    }

    [WindowsOnlyFact]
    public void TheMachineGuid_IsLowercaseAndPrintableWhenUsable()
    {
        var read = new WindowsHardwareReader().Read(HardwareFingerprintSource.OsMachineId);

        Assert.True(read.IsUsable, Describe(HardwareFingerprintSource.OsMachineId));
        Assert.Equal(read.Value, read.Value!.ToLowerInvariant());
        Assert.All(read.Value, c => Assert.InRange(c, ' ', '~'));
    }

    [WindowsOnlyFact]
    public void TheSmbiosUuid_IsAUuidWhenUsable()
    {
        var read = new WindowsHardwareReader().Read(HardwareFingerprintSource.SmbiosSystemUuid);

        if (read.IsUsable)
        {
            Assert.Matches("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", read.Value);
        }
    }

    [WindowsOnlyFact]
    public void ASourceWindowsDoesNotHave_IsNotOnThisPlatform() =>
        Assert.Equal("reason:not-on-this-platform", Describe(HardwareFingerprintSource.PlatformUuid));

    [WindowsOnlyFact]
    public void ThePinnedDetection_OfEachSource_NeverThrowsAnythingButNoUsableSource()
    {
        var account = Guid.Parse("3f2b8c1e-9d4a-4e6f-a1b2-c3d4e5f60718");
        foreach (var source in Enum.GetValues<HardwareFingerprintSource>())
        {
            try
            {
                var result = MachineFingerprint.Detect(account, new HardwareFingerprintOptions { Sources = [source], AllowOsInstallIds = true });
                Assert.Equal(source, result.Source);
            }
            catch (NoUsableFingerprintSourceException ex)
            {
                Assert.Single(ex.Tried);
            }
        }
    }

    [WindowsOnlyFact]
    public void AnUnknownDrive_IsMissing_ThroughTheNativeCall()
    {
        Assert.False(WindowsNative.TryGetBootDiskSerial("Q9:", out var serial, out var failure));

        Assert.Null(serial);
        Assert.Equal(HardwareFingerprintUnavailableReason.Missing, failure.Reason);
    }

    [WindowsOnlyFact]
    public void ATinyInitialBuffer_IsGrownAndRetried_ForTheAdaptersAndTheDiskQueries()
    {
        // Forces ERROR_BUFFER_OVERFLOW / ERROR_MORE_DATA / ERROR_INSUFFICIENT_BUFFER on the real OS.
        var adapters = WindowsNative.TryGetAdapters(out var list, out var adapterFailure, initialBytes: 8);
        Assert.True(adapters || adapterFailure.Reason == HardwareFingerprintUnavailableReason.Missing, HardwareFingerprintWire.Label(adapterFailure.Reason));
        Assert.Equal(adapters, list is not null);

        var root = Path.GetPathRoot(Environment.SystemDirectory)!.TrimEnd('\\');
        var disk = WindowsNative.TryGetBootDiskSerial(root, out var serial, out var diskFailure, initialReplyBytes: 4);
        Assert.True(
            disk || diskFailure.Reason is HardwareFingerprintUnavailableReason.Missing or HardwareFingerprintUnavailableReason.PermissionDenied or HardwareFingerprintUnavailableReason.IoError,
            HardwareFingerprintWire.Label(diskFailure.Reason));
        Assert.Equal(disk, serial is not null);
    }

    [Fact]
    [SupportedOSPlatform("windows")]
    public void ARegistryValue_IsMissing_WhenNotAString_OrWhenItHoldsANulOrNonAsciiText_NeverTruncated()
    {
        Assert.Equal("value:6a1b2c3d", HardwareVectors.Describe(WindowsHardwareReader.FromRegistryValue("6A1B2C3D")));
        Assert.Equal("reason:missing", HardwareVectors.Describe(WindowsHardwareReader.FromRegistryValue(null)));
        Assert.Equal("reason:missing", HardwareVectors.Describe(WindowsHardwareReader.FromRegistryValue(42)));
        Assert.Equal("reason:missing", HardwareVectors.Describe(WindowsHardwareReader.FromRegistryValue(new byte[] { 1, 2 })));
        Assert.Equal("reason:missing", HardwareVectors.Describe(WindowsHardwareReader.FromRegistryValue("ABC\0DEF")));
        Assert.Equal("reason:missing", HardwareVectors.Describe(WindowsHardwareReader.FromRegistryValue("ABC\uD800DEF")));
        Assert.Equal("reason:missing", HardwareVectors.Describe(WindowsHardwareReader.FromRegistryValue("ABC\u00E9")));
        Assert.Equal("reason:placeholder", HardwareVectors.Describe(WindowsHardwareReader.FromRegistryValue("None")));
    }

    [Fact]
    [SupportedOSPlatform("windows")]
    public void TheUtf8CopyOfARegistryValue_IsWipedAfterTheRule_OnSuccessAndOnFailure()
    {
        byte[]? live = null;
        byte[]? snapshot = null;
        void Observe(byte[] bytes)
        {
            live = bytes;
            snapshot = bytes.ToArray();
        }

        Assert.Equal("value:6a1b2c3d", HardwareVectors.Describe(WindowsHardwareReader.FromRegistryValue("6A1B2C3D", Observe)));
        Assert.Contains(snapshot!, b => b != 0);
        Assert.All(live!, b => Assert.Equal(0, b));

        Assert.Equal("reason:missing", HardwareVectors.Describe(WindowsHardwareReader.FromRegistryValue("6A1B\u00E92C3D", Observe)));
        Assert.Contains(snapshot!, b => b != 0);
        Assert.All(live!, b => Assert.Equal(0, b));
    }

    [Fact]
    [SupportedOSPlatform("windows")]
    public void TheSerialChain_TakesTheSystemSerial_ThenTheBoard_AndReportsTheSystemReasonWhenNeitherIsUsable()
    {
        var usable = SourceRead.Ok("BOARD");
        var missing = SourceRead.Fail(HardwareFingerprintUnavailableReason.Missing);
        var placeholder = SourceRead.Fail(HardwareFingerprintUnavailableReason.Placeholder);

        Assert.Equal("value:SYS", HardwareVectors.Describe(WindowsHardwareReader.SerialChain(new SmbiosFields(missing, SourceRead.Ok("SYS"), usable))));
        Assert.Equal("value:BOARD", HardwareVectors.Describe(WindowsHardwareReader.SerialChain(new SmbiosFields(missing, placeholder, usable))));
        Assert.Equal("reason:placeholder", HardwareVectors.Describe(WindowsHardwareReader.SerialChain(new SmbiosFields(missing, placeholder, missing))));
    }

    [WindowsOnlyFact]
    public void ADeviceThatOpensButIsNotAVolume_FailsTheDiskExtentsCallWithAMappedReason()
    {
        // \\.\NUL opens with access 0 but answers no volume ioctl: the call fails after the open, which is
        // the failure path a missing drive (a failed open) never reaches.
        Assert.False(WindowsNative.TryGetBootDiskSerial("NUL", out var serial, out var failure));

        Assert.Null(serial);
        Assert.NotEqual(HardwareFingerprintUnavailableReason.NotOnThisPlatform, failure.Reason);
        Assert.Equal(failure.Reason == HardwareFingerprintUnavailableReason.IoError, failure.OsErrorCode is not null);
    }

    [WindowsOnlyFact]
    public void APhysicalDriveAsTheVolume_IsRefusedOrUnsupported_NeverAnException()
    {
        var ok = WindowsNative.TryGetBootDiskSerial("PhysicalDrive0", out var serial, out var failure);

        Assert.Equal(ok, serial is not null);
        if (!ok)
        {
            Assert.True(
                failure.Reason is HardwareFingerprintUnavailableReason.PermissionDenied or HardwareFingerprintUnavailableReason.IoError or HardwareFingerprintUnavailableReason.Missing,
                HardwareFingerprintWire.Label(failure.Reason));
        }
    }

    [WindowsOnlyFact]
    public void TheSmbiosTable_IsReadAndDecodedToThreeResults()
    {
        var ok = WindowsNative.TryGetSmbiosTable(out var table, out var failure);

        Assert.Equal(ok, table is not null);
        if (ok)
        {
            Assert.True(table!.Length > 8);
            var fields = SmbiosParser.ParseRaw(table);
            // Each field is a usable value or an explained reason; the raw table is never printed.
            Assert.All(
                new[] { fields.SystemUuid, fields.SystemSerial, fields.BoardSerial },
                read => Assert.True(read.IsUsable || read.Reason is HardwareFingerprintUnavailableReason.Missing or HardwareFingerprintUnavailableReason.Placeholder));
        }
        else
        {
            Assert.NotEqual(HardwareFingerprintUnavailableReason.NotOnThisPlatform, failure.Reason);
        }
    }

    [Fact]
    [SupportedOSPlatform("windows")]
    public void ARegistryRefusalIsPermissionDenied_AnIoErrorIsIoError_AndABugIsNotHandled()
    {
        Assert.Equal("reason:permission-denied", HardwareVectors.Describe(WindowsHardwareReader.FromRegistryException(new SecurityException("RAWSECRET"))!.Value));
        Assert.Equal("reason:permission-denied", HardwareVectors.Describe(WindowsHardwareReader.FromRegistryException(new UnauthorizedAccessException("RAWSECRET"))!.Value));
        Assert.Equal("reason:io-error", HardwareVectors.Describe(WindowsHardwareReader.FromRegistryException(new IOException("RAWSECRET"))!.Value));
        Assert.Null(WindowsHardwareReader.FromRegistryException(new InvalidOperationException("RAWSECRET")));
    }

    [Fact]
    [SupportedOSPlatform("windows")]
    public void ANativeFailure_BecomesASourceResult_WithItsReasonAndOsCode()
    {
        var read = WindowsHardwareReader.FromFailure(new WindowsNative.Failure(HardwareFingerprintUnavailableReason.IoError, 31));

        Assert.Equal("reason:io-error", HardwareVectors.Describe(read));
        Assert.Equal(31, read.OsErrorCode);
    }

    [Theory]
    [InlineData("C:\\Windows\\System32", "C:")]
    [InlineData("D:\\WINNT", "D:")]
    [InlineData("", null)]
    [InlineData("C", null)]
    [InlineData("\\\\server\\share", null)]
    [InlineData("1:\\x", null)]
    [InlineData("\u00E9:\\x", null)] // a non-ASCII letter is not a drive letter
    [InlineData("\u0416:\\x", null)]
    [InlineData(null, null)]
    [SupportedOSPlatform("windows")]
    public void TheSystemDrive_IsTheRootWithoutItsTrailingBackslash(string? systemDirectory, string? expected) =>
        Assert.Equal(expected, WindowsHardwareReader.DriveOf(systemDirectory));

    [WindowsOnlyFact]
    public void AOneByteInitialBuffer_CanExhaustTheRetries_WithAnIoError_NeverAnException()
    {
        var root = Path.GetPathRoot(Environment.SystemDirectory)!.TrimEnd('\\');

        var ok = WindowsNative.TryGetBootDiskSerial(root, out var serial, out var failure, initialReplyBytes: 1);

        Assert.Equal(ok, serial is not null);
        Assert.True(ok || failure.Reason is HardwareFingerprintUnavailableReason.IoError or HardwareFingerprintUnavailableReason.Missing or HardwareFingerprintUnavailableReason.PermissionDenied);
    }
}

using System.Runtime.Versioning;
using Xunit;

namespace Tamga.Sdk.Tests.Hardware.Native;

/// <summary>The pure decisions inside the Windows native layer (error mapping, when to grow a buffer, how a size or write answer is judged), run on every OS.</summary>
[SupportedOSPlatform("windows")]
public class WindowsNativeDecisionTests
{
    private const uint MaxBytes = 4 * 1024 * 1024;

    [Theory]
    [InlineData(2, HardwareFingerprintUnavailableReason.Missing, null)]
    [InlineData(3, HardwareFingerprintUnavailableReason.Missing, null)]
    [InlineData(1168, HardwareFingerprintUnavailableReason.Missing, null)]
    [InlineData(5, HardwareFingerprintUnavailableReason.PermissionDenied, null)]
    [InlineData(1, HardwareFingerprintUnavailableReason.IoError, 1)]
    [InlineData(50, HardwareFingerprintUnavailableReason.IoError, 50)]
    [InlineData(31, HardwareFingerprintUnavailableReason.IoError, 31)]
    [InlineData(0, HardwareFingerprintUnavailableReason.IoError, 0)]
    public void AnOsError_MapsToExactlyOneReason(int error, HardwareFingerprintUnavailableReason reason, int? code)
    {
        var failure = WindowsNative.MapError(error);

        Assert.Equal(reason, failure.Reason);
        Assert.Equal(code, failure.OsErrorCode);
    }

    [Theory]
    [InlineData(234, 4096, true)]
    [InlineData(122, 4096, true)]
    [InlineData(234, 4 * 1024 * 1024, false)]
    [InlineData(5, 4096, false)]
    [InlineData(111, 4096, false)]
    public void AnIoctlBufferIsGrown_OnlyWhenTheDriverSaidTooSmall_AndTheCapIsNotReached(int error, int size, bool grow) =>
        Assert.Equal(grow, WindowsNative.ShouldGrow(error, size));

    [Fact]
    public void TheBuffer_GrowsFourfold_UpToTheCap()
    {
        Assert.Equal(16, WindowsNative.GrownSize(4));
        Assert.Equal(4 * 1024 * 1024, WindowsNative.GrownSize(2 * 1024 * 1024));
    }

    [Theory]
    [InlineData(0u, 0)] // Done
    [InlineData(232u, 1)] // NoData
    [InlineData(111u, 2)] // Grow
    [InlineData(5u, 3)] // Failed
    public void TheAdaptersAnswer_IsClassified(uint status, int expected) =>
        Assert.Equal((WindowsNative.AdaptersOutcome)expected, WindowsNative.ClassifyAdapters(status, 4096));

    [Fact]
    public void AnOverflowAnswer_IsGrown_UpToExactlyTheCap_AndRefusedOneByteBeyondIt()
    {
        Assert.Equal(WindowsNative.AdaptersOutcome.Grow, WindowsNative.ClassifyAdapters(111, MaxBytes - 1));
        Assert.Equal(WindowsNative.AdaptersOutcome.Grow, WindowsNative.ClassifyAdapters(111, MaxBytes));
        Assert.Equal(WindowsNative.AdaptersOutcome.Failed, WindowsNative.ClassifyAdapters(111, MaxBytes + 1));
    }

    [Fact]
    public void TheFirmwareSizeAnswer_ZeroIsMappedAndAnAbsurdSizeIsAnIoError()
    {
        Assert.Equal(HardwareFingerprintUnavailableReason.Missing, WindowsNative.FirmwareSizeFailure(0, 1168)!.Value.Reason);
        Assert.Equal(HardwareFingerprintUnavailableReason.PermissionDenied, WindowsNative.FirmwareSizeFailure(0, 5)!.Value.Reason);
        Assert.Equal(HardwareFingerprintUnavailableReason.IoError, WindowsNative.FirmwareSizeFailure(MaxBytes + 1, 0)!.Value.Reason);
        Assert.Null(WindowsNative.FirmwareSizeFailure(MaxBytes, 0));
        Assert.Null(WindowsNative.FirmwareSizeFailure(1, 0));
    }

    [Fact]
    public void TheFirmwareWriteAnswer_ZeroIsMappedAndMoreThanPromisedIsAnIoError()
    {
        Assert.Equal(HardwareFingerprintUnavailableReason.IoError, WindowsNative.FirmwareWriteFailure(0, 100, 31)!.Value.Reason);
        Assert.Equal(31, WindowsNative.FirmwareWriteFailure(0, 100, 31)!.Value.OsErrorCode);
        Assert.Equal(HardwareFingerprintUnavailableReason.IoError, WindowsNative.FirmwareWriteFailure(101, 100, 0)!.Value.Reason);
        Assert.Null(WindowsNative.FirmwareWriteFailure(100, 100, 0));
        Assert.Null(WindowsNative.FirmwareWriteFailure(60, 100, 0));
    }
}

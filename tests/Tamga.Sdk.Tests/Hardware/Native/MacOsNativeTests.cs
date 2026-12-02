using System.Runtime.Versioning;
using Xunit;

namespace Tamga.Sdk.Tests.Hardware.Native;

/// <summary>Runs only where the framework exists: the macOS CI leg and a Mac developer machine.</summary>
public sealed class MacOnlyFactAttribute : FactAttribute
{
    public MacOnlyFactAttribute()
    {
        if (!OperatingSystem.IsMacOS())
        {
            Skip = "IOKit exists on macOS only.";
        }
    }
}

[SupportedOSPlatform("macos")]
public class MacOsNativeTests
{
    [MacOnlyFact]
    public void ThePlatformUuid_IsReadWithoutRoot_AndLooksLikeAUuid()
    {
        var failure = MacOsNative.TryReadPlatformString("IOPlatformUUID", out var utf8);

        Assert.Equal(MacOsNative.ReadFailure.None, failure);
        Assert.NotNull(utf8);
        // Shape only: the value itself is never asserted on or printed.
        Assert.Equal(36, utf8!.Length);
        Assert.Equal((byte)'-', utf8[8]);
        Assert.Equal((byte)'-', utf8[23]);
    }

    [MacOnlyFact]
    public void ThePlatformSerial_IsReadAsANonEmptyString()
    {
        var failure = MacOsNative.TryReadPlatformString("IOPlatformSerialNumber", out var utf8);

        // Some virtual machines publish no serial; the contract for that case is "missing".
        Assert.True(failure is MacOsNative.ReadFailure.None or MacOsNative.ReadFailure.NoValue);
        if (failure == MacOsNative.ReadFailure.None)
        {
            Assert.NotEmpty(utf8!);
        }
    }

    [MacOnlyFact]
    public void AMissingProperty_IsNoValue_AndLeaksNothing()
    {
        var failure = MacOsNative.TryReadPlatformString("TamgaNoSuchProperty", out var utf8);

        Assert.Equal(MacOsNative.ReadFailure.NoValue, failure);
        Assert.Null(utf8);
    }

    [MacOnlyFact]
    public void RepeatedReads_ReleaseEverything_AndAgree()
    {
        _ = MacOsNative.TryReadPlatformString("IOPlatformUUID", out var first);
        for (var i = 0; i < 500; i++)
        {
            _ = MacOsNative.TryReadPlatformString("IOPlatformUUID", out var again);
            Assert.Equal(first, again);
        }
    }
}

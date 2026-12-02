namespace Tamga.Sdk;

/// <summary>Wires the platform reader to <see cref="HardwareDetector"/>.</summary>
internal static class HardwareFingerprintDetection
{
    internal static HardwareFingerprint Detect(string namespaceUuid, HardwareFingerprintOptions? options)
    {
        var platform = HardwareDetector.CurrentPlatform;
        return HardwareDetector.Detect(namespaceUuid, options, platform, ReaderFor(platform));
    }

    /// <summary>The reader for <paramref name="platform"/>; a platform this host is not running gets the reader that reads nothing, never another OS's native bindings.</summary>
    internal static IHardwareSourceReader ReaderFor(HardwarePlatform platform)
    {
        if (platform == HardwarePlatform.Windows && OperatingSystem.IsWindows())
        {
            return new WindowsHardwareReader();
        }

        if (platform == HardwarePlatform.MacOs && OperatingSystem.IsMacOS())
        {
            return new MacOsHardwareReader();
        }

        if (platform == HardwarePlatform.Linux)
        {
            return new LinuxHardwareReader();
        }

        // iOS, Android and everything else: this library has no binding for them, so no source can
        // be read. (The OS-install id of iOS and Android needs a platform API a plain net8.0 library
        // cannot call; use MachineFingerprint.Compute with an id of your own there.)
        return new UnsupportedHardwareReader();
    }

    /// <summary>Every source reports <c>not-on-this-platform</c>.</summary>
    private sealed class UnsupportedHardwareReader : IHardwareSourceReader
    {
        public SourceRead Read(HardwareFingerprintSource source) =>
            SourceRead.Fail(HardwareFingerprintUnavailableReason.NotOnThisPlatform);
    }
}

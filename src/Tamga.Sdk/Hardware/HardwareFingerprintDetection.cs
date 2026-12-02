namespace Tamga.Sdk;

/// <summary>Wires the platform reader to <see cref="HardwareDetector"/>.</summary>
internal static class HardwareFingerprintDetection
{
    internal static HardwareFingerprint Detect(string namespaceUuid, HardwareFingerprintOptions? options)
    {
        var platform = HardwareDetector.CurrentPlatform;
        return HardwareDetector.Detect(namespaceUuid, options, platform, ReaderFor(platform));
    }

    private static IHardwareSourceReader ReaderFor(HardwarePlatform platform)
    {
        if (platform == HardwarePlatform.Windows && OperatingSystem.IsWindows())
        {
            return new WindowsHardwareReader();
        }

        if (platform == HardwarePlatform.MacOs && OperatingSystem.IsMacOS())
        {
            return new MacOsHardwareReader();
        }

        // WAITING_FOR_VECTORS: the Linux reader follows the shared linux-tree vectors.
        return new UnsupportedHardwareReader();
    }

    /// <summary>Every source reports <c>not-on-this-platform</c>.</summary>
    private sealed class UnsupportedHardwareReader : IHardwareSourceReader
    {
        public SourceRead Read(HardwareFingerprintSource source) =>
            SourceRead.Fail(HardwareFingerprintUnavailableReason.NotOnThisPlatform);
    }
}

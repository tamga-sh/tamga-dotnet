using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;

namespace Tamga.Sdk;

/// <summary>
/// macOS: <c>IOPlatformUUID</c> and <c>IOPlatformSerialNumber</c> from <c>IOPlatformExpertDevice</c>.
/// No root, no process, no file read. Every other source does not exist on macOS.
/// </summary>
[SupportedOSPlatform("macos")]
internal sealed class MacOsHardwareReader : IHardwareSourceReader
{
    public SourceRead Read(HardwareFingerprintSource source) => source switch
    {
        HardwareFingerprintSource.PlatformUuid => ReadProperty("IOPlatformUUID", HardwareValueRules.Uuid),
        HardwareFingerprintSource.SmbiosSerial => ReadProperty("IOPlatformSerialNumber", HardwareValueRules.Serial),
        _ => SourceRead.Fail(HardwareFingerprintUnavailableReason.NotOnThisPlatform),
    };

    private static SourceRead ReadProperty(string property, Func<string, SourceRead> rule)
    {
        var failure = MacOsNative.TryReadPlatformString(property, out var utf8);
        if (failure != MacOsNative.ReadFailure.None || utf8 is null)
        {
            return failure switch
            {
                MacOsNative.ReadFailure.NoService => SourceRead.Fail(HardwareFingerprintUnavailableReason.IoError),
                _ => SourceRead.Fail(HardwareFingerprintUnavailableReason.Missing),
            };
        }

        try
        {
            return rule(Encoding.UTF8.GetString(utf8));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(utf8);
        }
    }
}

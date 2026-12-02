using System.Runtime.Versioning;
using System.Security.Cryptography;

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
        HardwareFingerprintSource.PlatformUuid => ReadProperty("IOPlatformUUID", static bytes => HardwareValueRules.Uuid(bytes)),
        HardwareFingerprintSource.SmbiosSerial => ReadProperty("IOPlatformSerialNumber", static bytes => HardwareValueRules.Serial(bytes)),
        _ => SourceRead.Fail(HardwareFingerprintUnavailableReason.NotOnThisPlatform),
    };

    private static SourceRead ReadProperty(string property, Func<byte[], SourceRead> rule)
    {
        var failure = MacOsNative.TryReadPlatformString(property, out var utf8);
        return FromNative(failure, utf8, rule);
    }

    /// <summary>Maps one native read onto a source result, wiping the bytes either way.</summary>
    internal static SourceRead FromNative(MacOsNative.ReadFailure failure, byte[]? utf8, Func<byte[], SourceRead> rule)
    {
        if (failure != MacOsNative.ReadFailure.None || utf8 is null)
        {
            return failure == MacOsNative.ReadFailure.NoService
                ? SourceRead.Fail(HardwareFingerprintUnavailableReason.IoError)
                : SourceRead.Fail(HardwareFingerprintUnavailableReason.Missing);
        }

        try
        {
            return rule(utf8);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(utf8);
        }
    }
}

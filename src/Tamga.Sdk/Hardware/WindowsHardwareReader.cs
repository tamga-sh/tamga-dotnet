using System.Runtime.Versioning;
using System.Security;
using System.Security.Cryptography;
using Microsoft.Win32;

namespace Tamga.Sdk;

/// <summary>
/// Windows, without administrator rights and without WMI: the firmware SMBIOS table, the disk
/// descriptor of the system volume, the adapter list and the registry. The decoding of each reply is
/// in <see cref="WindowsStructs"/>, <see cref="SmbiosParser"/> and <see cref="HardwareValueRules"/>;
/// this class only chooses what to ask for and maps failures onto the contract's reasons.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class WindowsHardwareReader : IHardwareSourceReader
{
    private const string CryptographyKey = @"SOFTWARE\Microsoft\Cryptography";
    private const string MachineGuidValue = "MachineGuid";

    public SourceRead Read(HardwareFingerprintSource source) => source switch
    {
        HardwareFingerprintSource.SmbiosSystemUuid => ReadSmbios(static fields => fields.SystemUuid),
        HardwareFingerprintSource.SmbiosSerial => ReadSmbios(static fields => SerialChain(fields)),
        HardwareFingerprintSource.BootDiskSerial => ReadBootDiskSerial(),
        HardwareFingerprintSource.PermanentMac => ReadPermanentMac(),
        HardwareFingerprintSource.OsMachineId => ReadMachineGuid(),
        _ => SourceRead.Fail(HardwareFingerprintUnavailableReason.NotOnThisPlatform),
    };

    /// <summary>The system serial, then the baseboard serial. Both candidates always exist, so an unusable chain reports the system serial's reason.</summary>
    internal static SourceRead SerialChain(SmbiosFields fields) => OrderedFallback.Resolve(
    [
        () => fields.SystemSerial,
        () => fields.BoardSerial,
    ]);

    private static SourceRead ReadSmbios(Func<SmbiosFields, SourceRead> select)
    {
        if (!WindowsNative.TryGetSmbiosTable(out var table, out var failure) || table is null)
        {
            return SourceRead.Fail(failure.Reason, failure.OsErrorCode);
        }

        try
        {
            return select(SmbiosParser.ParseRaw(table));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(table);
        }
    }

    private static SourceRead ReadBootDiskSerial()
    {
        var root = Path.GetPathRoot(Environment.SystemDirectory);
        var drive = root?.TrimEnd('\\');
        if (string.IsNullOrEmpty(drive))
        {
            return SourceRead.Fail(HardwareFingerprintUnavailableReason.IoError);
        }

        if (!WindowsNative.TryGetBootDiskSerial(drive, out var serial, out var failure))
        {
            return SourceRead.Fail(failure.Reason, failure.OsErrorCode);
        }

        try
        {
            return HardwareValueRules.Serial(serial);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(serial);
        }
    }

    private static SourceRead ReadPermanentMac()
    {
        if (!WindowsNative.TryGetAdapters(out var adapters, out var failure) || adapters is null)
        {
            return SourceRead.Fail(failure.Reason, failure.OsErrorCode);
        }

        return SelectAndWipe(adapters);
    }

    /// <summary>The <c>permanent-mac</c> result for a listed set of adapters; every copied address is wiped afterwards, whatever the outcome.</summary>
    internal static SourceRead SelectAndWipe(List<WindowsStructs.Adapter> adapters)
    {
        try
        {
            return WindowsStructs.SelectPermanentMac(adapters) is { } mac && HardwareValueRules.NormaliseMacBytes(mac) is { } text
                ? SourceRead.Ok(text)
                : SourceRead.Fail(HardwareFingerprintUnavailableReason.Missing);
        }
        finally
        {
            foreach (var adapter in adapters)
            {
                CryptographicOperations.ZeroMemory(adapter.Address);
            }
        }
    }

    /// <summary>
    /// A registry value through the machine-id rules. Anything that is not a string, or whose text holds
    /// a NUL, a control character or a non-ASCII character (a lone surrogate included), is
    /// <c>missing</c>: never truncated, never an exception that carries the raw character.
    /// </summary>
    internal static SourceRead FromRegistryValue(object? value, Action<byte[]>? rawBufferObserver = null) =>
        value is string text ? MachineIdFromText(text, rawBufferObserver) : SourceRead.Fail(HardwareFingerprintUnavailableReason.Missing);

    private static SourceRead MachineIdFromText(string text, Action<byte[]>? rawBufferObserver)
    {
        var bytes = HardwareValueRules.Utf8(text);
        rawBufferObserver?.Invoke(bytes);
        try
        {
            return HardwareValueRules.MachineId(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private static SourceRead ReadMachineGuid()
    {
        try
        {
            // Registry64 so a 32-bit process reads the same value as a 64-bit one.
            using var hive = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var key = hive.OpenSubKey(CryptographyKey, writable: false);
            // DoNotExpandEnvironmentNames: a value holding %NAME% is read as it is stored, never expanded from the process environment.
            return FromRegistryValue(key?.GetValue(MachineGuidValue, null, RegistryValueOptions.DoNotExpandEnvironmentNames));
        }
        catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException)
        {
            return SourceRead.Fail(HardwareFingerprintUnavailableReason.PermissionDenied);
        }
        catch (IOException)
        {
            return SourceRead.Fail(HardwareFingerprintUnavailableReason.IoError);
        }
    }
}

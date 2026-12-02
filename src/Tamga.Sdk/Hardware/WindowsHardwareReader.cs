using System.Runtime.Versioning;
using System.Security;
using System.Security.Cryptography;
using Microsoft.Win32;

namespace Tamga.Sdk;

/// <summary>
/// Windows, without administrator rights and without WMI: the firmware SMBIOS table, the disk
/// descriptor of the system volume, the adapter list and the registry. The decoding of each reply
/// is in <see cref="WindowsStructs"/> and <see cref="HardwareValueRules"/>; this class only chooses
/// what to ask for and maps failures onto the contract's reasons.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class WindowsHardwareReader : IHardwareSourceReader
{
    private const string CryptographyKey = @"SOFTWARE\Microsoft\Cryptography";
    private const string MachineGuidValue = "MachineGuid";

    public SourceRead Read(HardwareFingerprintSource source) => source switch
    {
        HardwareFingerprintSource.SmbiosSystemUuid => ReadSmbios(HardwareValueRules.SmbiosSystemUuid),
        HardwareFingerprintSource.SmbiosSerial => ReadSmbios(HardwareValueRules.SmbiosSerial),
        HardwareFingerprintSource.BootDiskSerial => ReadBootDiskSerial(),
        HardwareFingerprintSource.PermanentMac => ReadPermanentMac(),
        HardwareFingerprintSource.OsMachineId => ReadMachineGuid(),
        _ => SourceRead.Fail(HardwareFingerprintUnavailableReason.NotOnThisPlatform),
    };

    private delegate SourceRead SmbiosRule(ReadOnlySpan<byte> rawSmbiosData);

    private static SourceRead ReadSmbios(SmbiosRule rule)
    {
        if (!WindowsNative.TryGetSmbiosTable(out var table, out var failure) || table is null)
        {
            return SourceRead.Fail(failure.Reason, failure.OsErrorCode);
        }

        try
        {
            return rule(table);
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

        if (!WindowsNative.TryGetBootDiskSerial(drive, out var serial, out var failure) || serial is null)
        {
            return SourceRead.Fail(failure.Reason, failure.OsErrorCode);
        }

        try
        {
            return HardwareValueRules.SerialBytes(serial);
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

        if (adapters.Count == 0)
        {
            return SourceRead.Fail(HardwareFingerprintUnavailableReason.Missing);
        }

        // The adapter GUID name is stable across reboots where IfIndex is not; ordinal byte order.
        var first = adapters.MinBy(static a => a.Name, ByteArrayComparer.Instance);
        try
        {
            return HardwareValueRules.Mac(first.Mac);
        }
        finally
        {
            foreach (var adapter in adapters)
            {
                CryptographicOperations.ZeroMemory(adapter.Mac);
            }
        }
    }

    private static SourceRead ReadMachineGuid()
    {
        try
        {
            // Registry64 so a 32-bit process reads the same value as a 64-bit one.
            using var hive = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var key = hive.OpenSubKey(CryptographyKey, writable: false);
            return key?.GetValue(MachineGuidValue) is string guid
                ? HardwareValueRules.MachineId(guid)
                : SourceRead.Fail(HardwareFingerprintUnavailableReason.Missing);
        }
        catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException)
        {
            return SourceRead.Fail(HardwareFingerprintUnavailableReason.PermissionDenied);
        }
        catch (IOException ex)
        {
            return SourceRead.Fail(HardwareFingerprintUnavailableReason.IoError, ex.HResult & 0xFFFF);
        }
    }

    private sealed class ByteArrayComparer : IComparer<byte[]>
    {
        internal static readonly ByteArrayComparer Instance = new();

        public int Compare(byte[]? x, byte[]? y) => x.AsSpan().SequenceCompareTo(y.AsSpan());
    }
}

using System.Text;

namespace Tamga.Sdk;

/// <summary>
/// Linux, file reads only. One injectable root prefix covers <c>/sys</c>, <c>/run</c>, <c>/proc</c>,
/// <c>/etc</c> and <c>/var</c>, so a test points it at a fake tree. No process, no shell, no
/// <c>udevadm</c> or <c>lsblk</c>. Every read failure maps to exactly one reason: a path that does not
/// exist is <c>missing</c>, an access refusal is <c>permission-denied</c>, anything else is
/// <c>io-error</c>. <paramref name="rawBufferObserver"/> is a test seam: it is handed every raw buffer read,
/// so a test can prove each one is wiped afterwards.
/// </summary>
internal sealed class LinuxHardwareReader(string root, Action<byte[]>? rawBufferObserver = null) : IHardwareSourceReader
{
    /// <summary>More hops than this (a partition-to-parent or dm/md-to-slave move is one hop) is a loop or an absurd stack: an io-error.</summary>
    private const int MaxChainHops = 32;

    /// <summary>No identifier file approaches this; a larger one is not read to the end.</summary>
    private const int MaxFileBytes = 4 * 1024 * 1024;

    /// <summary>
    /// <c>/proc/self/mountinfo</c> is NEVER capped below what an array can hold: it grows with the number
    /// of mounts (a container host has thousands), and a cap that truncates it makes the root line
    /// vanish, so the source silently falls through to a weaker one on exactly the busiest machines.
    /// </summary>
    private const int MountInfoMaxBytes = 0x7FFFFFC7; // Array.MaxLength, which is not a constant

    private static readonly byte[] AssignTypePermanent = "0"u8.ToArray();

    /// <summary>The reader for the running system.</summary>
    internal LinuxHardwareReader()
        : this("/", null)
    {
    }

    public SourceRead Read(HardwareFingerprintSource source) => source switch
    {
        HardwareFingerprintSource.BootDiskSerial => ReadBootDiskSerial(),
        HardwareFingerprintSource.PermanentMac => ReadPermanentMac(),
        HardwareFingerprintSource.SmbiosSystemUuid => ReadSystemUuid(),
        HardwareFingerprintSource.SmbiosSerial => ReadSmbiosSerial(),
        HardwareFingerprintSource.OsMachineId => ReadMachineId(),
        _ => SourceRead.Fail(HardwareFingerprintUnavailableReason.NotOnThisPlatform),
    };

    // ---- smbios and machine-id: plain files ----

    private SourceRead ReadSystemUuid()
    {
        var file = ReadFile("sys/class/dmi/id/product_uuid");
        try
        {
            return file.Bytes is { } bytes ? HardwareValueRules.Uuid(bytes) : file.Failure;
        }
        finally
        {
            file.Wipe();
        }
    }

    private SourceRead ReadSmbiosSerial() => OrderedFallback.Resolve(
    [
        () => SerialCandidate("sys/class/dmi/id/product_serial"),
        () => SerialCandidate("sys/class/dmi/id/board_serial"),
    ]);

    private SourceRead ReadMachineId() => OrderedFallback.Resolve(
    [
        () => MachineIdCandidate("etc/machine-id"),
        () => MachineIdCandidate("var/lib/dbus/machine-id"),
    ]);

    private SourceRead? SerialCandidate(string relative) => Candidate(relative, static bytes => HardwareValueRules.Serial(bytes));

    private SourceRead? MachineIdCandidate(string relative) => Candidate(relative, static bytes => HardwareValueRules.MachineId(bytes));

    /// <summary>A file candidate: <see langword="null"/> when the file does not exist, otherwise its value or the reason it failed.</summary>
    private SourceRead? Candidate(string relative, Func<byte[], SourceRead> rule)
    {
        var file = ReadFile(relative);
        try
        {
            return file.IsAbsent ? null : file.Bytes is { } bytes ? rule(bytes) : file.Failure;
        }
        finally
        {
            file.Wipe();
        }
    }

    // ---- boot-disk-serial ----

    private SourceRead ReadBootDiskSerial()
    {
        var mountInfo = FileRead.Read(Path.Join(root, "proc/self/mountinfo"), MountInfoMaxBytes, rawBufferObserver);
        string? device;
        try
        {
            if (mountInfo.Bytes is not { } mountBytes)
            {
                return mountInfo.Failure;
            }

            device = MountInfo.RootDevice(mountBytes);
        }
        finally
        {
            mountInfo.Wipe();
        }

        if (device is null)
        {
            return Missing();
        }

        var start = Path.Join(root, "sys/dev/block", device);
        if (!Directory.Exists(start))
        {
            return Missing();
        }

        var disk = FindPhysicalDisk(ResolveLink(start), out var failure);
        return disk is null ? failure : SerialOfDisk(disk);
    }

    /// <summary>
    /// Walks the device stack by markers, never by names: a directory holding a file <c>partition</c> is
    /// a partition (go to its parent, the disk); one holding a subdirectory <c>dm</c> or <c>md</c> is a
    /// device-mapper or RAID device (go to the first of its <c>slaves/</c> entries, sorted bytewise);
    /// anything else is the physical disk.
    /// </summary>
    private static string? FindPhysicalDisk(string current, out SourceRead failure)
    {
        failure = default;
        for (var hops = 0; ; hops++)
        {
            if (hops > MaxChainHops)
            {
                failure = SourceRead.Fail(HardwareFingerprintUnavailableReason.IoError);
                return null;
            }

            string? next;
            if (File.Exists(Path.Join(current, "partition")))
            {
                next = Path.GetDirectoryName(current);
            }
            else if (Directory.Exists(Path.Join(current, "dm")) || Directory.Exists(Path.Join(current, "md")))
            {
                next = FirstSlave(Path.Join(current, "slaves"));
            }
            else
            {
                return current;
            }

            if (next is null)
            {
                failure = Missing();
                return null;
            }

            current = next;
        }
    }

    private static string? FirstSlave(string slaves)
    {
        string[] names;
        try
        {
            names = Directory.Exists(slaves)
                ? [.. Directory.EnumerateFileSystemEntries(slaves).Select(static p => Path.GetFileName(p))]
                : [];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }

        if (names.Length == 0)
        {
            return null;
        }

        Array.Sort(names, Utf8Bytewise.Instance);
        var entry = Path.Join(slaves, names[0]);
        return Directory.Exists(entry) ? ResolveLink(entry) : null;
    }

    /// <summary>The directory a symlink points at, with the relative target resolved lexically against the link's own directory; the path itself when it is not a symlink.</summary>
    private static string ResolveLink(string path)
    {
        string? target;
        try
        {
            target = new DirectoryInfo(path).LinkTarget;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return path;
        }

        return target is null
            ? path
            : Path.TrimEndingDirectorySeparator(Path.GetFullPath(target, Path.GetDirectoryName(path) ?? path));
    }

    private SourceRead SerialOfDisk(string disk)
    {
        var dev = ReadIn(disk, "dev");
        string? majMin;
        try
        {
            if (dev.Bytes is not { } devBytes)
            {
                return dev.IsAbsent ? Missing() : dev.Failure;
            }

            var trimmed = HardwareValueRules.TrimAscii(devBytes);
            majMin = MountInfo.IsDeviceNumber(trimmed) ? Encoding.ASCII.GetString(trimmed) : null;
        }
        finally
        {
            dev.Wipe();
        }

        if (majMin is null)
        {
            return Missing();
        }

        var udev = ReadFile($"run/udev/data/b{majMin}");
        try
        {
            var diskName = Path.GetFileName(disk);
            return OrderedFallback.Resolve(
            [
                () => udev.IsAbsent ? null : udev.Bytes is { } b ? UdevParser.Candidate(b, UdevParser.SerialShortKey) : udev.Failure,
                () => udev.IsAbsent || udev.Bytes is null ? null : UdevParser.Candidate(udev.Bytes, UdevParser.ScsiSerialKey),
                () => NvmeController(diskName) is { } controller ? SerialCandidate($"sys/class/nvme/{controller}/serial") : null,
            ]);
        }
        finally
        {
            udev.Wipe();
        }
    }

    /// <summary><c>nvme&lt;N&gt;</c> for a disk named exactly <c>nvme&lt;N&gt;n&lt;M&gt;</c>; <see langword="null"/> for any other name (a native-multipath <c>nvme0c1n1</c> has no fallback).</summary>
    internal static string? NvmeController(string diskName)
    {
        const string prefix = "nvme";
        if (!diskName.StartsWith(prefix, StringComparison.Ordinal))
        {
            return null;
        }

        var i = prefix.Length;
        var controllerDigits = CountDigits(diskName, i);
        if (controllerDigits == 0)
        {
            return null;
        }

        i += controllerDigits;
        if (i >= diskName.Length || diskName[i] != 'n')
        {
            return null;
        }

        var namespaceDigits = CountDigits(diskName, i + 1);
        return namespaceDigits > 0 && i + 1 + namespaceDigits == diskName.Length
            ? diskName[..(prefix.Length + controllerDigits)]
            : null;
    }

    private static int CountDigits(string text, int from)
    {
        var count = 0;
        while (from + count < text.Length && text[from + count] is >= '0' and <= '9')
        {
            count++;
        }

        return count;
    }

    // ---- permanent-mac ----

    private SourceRead ReadPermanentMac()
    {
        var netDirectory = Path.Join(root, "sys/class/net");
        string[] names;
        try
        {
            if (!Directory.Exists(netDirectory))
            {
                return Missing();
            }

            names = [.. Directory.EnumerateFileSystemEntries(netDirectory).Select(static p => Path.GetFileName(p))];
        }
        catch (UnauthorizedAccessException)
        {
            return SourceRead.Fail(HardwareFingerprintUnavailableReason.PermissionDenied);
        }
        catch (IOException)
        {
            return SourceRead.Fail(HardwareFingerprintUnavailableReason.IoError);
        }

        Array.Sort(names, Utf8Bytewise.Instance);
        foreach (var name in names)
        {
            if (EligibleMac(Path.Join(netDirectory, name), name) is { } mac)
            {
                return SourceRead.Ok(mac);
            }
        }

        return Missing();
    }

    /// <summary>The interface's MAC if it passes every test of contract 3.3, otherwise <see langword="null"/>: a failing interface is skipped, never an error.</summary>
    private string? EligibleMac(string directory, string name)
    {
        if (name == "lo" || !IsPermanentAddress(directory) || !HasNonUsbPhysicalDevice(directory))
        {
            return null;
        }

        var address = ReadIn(directory, "address");
        try
        {
            var mac = address.Bytes is { } bytes ? HardwareValueRules.NormaliseMacText(bytes) : null;
            return mac is null or "00:00:00:00:00:00" or "ff:ff:ff:ff:ff:ff" ? null : mac;
        }
        finally
        {
            address.Wipe();
        }
    }

    private bool IsPermanentAddress(string directory)
    {
        var file = ReadIn(directory, "addr_assign_type");
        try
        {
            return file.Bytes is { } bytes && HardwareValueRules.TrimAscii(bytes).SequenceEqual(AssignTypePermanent);
        }
        finally
        {
            file.Wipe();
        }
    }

    /// <summary><c>device</c> is a symlink and <c>device/subsystem</c> is a symlink whose target does not end in <c>usb</c>.</summary>
    private static bool HasNonUsbPhysicalDevice(string directory)
    {
        var device = Path.Join(directory, "device");
        var subsystem = Path.Join(device, "subsystem");
        try
        {
            if (new DirectoryInfo(device).LinkTarget is null || new DirectoryInfo(subsystem).LinkTarget is not { } target)
            {
                return false;
            }

            var lastComponent = target.TrimEnd('/').Split('/')[^1];
            return lastComponent != "usb";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    // ---- file access ----

    private static SourceRead Missing() => SourceRead.Fail(HardwareFingerprintUnavailableReason.Missing);

    private FileRead ReadFile(string relative) => FileRead.Read(Path.Join(root, relative), MaxFileBytes, rawBufferObserver);

    private FileRead ReadIn(string directory, string name) => FileRead.Read(Path.Join(directory, name), MaxFileBytes, rawBufferObserver);

    /// <summary>The outcome of reading one file: its bytes, or why not.</summary>
    private readonly struct FileRead
    {
        private FileRead(byte[]? bytes, SourceRead failure, bool isAbsent)
        {
            Bytes = bytes;
            Failure = failure;
            IsAbsent = isAbsent;
        }

        internal byte[]? Bytes { get; }

        internal SourceRead Failure { get; }

        internal bool IsAbsent { get; }

        internal void Wipe()
        {
            if (Bytes is not null)
            {
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(Bytes);
            }
        }

        internal static FileRead Read(string path, int maxBytes, Action<byte[]>? observer)
        {
            try
            {
                using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1, FileOptions.None);
                var bytes = ReadToEnd(stream, maxBytes);
                if (bytes is not null)
                {
                    observer?.Invoke(bytes);
                }

                return bytes is null
                    ? new FileRead(null, SourceRead.Fail(HardwareFingerprintUnavailableReason.IoError), isAbsent: false)
                    : new FileRead(bytes, default, isAbsent: false);
            }
            catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
            {
                return new FileRead(null, Missing(), isAbsent: true);
            }
            catch (UnauthorizedAccessException)
            {
                // .NET reports opening a directory as an access refusal; it is not one (EISDIR), and the
                // contract keeps permission-denied for EACCES alone.
                return new FileRead(
                    null,
                    SourceRead.Fail(Directory.Exists(path) ? HardwareFingerprintUnavailableReason.IoError : HardwareFingerprintUnavailableReason.PermissionDenied),
                    isAbsent: false);
            }
            catch (IOException)
            {
                return new FileRead(null, SourceRead.Fail(HardwareFingerprintUnavailableReason.IoError), isAbsent: false);
            }
        }

        /// <summary>Reads to the end (sysfs and procfs files report a length of 0, so the length cannot size the buffer); <see langword="null"/> past <paramref name="maxBytes"/>. The buffer is wiped on every path, a failed read included.</summary>
        private static byte[]? ReadToEnd(Stream stream, int maxBytes)
        {
            var buffer = new byte[256];
            var length = 0;
            try
            {
                while (true)
                {
                    if (length == buffer.Length)
                    {
                        if (buffer.Length >= maxBytes)
                        {
                            return null;
                        }

                        var bigger = new byte[(int)Math.Min((long)buffer.Length * 4, maxBytes)];
                        buffer.AsSpan(0, length).CopyTo(bigger);
                        System.Security.Cryptography.CryptographicOperations.ZeroMemory(buffer);
                        buffer = bigger;
                    }

                    var read = stream.Read(buffer, length, buffer.Length - length);
                    if (read == 0)
                    {
                        return buffer.AsSpan(0, length).ToArray();
                    }

                    length += read;
                }
            }
            finally
            {
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(buffer);
            }
        }
    }

    /// <summary>Orders names by their UTF-8 bytes.</summary>
    private sealed class Utf8Bytewise : IComparer<string>
    {
        internal static readonly Utf8Bytewise Instance = new();

        public int Compare(string? x, string? y) =>
            Encoding.UTF8.GetBytes(x ?? string.Empty).AsSpan().SequenceCompareTo(Encoding.UTF8.GetBytes(y ?? string.Empty));
    }
}

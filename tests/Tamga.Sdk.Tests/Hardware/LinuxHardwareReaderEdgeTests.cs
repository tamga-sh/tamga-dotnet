using System.Runtime.Versioning;
using Xunit;

namespace Tamga.Sdk.Tests.Hardware;

/// <summary>Runs on Unix hosts that are not root: chmod cannot refuse a read to root.</summary>
public sealed class UnixNonRootFactAttribute : FactAttribute
{
    public UnixNonRootFactAttribute()
    {
        if (OperatingSystem.IsWindows() || Environment.UserName == "root")
        {
            Skip = "Needs a Unix host and an unprivileged user so that chmod can refuse a read.";
        }
    }
}

/// <summary>The failure mappings a materialised tree cannot express portably (a real EACCES, a directory where a file belongs, an oversized file).</summary>
public sealed class LinuxHardwareReaderEdgeTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "tamga-hwfp-edge-" + Guid.NewGuid().ToString("N"));

    public LinuxHardwareReaderEdgeTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        try
        {
            Directory.Delete(_root, recursive: true);
        }
        catch (IOException)
        {
            // Left to the OS temp cleaner.
        }
    }

    private string Put(string relative, byte[] bytes)
    {
        var path = Path.Join(_root, relative);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllBytes(path, bytes);
        return path;
    }

    private SourceRead Read(HardwareFingerprintSource source) => new LinuxHardwareReader(_root).Read(source);

    [Fact]
    public void ADirectoryWhereAFileBelongs_IsAnIoError_NotAPermissionRefusal()
    {
        Directory.CreateDirectory(Path.Join(_root, "etc/machine-id"));

        Assert.Equal("reason:io-error", HardwareVectors.Describe(Read(HardwareFingerprintSource.OsMachineId)));
    }

    [Fact]
    public void AnOversizedFile_IsAnIoError_NotReadToTheEnd()
    {
        Put("etc/machine-id", new byte[5 * 1024 * 1024]);

        Assert.Equal("reason:io-error", HardwareVectors.Describe(Read(HardwareFingerprintSource.OsMachineId)));
    }

    [UnixNonRootFact]
    [UnsupportedOSPlatform("windows")]
    public void ARefusedRead_IsPermissionDenied_AndTheFirstExistingCandidateSetsTheReason()
    {
        var path = Put("sys/class/dmi/id/product_uuid", "4c4c4544-0042-3510-8039-b7c04f594d32\n"u8.ToArray());
        File.SetUnixFileMode(path, UnixFileMode.None);
        Put("etc/machine-id", "0123abcd\n"u8.ToArray());
        File.SetUnixFileMode(Path.Join(_root, "etc/machine-id"), UnixFileMode.None);

        try
        {
            Assert.Equal("reason:permission-denied", HardwareVectors.Describe(Read(HardwareFingerprintSource.SmbiosSystemUuid)));
            Assert.Equal("reason:permission-denied", HardwareVectors.Describe(Read(HardwareFingerprintSource.OsMachineId)));
        }
        finally
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            File.SetUnixFileMode(Path.Join(_root, "etc/machine-id"), UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
    }

    [UnixNonRootFact]
    [UnsupportedOSPlatform("windows")]
    public void AnUnreadableNetClass_IsPermissionDenied_AndAnUnreadableSlavesDirectoryIsMissing()
    {
        var net = Path.Join(_root, "sys/class/net");
        Directory.CreateDirectory(net);
        File.SetUnixFileMode(net, UnixFileMode.None);
        try
        {
            Assert.Equal("reason:permission-denied", HardwareVectors.Describe(Read(HardwareFingerprintSource.PermanentMac)));
        }
        finally
        {
            File.SetUnixFileMode(net, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
    }

    [Fact]
    public void TheDefaultReader_ReadsTheRunningSystem_WithoutThrowing()
    {
        var reader = new LinuxHardwareReader();

        foreach (var source in Enum.GetValues<HardwareFingerprintSource>())
        {
            var first = HardwareVectors.Describe(reader.Read(source));
            Assert.Equal(first, HardwareVectors.Describe(reader.Read(source)));
        }
    }

    [UnixOnlyFact]
    public void ALargeMountInfo_IsNeverTruncated_SoTheRootLineIsStillFound()
    {
        // ~6 MiB, far past any identifier-file cap: the root line is the LAST line. A reader that capped
        // /proc/self/mountinfo would lose it and silently fall through to a weaker source.
        var sysfs = "sys/devices/pci0000:00/0000:00:1f.2/block/sda";
        Directory.CreateDirectory(Path.Join(_root, sysfs));
        File.WriteAllText(Path.Join(_root, sysfs, "dev"), "8:0\n");
        Directory.CreateDirectory(Path.Join(_root, "sys/dev/block"));
        File.CreateSymbolicLink(Path.Join(_root, "sys/dev/block/8:0"), "../../devices/pci0000:00/0000:00:1f.2/block/sda");
        Put("run/udev/data/b8:0", "E:ID_SERIAL_SHORT=BIGMOUNTS-1\n"u8.ToArray());

        var text = new System.Text.StringBuilder();
        for (var i = 0; i < 150_000; i++)
        {
            text.Append(i).Append(" 28 0:").Append(i + 100).Append(" / /mnt/volume-").Append(i).Append(" rw - tmpfs tmpfs rw\n");
        }

        text.Append("28 1 8:0 / / rw - ext4 /dev/sda rw\n");
        var bytes = System.Text.Encoding.UTF8.GetBytes(text.ToString());
        Assert.True(bytes.Length > 5 * 1024 * 1024);
        Put("proc/self/mountinfo", bytes);

        Assert.Equal("value:BIGMOUNTS-1", HardwareVectors.Describe(Read(HardwareFingerprintSource.BootDiskSerial)));
    }

    [UnixOnlyFact]
    public void AMountInfoOver100KB_KeepsItsRootLine()
    {
        var sysfs = "sys/devices/pci0000:00/0000:00:1f.2/block/sda";
        Directory.CreateDirectory(Path.Join(_root, sysfs));
        File.WriteAllText(Path.Join(_root, sysfs, "dev"), "8:0\n");
        Directory.CreateDirectory(Path.Join(_root, "sys/dev/block"));
        File.CreateSymbolicLink(Path.Join(_root, "sys/dev/block/8:0"), "../../devices/pci0000:00/0000:00:1f.2/block/sda");
        Put("run/udev/data/b8:0", "E:ID_SERIAL_SHORT=MOUNTS-700\n"u8.ToArray());

        var text = new System.Text.StringBuilder();
        for (var i = 0; i < 1500; i++)
        {
            text.Append(i).Append(" 28 0:").Append(i + 100).Append(" / /var/lib/containers/storage/overlay/mount-").Append(i).Append(" rw - overlay overlay rw\n");
        }

        text.Append("28 1 8:0 / / rw - ext4 /dev/sda rw\n");
        var bytes = System.Text.Encoding.UTF8.GetBytes(text.ToString());
        Assert.InRange(bytes.Length, 100 * 1024, 1024 * 1024);
        Put("proc/self/mountinfo", bytes);

        Assert.Equal("value:MOUNTS-700", HardwareVectors.Describe(Read(HardwareFingerprintSource.BootDiskSerial)));
    }

    [Theory]
    [InlineData("../../etc")]
    [InlineData("8:0/../../x")]
    [InlineData("8:")]
    [InlineData(":0")]
    [InlineData("8:0:1")]
    [InlineData("8 :0")]
    [InlineData("0x8:0")]
    [InlineData("-1:0")]
    [InlineData("12345678901:0")]
    [InlineData("\u0663:\u0664")]
    [InlineData("8:0\0")]
    public void AMalformedRootMountDevice_IsMissing_AndNeverBuildsAPathFromIt(string device)
    {
        // A canary where a traversal would land: it must never be read.
        Put("sys/dev/block/canary", "x"u8.ToArray());
        Put("proc/self/mountinfo", System.Text.Encoding.UTF8.GetBytes($"28 1 {device} / / rw - ext4 /dev/sda rw\n"));

        Assert.Equal("reason:missing", HardwareVectors.Describe(Read(HardwareFingerprintSource.BootDiskSerial)));
    }

    [UnixOnlyTheory]
    [InlineData("8:0/../x")]
    [InlineData("../../x:1")]
    [InlineData("8:")]
    [InlineData("8:0:1")]
    [InlineData("8 : 0")]
    [InlineData("\u0663:\u0664")]
    [InlineData("")]
    public void AMalformedDiskDevFile_IsMissing_AndNeverBuildsAUdevPathFromIt(string dev)
    {
        var disk = "sys/devices/pci0000:00/block/sda";
        Directory.CreateDirectory(Path.Join(_root, disk));
        File.WriteAllText(Path.Join(_root, disk, "dev"), dev);
        Directory.CreateDirectory(Path.Join(_root, "sys/dev/block"));
        File.CreateSymbolicLink(Path.Join(_root, "sys/dev/block/8:0"), "../../devices/pci0000:00/block/sda");
        Put("proc/self/mountinfo", "28 1 8:0 / / rw - ext4 /dev/sda rw\n"u8.ToArray());
        // The udev file a lenient parser might reach: it carries a usable serial, which must NOT be returned.
        Put("run/udev/data/b8:0", "E:ID_SERIAL_SHORT=SHOULD-NOT-BE-REACHED\n"u8.ToArray());

        Assert.Equal("reason:missing", HardwareVectors.Describe(Read(HardwareFingerprintSource.BootDiskSerial)));
    }

    private void BuildNvmeRoot(bool withNvmeSerial)
    {
        var disk = "sys/devices/pci0000:00/nvme/nvme0/nvme0n1";
        Directory.CreateDirectory(Path.Join(_root, disk));
        File.WriteAllText(Path.Join(_root, disk, "dev"), "259:0\n");
        Directory.CreateDirectory(Path.Join(_root, "sys/dev/block"));
        File.CreateSymbolicLink(Path.Join(_root, "sys/dev/block/259:0"), "../../devices/pci0000:00/nvme/nvme0/nvme0n1");
        Put("proc/self/mountinfo", "28 1 259:0 / / rw - ext4 /dev/nvme0n1 rw\n"u8.ToArray());
        if (withNvmeSerial)
        {
            Put("sys/class/nvme/nvme0/serial", "NVME-SN-77  \n"u8.ToArray());
        }
    }

    [UnixNonRootFact]
    [UnsupportedOSPlatform("windows")]
    public void AnUnreadableUdevFile_FallsThroughToTheNvmeSerial_OrReportsPermissionDenied()
    {
        BuildNvmeRoot(withNvmeSerial: true);
        var udev = Put("run/udev/data/b259:0", "E:ID_SERIAL_SHORT=NOT-READABLE\n"u8.ToArray());
        File.SetUnixFileMode(udev, UnixFileMode.None);
        try
        {
            Assert.Equal("value:NVME-SN-77", HardwareVectors.Describe(Read(HardwareFingerprintSource.BootDiskSerial)));

            File.Delete(Path.Join(_root, "sys/class/nvme/nvme0/serial"));
            Assert.Equal("reason:permission-denied", HardwareVectors.Describe(Read(HardwareFingerprintSource.BootDiskSerial)));
        }
        finally
        {
            File.SetUnixFileMode(udev, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
    }

    [UnixNonRootFact]
    [UnsupportedOSPlatform("windows")]
    public void AnUnreadableDiskDevFile_IsPermissionDenied_NotMissing()
    {
        var disk = "sys/devices/pci0000:00/block/sda";
        Directory.CreateDirectory(Path.Join(_root, disk));
        var dev = Path.Join(_root, disk, "dev");
        File.WriteAllText(dev, "8:0\n");
        Directory.CreateDirectory(Path.Join(_root, "sys/dev/block"));
        File.CreateSymbolicLink(Path.Join(_root, "sys/dev/block/8:0"), "../../devices/pci0000:00/block/sda");
        Put("proc/self/mountinfo", "28 1 8:0 / / rw - ext4 /dev/sda rw\n"u8.ToArray());
        File.SetUnixFileMode(dev, UnixFileMode.None);
        try
        {
            Assert.Equal("reason:permission-denied", HardwareVectors.Describe(Read(HardwareFingerprintSource.BootDiskSerial)));
        }
        finally
        {
            File.SetUnixFileMode(dev, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
    }

    [UnixNonRootFact]
    [UnsupportedOSPlatform("windows")]
    public void AnUnreadableSlavesDirectory_IsMissing_NotAnException()
    {
        Put("proc/self/mountinfo", "28 1 253:0 / / rw - ext4 /dev/mapper/x rw\n"u8.ToArray());
        var dm = "sys/devices/virtual/block/dm-0";
        Directory.CreateDirectory(Path.Join(_root, dm, "dm"));
        var slaves = Path.Join(_root, dm, "slaves");
        Directory.CreateDirectory(slaves);
        Directory.CreateDirectory(Path.Join(_root, "sys/dev/block"));
        File.CreateSymbolicLink(Path.Join(_root, "sys/dev/block/253:0"), "../../devices/virtual/block/dm-0");
        File.SetUnixFileMode(slaves, UnixFileMode.None);
        try
        {
            Assert.Equal("reason:missing", HardwareVectors.Describe(Read(HardwareFingerprintSource.BootDiskSerial)));
        }
        finally
        {
            File.SetUnixFileMode(slaves, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
    }

    [Fact]
    public void AnAbsentFile_IsMissing_ForEveryFileSource()
    {
        foreach (var source in new[]
        {
            HardwareFingerprintSource.SmbiosSystemUuid,
            HardwareFingerprintSource.SmbiosSerial,
            HardwareFingerprintSource.OsMachineId,
            HardwareFingerprintSource.BootDiskSerial,
            HardwareFingerprintSource.PermanentMac,
        })
        {
            Assert.Equal("reason:missing", HardwareVectors.Describe(Read(source)));
        }
    }

    private (LinuxHardwareReader Reader, List<(byte[] Live, byte[] Snapshot)> Buffers) ObservedReader()
    {
        var buffers = new List<(byte[] Live, byte[] Snapshot)>();
        return (new LinuxHardwareReader(_root, live => buffers.Add((live, live.ToArray()))), buffers);
    }

    [Fact]
    public void EveryRawBufferOfTheFileSources_IsWipedAfterTheRead_OnSuccessAndOnFailure()
    {
        Put("etc/machine-id", "6a1b2c3d4e5f60718293a4b5c6d7e8f9\n"u8.ToArray());
        Put("sys/class/dmi/id/product_uuid", "4c4c4544-0042-3510-8039-b7c04f594d32\n"u8.ToArray());
        Put("sys/class/dmi/id/product_serial", "RAW-SERIAL-ONE\n"u8.ToArray());
        Put("sys/class/dmi/id/board_serial", "To be filled by O.E.M.\n"u8.ToArray());
        var (reader, buffers) = ObservedReader();

        Assert.StartsWith("value:", HardwareVectors.Describe(reader.Read(HardwareFingerprintSource.OsMachineId)));
        Assert.StartsWith("value:", HardwareVectors.Describe(reader.Read(HardwareFingerprintSource.SmbiosSystemUuid)));
        Assert.StartsWith("value:", HardwareVectors.Describe(reader.Read(HardwareFingerprintSource.SmbiosSerial)));

        // A failing pipeline (placeholder, malformed UUID) wipes too.
        Put("sys/class/dmi/id/product_uuid", "00000000-0000-0000-0000-000000000000\n"u8.ToArray());
        Put("etc/machine-id", "none\n"u8.ToArray());
        Assert.Equal("reason:placeholder", HardwareVectors.Describe(reader.Read(HardwareFingerprintSource.SmbiosSystemUuid)));
        Assert.Equal("reason:placeholder", HardwareVectors.Describe(reader.Read(HardwareFingerprintSource.OsMachineId)));

        Assert.True(buffers.Count >= 5, $"only {buffers.Count} buffers were observed");
        Assert.All(buffers, b =>
        {
            Assert.Contains(b.Snapshot, x => x != 0); // it held real bytes when it was read
            Assert.All(b.Live, x => Assert.Equal(0, x)); // and none survives the read
        });
    }

    [UnixOnlyFact]
    public void EveryRawBufferOfTheDiskAndMacSources_IsWipedAfterTheRead()
    {
        var disk = "sys/devices/pci0000:00/block/sda";
        Directory.CreateDirectory(Path.Join(_root, disk));
        File.WriteAllText(Path.Join(_root, disk, "dev"), "8:0\n");
        Directory.CreateDirectory(Path.Join(_root, "sys/dev/block"));
        File.CreateSymbolicLink(Path.Join(_root, "sys/dev/block/8:0"), "../../devices/pci0000:00/block/sda");
        Put("proc/self/mountinfo", "28 1 8:0 / / rw - ext4 /dev/sda rw\n"u8.ToArray());
        Put("run/udev/data/b8:0", "E:ID_SERIAL_SHORT=DISK-SERIAL-1\n"u8.ToArray());
        var net = "sys/devices/pci0000:00/0000:00:03.0/net/eth0";
        Directory.CreateDirectory(Path.Join(_root, "sys/devices/pci0000:00/0000:00:03.0/bus"));
        Put($"{net}/addr_assign_type", "0\n"u8.ToArray());
        Put($"{net}/address", "52:54:00:12:34:56\n"u8.ToArray());
        Directory.CreateDirectory(Path.Join(_root, "sys/class/net"));
        File.CreateSymbolicLink(Path.Join(_root, "sys/class/net/eth0"), "../../devices/pci0000:00/0000:00:03.0/net/eth0");
        File.CreateSymbolicLink(Path.Join(_root, net, "device"), "../..");
        File.CreateSymbolicLink(Path.Join(_root, "sys/devices/pci0000:00/0000:00:03.0/subsystem"), "../../../bus/pci");
        var (reader, buffers) = ObservedReader();

        Assert.Equal("value:DISK-SERIAL-1", HardwareVectors.Describe(reader.Read(HardwareFingerprintSource.BootDiskSerial)));
        Assert.Equal("value:52:54:00:12:34:56", HardwareVectors.Describe(reader.Read(HardwareFingerprintSource.PermanentMac)));

        Assert.True(buffers.Count >= 5, $"only {buffers.Count} buffers were observed");
        Assert.All(buffers, b =>
        {
            Assert.Contains(b.Snapshot, x => x != 0);
            Assert.All(b.Live, x => Assert.Equal(0, x));
        });
    }

    [Fact]
    public void ASourceTheLinuxReaderDoesNotHave_IsNotOnThisPlatform() =>
        Assert.Equal("reason:not-on-this-platform", HardwareVectors.Describe(Read(HardwareFingerprintSource.PlatformUuid)));

    [Fact]
    public void ANetClassThatIsAFile_IsMissing()
    {
        Put("sys/class/net", "not a directory"u8.ToArray());

        Assert.Equal("reason:missing", HardwareVectors.Describe(Read(HardwareFingerprintSource.PermanentMac)));
    }

    [Fact]
    public void ARootMountWithAMalformedDevice_IsMissing_NotAnEarlierLinesDevice()
    {
        Put("proc/self/mountinfo", "28 1 8:1 / / rw - ext4 /dev/a rw\n29 1 8x1 / / rw - ext4 /dev/b rw\n"u8.ToArray());

        Assert.Equal("reason:missing", HardwareVectors.Describe(Read(HardwareFingerprintSource.BootDiskSerial)));
    }

    [Theory]
    [InlineData("nvme0n1", "nvme0")]
    [InlineData("nvme12n34", "nvme12")]
    [InlineData("nvme0c1n1", null)]
    [InlineData("nvme0n1p1", null)]
    [InlineData("nvme0", null)]
    [InlineData("nvmen1", null)]
    [InlineData("nvme0n", null)]
    [InlineData("nvme0nx", null)]
    [InlineData("sda", null)]
    [InlineData("", null)]
    public void TheNvmeController_IsDerivedOnlyFromAnExactNvmeDiskName(string diskName, string? expected) =>
        Assert.Equal(expected, LinuxHardwareReader.NvmeController(diskName));
}

using System.Text;
using Xunit;

namespace Tamga.Sdk.Tests.Hardware;

public class MountInfoTests
{
    private static string? Root(string text) => MountInfo.RootDevice(Encoding.UTF8.GetBytes(text));

    [Fact]
    public void TheLastRootLineWins()
    {
        Assert.Equal("8:2", Root("1 0 0:1 / / rw - rootfs rootfs rw\n28 1 8:2 / / rw - ext4 /dev/sda2 rw\n"));
    }

    [Fact]
    public void FieldsAreSplitOnTheAsciiSpaceOnly_ANonBreakingSpaceInAPathDoesNotHideTheRootLine()
    {
        // U+00A0 (and U+2003, U+3000, NEL) are Unicode whitespace; the kernel escapes only space, tab,
        // newline and backslash, so none of them separates fields.
        Assert.Equal("8:1", Root("36 35 8:1 /a\u00A0b / rw - ext4 /dev/sda1 rw\n"));
        Assert.Equal("8:1", Root("36 35 8:1 /a\u2003b / rw - ext4 /dev/sda1 rw\n"));
        Assert.Equal("8:1", Root("36 35 8:1 /a\u3000b / rw - ext4 /dev/sda1 rw\n"));
        Assert.Equal("8:1", Root("36 35 8:1 /a\u0085b / rw - ext4 /dev/sda1 rw\n"));
        Assert.Equal("8:1", Root("36 35 8:1 /with\\040space / rw - ext4 /dev/sda1 rw\n"));
        Assert.Null(Root("36 35 8:1 /x /\u00A0 rw - ext4 /dev/sda1 rw\n"));
    }

    [Fact]
    public void OnlyAnExactSlashMountPointCounts()
    {
        Assert.Null(Root("28 1 8:2 / /boot rw - ext4 /dev/sda1 rw\n29 1 8:3 /x /mnt rw - ext4 /dev/sda3 rw\n"));
        Assert.Null(Root("28 1 8:2 / // rw - ext4 /dev/sda1 rw\n"));
        Assert.Equal("8:2", Root("28 1 8:2 /sub / rw - ext4 /dev/sda2 rw"));
    }

    [Theory]
    [InlineData("")]
    [InlineData("\n\n")]
    [InlineData("28 1 8:2 /\n")]
    [InlineData("28 1\n")]
    public void ShortOrEmptyInput_HasNoRootLine(string text) => Assert.Null(Root(text));

    [Theory]
    [InlineData("8:2", true)]
    [InlineData("253:12", true)]
    [InlineData("8:", false)]
    [InlineData(":8", false)]
    [InlineData("8", false)]
    [InlineData("8:2:3", false)]
    [InlineData("a:2", false)]
    [InlineData("12345678901:2", false)]
    [InlineData("", false)]
    public void ADeviceNumber_IsDigitsColonDigits(string text, bool expected) =>
        Assert.Equal(expected, MountInfo.IsDeviceNumber(Encoding.ASCII.GetBytes(text)));

    [Fact]
    public void AMountInfoOver100KB_AndOver5MiB_StillYieldsTheLastRootLine()
    {
        var text = new StringBuilder();
        for (var i = 0; i < 1500; i++)
        {
            text.Append(i).Append(" 28 0:").Append(i + 100).Append(" / /var/lib/containers/overlay/mount-").Append(i).Append(" rw - overlay overlay rw\n");
        }

        text.Append("28 1 8:7 / / rw - ext4 /dev/sda rw\n");
        Assert.InRange(text.Length, 100 * 1024, 1024 * 1024);
        Assert.Equal("8:7", Root(text.ToString()));

        for (var i = 0; i < 150_000; i++)
        {
            text.Append(i).Append(" 28 0:").Append(i + 100).Append(" / /mnt/volume-").Append(i).Append(" rw - tmpfs tmpfs rw\n");
        }

        text.Append("29 1 9:9 / / rw - ext4 /dev/sdb rw\n");
        Assert.True(text.Length > 5 * 1024 * 1024);
        Assert.Equal("9:9", Root(text.ToString()));
    }

    [Fact]
    public void ArbitraryBytes_NeverThrow()
    {
        var random = new Random(5);
        var buffer = new byte[300];
        for (var i = 0; i < 20_000; i++)
        {
            random.NextBytes(buffer);
            _ = MountInfo.RootDevice(buffer.AsSpan(0, random.Next(0, buffer.Length)));
        }
    }
}

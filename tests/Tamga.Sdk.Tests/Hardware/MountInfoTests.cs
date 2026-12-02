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

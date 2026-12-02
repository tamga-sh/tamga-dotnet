using System.Security.Cryptography;
using System.Text;
using Xunit;

namespace Tamga.Sdk.Tests.Hardware;

public class HardwareFingerprintHashTests
{
    private const string Namespace = "0e8b7f0a-2c41-4a0e-9d3b-5a1f6c2d7e90";

    [Fact]
    public void TheHash_IsTheV1ComputeOverTheFourLabelledComponents()
    {
        // Spelled out by hand, with no SDK code: sorted "label=value", 0x1F-joined, behind the v1 prefix.
        var canonical = "tamga-fingerprint-v1"
            + "\u001Fns=" + Namespace
            + "\u001Fscheme=tamga-hw-v1"
            + "\u001Fsource=boot-disk-serial"
            + "\u001Fvalue=S3Z9NX0M123456";
        var expected = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(canonical))).ToLowerInvariant();

        Assert.Equal(expected, HardwareFingerprintHash.Compute(Namespace, HardwareFingerprintSource.BootDiskSerial, "S3Z9NX0M123456"));
    }

    [Fact]
    public void TheSourceLabel_IsPartOfTheHash_SoTwoSourcesWithOneValueDoNotCollide() =>
        Assert.NotEqual(
            HardwareFingerprintHash.Compute(Namespace, HardwareFingerprintSource.SmbiosSerial, "ABC"),
            HardwareFingerprintHash.Compute(Namespace, HardwareFingerprintSource.BootDiskSerial, "ABC"));

    [Fact]
    public void TheAccountGuid_IsEmittedLowercaseHyphenated() =>
        Assert.Equal(Namespace, HardwareFingerprintHash.NamespaceOf(Guid.Parse(Namespace.ToUpperInvariant())));

    [Theory]
    [InlineData("0e8b7f0a-2c41-4a0e-9d3b-5a1f6c2d7e90")]
    [InlineData("00000000-0000-0000-0000-000000000000")]
    public void ALowercaseHyphenatedUuid_IsAccepted(string text) => HardwareFingerprintHash.ValidateNamespace(text);

    [Theory]
    [InlineData("")]
    [InlineData("my-account")]
    [InlineData("0E8B7F0A-2C41-4A0E-9D3B-5A1F6C2D7E90")]
    [InlineData("{0e8b7f0a-2c41-4a0e-9d3b-5a1f6c2d7e90}")]
    [InlineData("0e8b7f0a2c414a0e9d3b5a1f6c2d7e90")]
    [InlineData("0e8b7f0a-2c41-4a0e-9d3b-5a1f6c2d7e9")]
    [InlineData("0e8b7f0a-2c41-4a0e-9d3b-5a1f6c2d7e9g")]
    [InlineData(" 0e8b7f0a-2c41-4a0e-9d3b-5a1f6c2d7e90")]
    public void AnythingElse_IsInvalidNamespace_AndTheMessageDoesNotEchoIt(string text)
    {
        var ex = Assert.Throws<InvalidFingerprintNamespaceException>(() => HardwareFingerprintHash.ValidateNamespace(text));

        Assert.Equal("invalid-namespace", ex.Code);
        if (text.Length > 0)
        {
            Assert.DoesNotContain(text, ex.Message, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void ANullNamespace_IsInvalidNamespace() =>
        Assert.Throws<InvalidFingerprintNamespaceException>(() => HardwareFingerprintHash.ValidateNamespace(null));
}

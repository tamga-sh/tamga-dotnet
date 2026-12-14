using System.Text;
using System.Text.Json.Nodes;
using Tamga.Sdk.Crypto;
using Tamga.Sdk.Offline;
using Tamga.Sdk.Testing;
using Tamga.Sdk.Tests.Support;
using Xunit;

namespace Tamga.Sdk.Tests.Offline;

/// <summary><c>sig</c> and <c>enc</c> must be canonical base64 (A33): no whitespace, no stray padding bits, nothing the decoder forgives.</summary>
public sealed class OfflineCanonicalBase64Tests
{
    private static (OfflineHarness H, string Enc, string Sig) Parts()
    {
        var h = new OfflineHarness();
        var bundle = h.Answer(h.Activator.CreateRequest(OfflineRequestKind.Activate));
        var envelope = JsonNode.Parse(Convert.FromBase64String(string.Concat(bundle.Split('\n')[1..^2])))!.AsObject();
        return (h, (string)envelope["enc"]!, (string)envelope["sig"]!);
    }

    private static string Wrap(string enc, string sig)
    {
        var envelope = new JsonObject { ["enc"] = enc, ["sig"] = sig, ["alg"] = "base64+ml-dsa-87" }.ToJsonString();
        return $"-----BEGIN TAMGA OFFLINE BUNDLE-----\n{Convert.ToBase64String(Encoding.UTF8.GetBytes(envelope))}\n-----END TAMGA OFFLINE BUNDLE-----\n";
    }

    private static void AssertRefused(OfflineHarness h, string bundle)
    {
        var ex = Assert.Throws<OfflineBundleInvalidException>(() => OfflineBundleReader.Open(bundle, h.Config.TrustedKeys, liveKeysOnly: true));
        Assert.Equal(new OfflineBundleInvalidException().Message, ex.Message);
    }

    [Fact]
    public void TheCanonicalFormOpens()
    {
        var (h, enc, sig) = Parts();

        Assert.NotEmpty(OfflineBundleReader.Open(Wrap(enc, sig), h.Config.TrustedKeys, liveKeysOnly: true).Jti);
    }

    [Theory]
    [InlineData("\n", 40)]
    [InlineData(" ", 0)]
    [InlineData("\t", 100)]
    [InlineData("\r\n", 4000)]
    public void WhitespaceInsideTheSignatureIsRefused(string white, int at)
    {
        var (h, enc, sig) = Parts();

        AssertRefused(h, Wrap(enc, sig.Insert(at, white)));
    }

    [Fact]
    public void WhitespaceAroundTheSignatureIsRefused()
    {
        var (h, enc, sig) = Parts();

        AssertRefused(h, Wrap(enc, sig + "\n"));
        AssertRefused(h, Wrap(enc, " " + sig));
    }

    [Fact]
    public void StrayPaddingBitsInTheSignatureAreRefused()
    {
        var (h, enc, sig) = Parts();
        Assert.EndsWith("==", sig, StringComparison.Ordinal);
        const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        var last = Alphabet.IndexOf(sig[^3]);
        var tweaked = sig[..^3] + Alphabet[last ^ 1] + "==";

        AssertRefused(h, Wrap(enc, tweaked));
    }

    [Fact]
    public void ASignatureWithoutItsPaddingIsRefused()
    {
        var (h, enc, sig) = Parts();

        AssertRefused(h, Wrap(enc, sig.TrimEnd('=')));
    }

    private static void AssertMalformedAfterTheSignature(OfflineHarness h, string bundle)
    {
        var ex = Assert.Throws<OfflineBundleInvalidException>(() => OfflineBundleReader.Open(bundle, h.Config.TrustedKeys, liveKeysOnly: true));
        Assert.NotEqual(new OfflineBundleInvalidException().Message, ex.Message);
        Assert.Contains("canonical", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void WhitespaceInsideTheSignedEncIsRefusedEvenWhenItIsSignedOver()
    {
        var (h, enc, _) = Parts();
        var spaced = enc.Insert(8, "\n");
        var sig = Convert.ToBase64String(h.Key.Sign(Encoding.UTF8.GetBytes(spaced), SigningContext.OfflineBundle));

        AssertMalformedAfterTheSignature(h, Wrap(spaced, sig));
    }

    [Fact]
    public void AnEncWithStrayPaddingBitsIsRefusedEvenWhenItIsSignedOver()
    {
        var h = new OfflineHarness();
        var payload = """{"data":{},"meta":{}  }"""; // 23 bytes: not a multiple of 3, so the encoding ends in padding
        var enc = Convert.ToBase64String(Encoding.UTF8.GetBytes(payload));
        Assert.EndsWith("=", enc, StringComparison.Ordinal);
        const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        var tweaked = enc[..^2] + Alphabet[Alphabet.IndexOf(enc[^2]) ^ 1] + "=";
        var sig = Convert.ToBase64String(h.Key.Sign(Encoding.UTF8.GetBytes(tweaked), SigningContext.OfflineBundle));

        AssertMalformedAfterTheSignature(h, Wrap(tweaked, sig));
    }

    [Fact]
    public void AGoodBundleIsStoredWithTheReEncodedSignature()
    {
        var (h, enc, sig) = Parts();

        var stored = OfflineBundleReader.Open(Wrap(enc, sig), h.Config.TrustedKeys, liveKeysOnly: true).Canonical;

        var envelope = JsonNode.Parse(Convert.FromBase64String(string.Concat(stored.Split('\n')[1..^2])))!.AsObject();
        Assert.Equal(sig, (string)envelope["sig"]!);
        Assert.Equal(enc, (string)envelope["enc"]!);
    }
}

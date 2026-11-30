using System.Text;
using System.Text.Json.Nodes;
using NSec.Cryptography;
using Tamga.Sdk.Checkout;
using Xunit;

namespace Tamga.Sdk.Tests;

/// <summary>Failure branches of offline proof v2 beyond the shared vectors, on self-signed proofs.</summary>
public class ProofV2Tests : IDisposable
{
    private static readonly Guid Account = Guid.Parse("01936f3e-0000-7000-8000-00000000a001");
    private static readonly Guid Machine = Guid.Parse("01936f3e-0000-7000-8000-00000000e001");
    private static readonly Guid License = Guid.Parse("01936f3e-0000-7000-8000-00000000b001");
    private static readonly Guid Product = Guid.Parse("01936f3e-0000-7000-8000-00000000d001");
    private const string Fingerprint = "fp-proof";
    private const long Iat = 1_764_460_800;

    private readonly Key _key = Key.Create(SignatureAlgorithm.Ed25519);

    public void Dispose() => _key.Dispose();

    private SigningKeySet Keys => SigningKeySet.FromPublicKeys(Convert.ToBase64String(_key.PublicKey.Export(KeyBlobFormat.RawPublicKey)));

    private sealed class Clock(long unix) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.FromUnixTimeSeconds(unix);
    }

    private static string B64Url(byte[] data) => Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private string Proof(Action<JsonObject>? edit = null)
    {
        var payload = new JsonObject
        {
            ["v"] = 2,
            ["iat"] = Iat,
            ["account"] = new JsonObject { ["id"] = Account.ToString() },
            ["license"] = new JsonObject { ["id"] = License.ToString(), ["policy_id"] = Guid.NewGuid().ToString(), ["product_id"] = Product.ToString(), ["suspended"] = false },
            ["machine"] = new JsonObject { ["id"] = Machine.ToString(), ["fingerprint"] = Fingerprint },
            ["dataset"] = new JsonObject { ["nonce"] = "n1" },
        };
        edit?.Invoke(payload);
        return Sign(Encoding.UTF8.GetBytes(payload.ToJsonString()));
    }

    private string Sign(byte[] payloadBytes)
    {
        var middle = B64Url(payloadBytes);
        var signature = SignatureAlgorithm.Ed25519.Sign(_key, Encoding.ASCII.GetBytes(middle));
        return $"v2.{middle}.{B64Url(signature)}";
    }

    private static ProofV2Expectations Expect() => new()
    {
        AccountId = Account,
        MachineId = Machine,
        Fingerprint = Fingerprint,
    };

    private VerifiedProofV2 Verify(string proof, ProofV2Expectations? expected = null) =>
        ProofV2Verifier.Verify(proof, Keys, expected ?? Expect(), ProofMaxAge.Unlimited, new Clock(Iat + 10));

    [Fact]
    public void AWellFormedProof_Verifies_AndCarriesTheIds()
    {
        var verified = Verify(Proof());

        Assert.Equal(Iat, verified.IssuedAt);
        Assert.Equal(License, verified.LicenseId);
        Assert.Equal(Product, verified.ProductId);
        Assert.NotNull(verified.PolicyId);
    }

    [Theory]
    [InlineData("not-a-proof")]
    [InlineData("v2.onlytwo")]
    [InlineData("v3.a.b")]
    [InlineData("v2..sig")]
    public void AMalformedProofString_IsAFormatError(string proof)
    {
        Assert.Throws<OfflineFileFormatException>(() => Verify(proof));
    }

    [Fact]
    public void ASignatureThatIsNot64Bytes_IsASignatureFailure()
    {
        Assert.Throws<SignatureVerificationException>(() => Verify("v2.eyJ2IjoyfQ.AAAA"));
    }

    [Fact]
    public void AValidlySignedPayloadThatIsNotJson_IsAFormatError()
    {
        Assert.Throws<OfflineFileFormatException>(() => Verify(Sign(Encoding.UTF8.GetBytes("this is not json"))));
    }

    [Fact]
    public void AValidlySignedPayloadThatIsNotBase64Url_IsAFormatError()
    {
        // The signature covers the middle segment's ASCII bytes, so a signed middle segment that is
        // not base64url still verifies and must then be refused as malformed, not crash.
        var middle = "not*base64url";
        var signature = SignatureAlgorithm.Ed25519.Sign(_key, Encoding.ASCII.GetBytes(middle));

        Assert.Throws<OfflineFileFormatException>(() => Verify($"v2.{middle}.{B64Url(signature)}"));
    }

    [Fact]
    public void AnotherVersion_IsRefused()
    {
        Assert.Throws<OfflineFileFormatException>(() => Verify(Proof(p => p["v"] = 3)));
    }

    [Fact]
    public void AnotherAccount_AnotherMachine_AndAnotherFingerprint_AreRefused()
    {
        Assert.Equal("PROOF_MISMATCH", Assert.Throws<ProofMismatchException>(() => Verify(Proof(p => p["account"]!["id"] = Guid.NewGuid().ToString()))).Code);
        Assert.Throws<ProofMismatchException>(() => Verify(Proof(p => p["machine"]!["id"] = Guid.NewGuid().ToString())));
        Assert.Throws<FingerprintMismatchException>(() => Verify(Proof(p => p["machine"]!["fingerprint"] = "other")));
    }

    [Fact]
    public void AnotherLicense_AndAnotherProduct_AreRefusedWhenExpected()
    {
        var proof = Proof();

        Assert.Throws<LicenseMismatchException>(() => Verify(proof, Expect() with { LicenseId = Guid.NewGuid() }));
        Assert.Throws<ProductMismatchException>(() => Verify(proof, Expect() with { ProductId = Guid.NewGuid() }));
        Verify(proof, Expect() with { LicenseId = License, ProductId = Product });
    }

    [Fact]
    public void ADatasetThatDiffers_IsRefused_AndOneThatMatchesPasses()
    {
        var proof = Proof();

        Assert.Throws<ProofMismatchException>(() => Verify(proof, Expect() with { Dataset = new JsonObject { ["nonce"] = "n2" } }));
        Verify(proof, Expect() with { Dataset = new JsonObject { ["nonce"] = "n1" } });
    }

    [Fact]
    public void TheAgeLimit_IsInclusiveAtTheBoundary_AndUnlimitedIsExplicit()
    {
        var proof = Proof();

        ProofV2Verifier.Verify(proof, Keys, Expect(), ProofMaxAge.Of(TimeSpan.FromSeconds(100)), new Clock(Iat + 100));
        Assert.Throws<ProofTooOldException>(() =>
            ProofV2Verifier.Verify(proof, Keys, Expect(), ProofMaxAge.Of(TimeSpan.FromSeconds(100)), new Clock(Iat + 101)));
    }

    [Fact]
    public void AMiddleSegmentThatIsNotValidBase64_EvenInTheUrlSafeAlphabet_IsAFormatError()
    {
        // One base64 character cannot encode a byte: the alphabet check passes, the decode fails.
        var middle = "A";
        var signature = SignatureAlgorithm.Ed25519.Sign(_key, Encoding.ASCII.GetBytes(middle));

        Assert.Throws<OfflineFileFormatException>(() => Verify($"v2.{middle}.{B64Url(signature)}"));
    }
}

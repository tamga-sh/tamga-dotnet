using System.Text;
using System.Text.Json.Nodes;
using Tamga.Sdk.Checkout;
using Tamga.Sdk.Crypto;
using Tamga.Sdk.Testing;
using Xunit;

namespace Tamga.Sdk.Tests.Testing;

public sealed class TestOfflineProofsTests : IDisposable
{
    private readonly TestSigningKey _key = TestSigningKey.Generate();

    private SigningKeySet Keys => SigningKeySet.FromPublicKeys(_key.PublicKeyBase64);

    public void Dispose() => _key.Dispose();

    private static ProofV3Expectations Expect() => new()
    {
        AccountId = TestDefaults.AccountId,
        MachineId = TestDefaults.MachineId,
        Fingerprint = TestDefaults.Fingerprint,
    };

    [Fact]
    public void AProofBuiltWithDefaults_RoundTripsThroughTheVerifier()
    {
        var proof = TestOfflineProofs.Create(_key);

        var verified = ProofV3Verifier.Verify(proof, Keys, Expect() with { LicenseId = TestDefaults.LicenseId, ProductId = TestDefaults.ProductId }, ProofMaxAge.Of(TimeSpan.FromMinutes(1)));

        Assert.StartsWith("v3.", proof, StringComparison.Ordinal);
        Assert.Equal(TestDefaults.LicenseId, verified.LicenseId);
        Assert.Equal(TestDefaults.PolicyId, verified.PolicyId);
        Assert.Equal(TestDefaults.ProductId, verified.ProductId);
        Assert.Equal(_key.KeyId, verified.Payload.GetProperty("kid").GetString());
        Assert.Equal("active", verified.Payload.GetProperty("license").GetProperty("status").GetString());
    }

    [Fact]
    public void TheDataset_IsSigned_AndMustMatchWhenTheVerifierExpectsOne()
    {
        var proof = TestOfflineProofs.Create(_key, new TestProofOptions { Dataset = new JsonObject { ["nonce"] = "n-1" } });

        ProofV3Verifier.Verify(proof, Keys, Expect() with { Dataset = new JsonObject { ["nonce"] = "n-1" } }, ProofMaxAge.Unlimited);

        Assert.Throws<ProofMismatchException>(() => ProofV3Verifier.Verify(proof, Keys, Expect() with { Dataset = new JsonObject { ["nonce"] = "n-2" } }, ProofMaxAge.Unlimited));
    }

    [Fact]
    public void TheOptions_ReachThePayload()
    {
        var machine = Guid.Parse("01936f3e-0000-7000-8000-0000000000ee");
        var payload = JsonNode.Parse(TestOfflineProofs.Payload(_key, new TestProofOptions
        {
            MachineId = machine,
            Fingerprint = "fp-x",
            Expiry = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000),
            Customize = root => root["extra"] = 1,
        }))!;

        Assert.Equal(3, (int)payload["v"]!);
        Assert.Equal(machine.ToString(), (string?)payload["machine"]!["id"]);
        Assert.Equal("fp-x", (string?)payload["machine"]!["fingerprint"]);
        Assert.Equal("2027-01-15T08:00:00.000Z", (string?)payload["license"]!["expiry"]);
        Assert.Equal(1, (int)payload["extra"]!);
        Assert.NotNull(payload["dataset"] as JsonObject);
    }

    [Fact]
    public void ANeverExpiringProof_CarriesANullExpiry()
    {
        var payload = JsonNode.Parse(TestOfflineProofs.Payload(_key))!;

        Assert.Null(payload["license"]!["expiry"]);
        Assert.True(payload["license"]!.AsObject().ContainsKey("expiry"));
    }

    [Fact]
    public void AnOldProof_IsRefusedWhenTooOld_AndASuspendedOneWhenSuspended()
    {
        var old = TestOfflineProofs.Create(_key, new TestProofOptions { IssuedAt = DateTimeOffset.UtcNow.AddHours(-2) });
        var suspended = TestOfflineProofs.Create(_key, new TestProofOptions { Suspended = true });
        var future = TestOfflineProofs.Create(_key, new TestProofOptions { IssuedAt = DateTimeOffset.UtcNow.AddHours(1) });

        Assert.Throws<ProofTooOldException>(() => ProofV3Verifier.Verify(old, Keys, Expect(), ProofMaxAge.Of(TimeSpan.FromHours(1))));
        Assert.Throws<LicenseSuspendedException>(() => ProofV3Verifier.Verify(suspended, Keys, Expect(), ProofMaxAge.Unlimited));
        Assert.Throws<ProofNotYetValidException>(() => ProofV3Verifier.Verify(future, Keys, Expect(), ProofMaxAge.Unlimited));
    }

    [Fact]
    public void AProofForAnotherMachine_IsRefused()
    {
        var proof = TestOfflineProofs.Create(_key, new TestProofOptions { MachineId = Guid.Parse("01936f3e-0000-7000-8000-0000000000ee") });

        Assert.Throws<ProofMismatchException>(() => ProofV3Verifier.Verify(proof, Keys, Expect(), ProofMaxAge.Unlimited));
    }

    [Fact]
    public void AProofFromAnotherKey_AFlippedPayloadByte_OrTheWrongContext_IsRefused()
    {
        using var stranger = TestSigningKey.Generate();
        var proof = TestOfflineProofs.Create(_key);
        var parts = proof.Split('.');
        var flipped = $"v3.{(parts[1][0] == 'e' ? 'f' : 'e')}{parts[1][1..]}.{parts[2]}";
        var wrongContext = $"v3.{parts[1]}.{TestJson.Base64Url(_key.Sign(Encoding.ASCII.GetBytes(parts[1]), SigningContext.LicenseFile))}";

        Assert.Throws<SignatureVerificationException>(() => ProofV3Verifier.Verify(TestOfflineProofs.Create(stranger), Keys, Expect(), ProofMaxAge.Unlimited));
        Assert.Throws<SignatureVerificationException>(() => ProofV3Verifier.Verify(flipped, Keys, Expect(), ProofMaxAge.Unlimited));
        Assert.Throws<SignatureVerificationException>(() => ProofV3Verifier.Verify(wrongContext, Keys, Expect(), ProofMaxAge.Unlimited));
    }

    [Fact]
    public void AProofSignedByARetiredKey_StillVerifies()
    {
        using var current = TestSigningKey.Generate();
        var proof = TestOfflineProofs.Create(_key);

        ProofV3Verifier.Verify(proof, TestSigningKey.CreateKeySet(current, _key), Expect(), ProofMaxAge.Unlimited);

        Assert.Throws<SignatureVerificationException>(() => ProofV3Verifier.Verify(proof, TestSigningKey.CreateKeySet(current), Expect(), ProofMaxAge.Unlimited));
    }

    [Fact]
    public void ARawPayload_IsSignedAsIs()
    {
        var proof = TestOfflineProofs.Create(_key, "{\"v\":4}");

        Assert.Throws<OfflineFileFormatException>(() => ProofV3Verifier.Verify(proof, Keys, Expect(), ProofMaxAge.Unlimited));
    }

    [Fact]
    public void TheBuilders_RefuseNulls()
    {
        Assert.Throws<ArgumentNullException>(() => TestOfflineProofs.Payload(null!));
        Assert.Throws<ArgumentNullException>(() => TestOfflineProofs.Create(null!, "{}"));
        Assert.Throws<ArgumentNullException>(() => TestOfflineProofs.Create(_key, (string)null!));
    }
}

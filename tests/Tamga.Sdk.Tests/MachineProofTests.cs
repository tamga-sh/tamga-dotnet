using Tamga.Sdk.Checkout;
using Tamga.Sdk.Tests.Support;
using Xunit;

namespace Tamga.Sdk.Tests;

/// <summary>
/// <see cref="MachineProof"/> is the carrier of the one proof format the server emits (v3,
/// ML-DSA-87). The cryptographic checks live in <see cref="ProofV3Verifier"/> and run against the
/// shared vectors in <c>HardeningVectorTests</c>; this covers the wrapper's own contract.
/// </summary>
public class MachineProofTests
{
    [Fact]
    public void Parse_AcceptsAV3Proof_AndKeepsItsExactText()
    {
        var proof = MachineProof.Parse("v3.payload.signature");

        Assert.Equal("v3.payload.signature", proof.Value);
        Assert.Equal("v3.payload.signature", proof.ToString());
        Assert.Equal("v3.", MachineProof.VersionPrefix);
    }

    [Theory]
    [InlineData("v1x0.QUJD")]
    [InlineData("v2.payload.sig")]
    [InlineData("V3.payload.sig")]
    [InlineData("v4.payload.sig")]
    [InlineData("")]
    [InlineData("QUJD")]
    public void Parse_RefusesEveryOtherPrefix_AsAnUnsupportedFormat(string proof)
    {
        Assert.Throws<UnsupportedAlgorithmException>(() => MachineProof.Parse(proof));
    }

    [Fact]
    public void Parse_RefusesAnEmptyBodyAfterThePrefix()
    {
        Assert.Throws<OfflineFileFormatException>(() => MachineProof.Parse("v3."));
    }

    [Fact]
    public void Parse_RejectsNull()
    {
        Assert.Throws<ArgumentNullException>(() => MachineProof.Parse(null!));
    }

    [Fact]
    public void Verify_DelegatesToTheV3Verifier()
    {
        using var key = new MlDsaKey();
        var proof = MachineProof.Parse("v3.eyJ2IjozfQ.AAAA");
        var expected = new ProofV3Expectations { AccountId = Guid.NewGuid(), MachineId = Guid.NewGuid(), Fingerprint = "fp" };

        // The signature segment is not 96 bytes, so the delegated verifier refuses it.
        Assert.Throws<SignatureVerificationException>(() =>
            proof.Verify(SigningKeySet.FromPublicKeys(key.SpkiB64), expected, ProofMaxAge.Unlimited));
    }
}

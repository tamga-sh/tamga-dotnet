using System.Security.Cryptography;
using System.Text;
using Tamga.Sdk.Crypto;
using Tamga.Sdk.Models;
using Tamga.Sdk.Tests.Support;
using Xunit;

namespace Tamga.Sdk.Tests.Crypto;

/// <summary>
/// The <c>kid</c> rule, pinned to the server-issued vector (Fixtures/MlDsa): the first 8 bytes of
/// SHA-384 over the DECODED SPKI DER bytes, lower-case hex — sixteen characters.
/// </summary>
public class SigningKeyIdTests
{
    [Fact]
    public void KeyId_ReproducesTheServerIssuedVectorKid()
    {
        Assert.Equal("b3ff80b967190625", MlDsaVectors.Kid);
        Assert.Equal(MlDsaVectors.Kid, MlDsa87.KeyId(MlDsaVectors.PublicKeyB64));
        Assert.Equal(MlDsaVectors.Kid, MlDsa87.KeyId(MlDsaVectors.PublicKey));
    }

    /// <summary>
    /// THE TRAP. A kid that hashes the base64 STRING, or uses SHA-256, is self-consistent and
    /// wrong. Getting it wrong fails silently — every file would report an unknown signing
    /// key, with perfectly self-consistent ids — so the specific wrong answers are pinned too.
    /// </summary>
    [Fact]
    public void KeyId_HashesTheDecodedBytes_NotTheBase64String_AndNotWithSha256()
    {
        var b64 = MlDsaVectors.PublicKeyB64;

        var hashOfTheString = Convert.ToHexString(SHA384.HashData(Encoding.UTF8.GetBytes(b64)), 0, MlDsa87.KeyIdByteLength).ToLowerInvariant();
        var sha256OfTheBytes = Convert.ToHexString(SHA256.HashData(Convert.FromBase64String(b64)), 0, MlDsa87.KeyIdByteLength).ToLowerInvariant();

        Assert.NotEqual(hashOfTheString, MlDsa87.KeyId(b64));
        Assert.NotEqual(sha256OfTheBytes, MlDsa87.KeyId(b64));
        Assert.NotEqual(MlDsaVectors.Kid, hashOfTheString);
        Assert.NotEqual(MlDsaVectors.Kid, sha256OfTheBytes);
    }

    [Fact]
    public void KeyId_IsSixteenLowerCaseHexCharacters()
    {
        using var key = new MlDsaKey();

        Assert.Matches("^[0-9a-f]{16}$", key.Kid);
    }

    [Fact]
    public void KeyId_ThrowsFormatException_OnInvalidBase64()
    {
        Assert.Throws<FormatException>(() => MlDsa87.KeyId("not base64 !!"));
        Assert.Throws<ArgumentNullException>(() => MlDsa87.KeyId((string)null!));
    }

    [Fact]
    public void SigningKey_ComputesTheSameKid_AndFlagsAServerKidThatDisagrees()
    {
        var consistent = SigningKey.FromMlDsa87PublicKey(MlDsaVectors.PublicKeyB64);
        Assert.Equal(MlDsaVectors.Kid, consistent.KeyId);
        Assert.True(consistent.KeyIdIsSelfConsistent);

        var disagreeing = SigningKey.FromResource(new SigningKeyResource
        {
            Id = "0000000000000000",
            Attributes = new SigningKeyAttributes { Algorithm = "ml_dsa_87", PublicKey = MlDsaVectors.PublicKeyB64, Status = "active" },
        });
        Assert.False(disagreeing.KeyIdIsSelfConsistent);
        Assert.Equal(MlDsaVectors.Kid, disagreeing.ComputedKeyId);
    }
}

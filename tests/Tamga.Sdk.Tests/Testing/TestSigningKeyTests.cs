using System.Text;
using Tamga.Sdk.Crypto;
using Tamga.Sdk.Testing;
using Xunit;

namespace Tamga.Sdk.Tests.Testing;

public sealed class TestSigningKeyTests
{
    private static readonly byte[] Message = "message to sign"u8.ToArray();

    public static TheoryData<SigningContext> Contexts => new()
    {
        SigningContext.LicenseFile,
        SigningContext.MachineFile,
        SigningContext.OfflineProof,
        SigningContext.ValidationResponse,
        SigningContext.OfflineBundle,
    };

    [Fact]
    public void Generate_ProducesAnMlDsa87PublicKey_WithItsKid()
    {
        using var key = TestSigningKey.Generate();

        Assert.Equal(MlDsa87.SpkiLength, key.PublicKeySpki.Length);
        Assert.True(MlDsa87.HasSpkiShape(key.PublicKeySpki));
        Assert.Equal(key.PublicKeySpki, Convert.FromBase64String(key.PublicKeyBase64));
        Assert.Equal(MlDsa87.KeyId(key.PublicKeyBase64), key.KeyId);
        Assert.Matches("^[0-9a-f]{16}$", key.KeyId);
    }

    [Fact]
    public void Generate_ReturnsAnUnrelatedKeyEveryTime()
    {
        using var first = TestSigningKey.Generate();
        using var second = TestSigningKey.Generate();

        Assert.NotEqual(first.PublicKeyBase64, second.PublicKeyBase64);
    }

    [Fact]
    public void PublicKeySpki_ReturnsACopy_SoACallerCannotCorruptTheKey()
    {
        using var key = TestSigningKey.Generate();

        key.PublicKeySpki[100] ^= 0xFF;

        Assert.True(MlDsa87.Verify(key.PublicKeySpki, SigningContext.LicenseFile, Message, key.Sign(Message, SigningContext.LicenseFile)));
    }

    /// <summary>
    /// A vector from an independent implementation (Python <c>cryptography</c>, OpenSSL): the public key
    /// that FIPS 204 key generation derives from the seed 00 01 ... 1f.
    /// </summary>
    [Fact]
    public void FromSeed_DerivesTheFips204PublicKey_OfAnIndependentImplementation()
    {
        using var key = TestSigningKey.FromSeed(Enumerable.Range(0, 32).Select(i => (byte)i).ToArray());

        Assert.Equal("c2b01ce5e9125381", key.KeyId);
        Assert.Equal(
            "07e57c4f14dbad1267f621ec3777b4e2e6c4fbc4c22fbb87510ff8e0b3c6a642",
            Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(key.PublicKeySpki)).ToLowerInvariant());
    }

    [Fact]
    public void FromSeed_IsDeterministic_AndSeedsDiffer()
    {
        var seed = new byte[TestSigningKey.SeedLength];
        seed[0] = 7;
        var other = new byte[TestSigningKey.SeedLength];
        other[0] = 8;

        using var a = TestSigningKey.FromSeed(seed);
        using var b = TestSigningKey.FromSeed(seed);
        using var c = TestSigningKey.FromSeed(other);

        Assert.Equal(a.PublicKeyBase64, b.PublicKeyBase64);
        Assert.NotEqual(a.PublicKeyBase64, c.PublicKeyBase64);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(31)]
    [InlineData(33)]
    [InlineData(64)]
    public void FromSeed_RefusesASeedOfTheWrongLength(int length)
    {
        Assert.Throws<ArgumentException>("seed", () => TestSigningKey.FromSeed(new byte[length]));
    }

    [Theory]
    [MemberData(nameof(Contexts))]
    public void Sign_VerifiesUnderItsOwnContext_AndUnderNoOther(SigningContext context)
    {
        using var key = TestSigningKey.Generate();

        var signature = key.Sign(Message, context);

        Assert.Equal(MlDsa87.SignatureLength, signature.Length);
        foreach (var other in Enum.GetValues<SigningContext>())
        {
            Assert.Equal(other == context, MlDsa87.Verify(key.PublicKeySpki, other, Message, signature));
        }
    }

    [Theory]
    [MemberData(nameof(Contexts))]
    public void Sign_FailsToVerify_ForATamperedMessage_ATamperedSignature_AndAnotherKey(SigningContext context)
    {
        using var key = TestSigningKey.Generate();
        using var stranger = TestSigningKey.Generate();
        var signature = key.Sign(Message, context);

        var tamperedMessage = (byte[])Message.Clone();
        tamperedMessage[0] ^= 1;
        var tamperedSignature = (byte[])signature.Clone();
        tamperedSignature[10] ^= 1;

        Assert.False(MlDsa87.Verify(key.PublicKeySpki, context, tamperedMessage, signature));
        Assert.False(MlDsa87.Verify(key.PublicKeySpki, context, Message, tamperedSignature));
        Assert.False(MlDsa87.Verify(stranger.PublicKeySpki, context, Message, signature));
    }

    [Fact]
    public void SignWithRawContext_EmptyContext_IsRefusedByEveryContext()
    {
        using var key = TestSigningKey.Generate();

        var signature = key.SignWithRawContext(Message, []);

        foreach (var context in Enum.GetValues<SigningContext>())
        {
            Assert.False(MlDsa87.Verify(key.PublicKeySpki, context, Message, signature));
        }
    }

    [Fact]
    public void SignWithRawContext_TheContextStringOfAFormat_EqualsSign()
    {
        using var key = TestSigningKey.Generate();

        var signature = key.SignWithRawContext(Message, Encoding.ASCII.GetBytes(MlDsa87.MachineFileContext));

        Assert.True(MlDsa87.Verify(key.PublicKeySpki, SigningContext.MachineFile, Message, signature));
    }

    [Fact]
    public void SignWithRawContext_RefusesAContextLongerThan255Bytes()
    {
        using var key = TestSigningKey.Generate();

        Assert.Throws<ArgumentException>("context", () => key.SignWithRawContext(Message, new byte[TestSigningKey.MaxContextLength + 1]));
        Assert.Equal(MlDsa87.SignatureLength, key.SignWithRawContext(Message, new byte[TestSigningKey.MaxContextLength]).Length);
    }

    [Fact]
    public void Sign_IsRandomised_SoTwoSignaturesOfOneMessageDiffer()
    {
        using var key = TestSigningKey.Generate();

        Assert.NotEqual(key.Sign(Message, SigningContext.OfflineProof), key.Sign(Message, SigningContext.OfflineProof));
    }

    [Fact]
    public void Sign_RefusesAnUndefinedContext()
    {
        using var key = TestSigningKey.Generate();

        Assert.Throws<ArgumentOutOfRangeException>(() => key.Sign(Message, (SigningContext)99));
    }

    [Fact]
    public void AfterDispose_SigningThrows_ButThePublicKeyStillReads()
    {
        var key = TestSigningKey.Generate();
        var publicKey = key.PublicKeyBase64;

        key.Dispose();
        key.Dispose();

        Assert.Throws<ObjectDisposedException>(() => key.Sign(Message, SigningContext.LicenseFile));
        Assert.Equal(publicKey, key.PublicKeyBase64);
    }

    [Fact]
    public void ToSigningKey_DescribesTheLiveAndTheRetiredKey()
    {
        using var key = TestSigningKey.Generate();

        var live = key.ToSigningKey();
        var retired = key.ToSigningKey(retired: true);

        Assert.True(live.IsLive);
        Assert.True(live.KeyIdIsSelfConsistent);
        Assert.Equal(key.KeyId, live.KeyId);
        Assert.False(retired.IsLive);
        Assert.True(retired.IsRetired);
        Assert.NotNull(retired.Retired);
    }

    [Fact]
    public void CreateKeySet_HoldsTheCurrentKeyLive_AndTheRetiredOnesRetired()
    {
        using var current = TestSigningKey.Generate();
        using var old = TestSigningKey.Generate();

        var set = TestSigningKey.CreateKeySet(current, old);

        Assert.Equal(2, set.Count);
        Assert.True(set.Find(current.KeyId)!.IsLive);
        Assert.True(set.Find(old.KeyId)!.IsRetired);
        Assert.Empty(set.InconsistentKeys);
    }

    [Fact]
    public void CreateKeySet_RefusesNulls()
    {
        using var key = TestSigningKey.Generate();

        Assert.Throws<ArgumentNullException>(() => TestSigningKey.CreateKeySet(null!));
        Assert.Throws<ArgumentNullException>(() => TestSigningKey.CreateKeySet(key, [null!]));
    }
}

using System.Text.Json;
using Tamga.Sdk.Checkout;
using Tamga.Sdk.Crypto;
using Tamga.Sdk.Models;
using Tamga.Sdk.Tests.Support;
using Xunit;

namespace Tamga.Sdk.Tests.Checkout;

/// <summary>
/// <see cref="SigningKeySet"/> construction, lookup, and the strict/lenient split between pinned
/// keys and a fetched key history.
/// </summary>
public class SigningKeySetTests
{
    // Two real ML-DSA-87 SPKIs from the shared vectors: a pinned key is validated strictly (length
    // and SPKI prefix), so placeholder bytes do not build a set.
    private static readonly string FirstKeyB64 = MlDsaVectors.PublicKeyB64;
    private static readonly string FirstKeyKid = MlDsaVectors.Kid;
    private static readonly string SecondKeyB64 = MlDsaVectors.OtherPublicKeyB64;
    private static readonly string SecondKeyKid = MlDsa87.KeyId(MlDsaVectors.OtherPublicKeyB64);

    private static SigningKeyResource Resource(string id, string algorithm, string publicKey, string status = "retired") =>
        JsonSerializer.Deserialize<SigningKeyResource>(
            $$"""
              {
                "type": "signing-keys",
                "id": "{{id}}",
                "attributes": {
                  "algorithm": "{{algorithm}}",
                  "publicKey": "{{publicKey}}",
                  "status": "{{status}}",
                  "created": "2026-01-01T00:00:00Z"
                }
              }
              """,
            TamgaJsonOptions.Default)!;

    [Fact]
    public void FromPublicKeys_IndexesAPinnedKeyByItsComputedId()
    {
        var set = SigningKeySet.FromPublicKeys(FirstKeyB64);

        Assert.Equal(1, set.Count);
        Assert.False(set.IsEmpty);
        Assert.NotNull(set.Find(FirstKeyKid));
        Assert.Equal(new[] { FirstKeyKid }, set.KeyIds);
    }

    /// <summary>
    /// A mistyped pinned key must fail at startup. Skipping it produces a set that reports every
    /// genuine file as signed by an unknown key — at runtime, in the field.
    /// </summary>
    [Fact]
    public void FromPublicKeys_FailsLoudly_OnAMistypedPinnedKey()
    {
        Assert.Throws<ArgumentException>(() => SigningKeySet.FromPublicKeys("not base64 at all"));
        Assert.Throws<ArgumentException>(() => SigningKeySet.FromPublicKeys("QUJD"));
        // A 32-byte raw key (the old Ed25519 shape) is not an ML-DSA-87 SPKI.
        Assert.Throws<ArgumentException>(() => SigningKeySet.FromPublicKeys("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="));
        Assert.Throws<ArgumentException>(() => SigningKeySet.FromPublicKeys(new string[] { null! }));
    }

    /// <summary>
    /// The kid is computed from each row's SPKI; a row whose served id differs is skipped, so a
    /// served id can never make a key answer to a kid that is not its own.
    /// </summary>
    [Fact]
    public void FromResources_SkipsAKeyWhoseServedIdDisagreesWithTheComputedOne()
    {
        var set = SigningKeySet.FromResources(new[]
        {
            Resource("deadbeefdeadbeef", "ml_dsa_87", FirstKeyB64),
            Resource(SecondKeyKid, "ml_dsa_87", SecondKeyB64),
        });

        var inconsistent = Assert.Single(set.InconsistentKeys);
        Assert.Equal("deadbeefdeadbeef", inconsistent.KeyId);
        Assert.Equal(FirstKeyKid, inconsistent.ComputedKeyId);

        Assert.Null(set.Find("deadbeefdeadbeef"));
        Assert.Null(set.Find(FirstKeyKid));
        Assert.Equal(new[] { SecondKeyKid }, set.KeyIds);
        Assert.Equal(2, set.Keys.Count);
        var first = Convert.FromBase64String(FirstKeyB64);
        Assert.Null(set.FindVerifyingKey(publicKey => publicKey.AsSpan().SequenceEqual(first)));
    }

    [Fact]
    public void FromResources_ReportsNoInconsistency_WhenTheServerIsSelfConsistent()
    {
        var set = SigningKeySet.FromResources(new[]
        {
            Resource(FirstKeyKid, "ml_dsa_87", FirstKeyB64),
            Resource(SecondKeyKid, "ml_dsa_87", SecondKeyB64),
        });

        Assert.Empty(set.InconsistentKeys);
        Assert.Equal(2, set.Count);
    }

    /// <summary>
    /// Lenient on the fetched path, deliberately: this is the account's whole key history, and one
    /// unusable row must not strand every file the account ever signed.
    /// </summary>
    [Fact]
    public void FromResources_OneUnusableKeyDoesNotStrandTheOthers()
    {
        var set = SigningKeySet.FromResources(new[]
        {
            Resource("0000000000000000", "ed25519", FirstKeyB64),
            Resource("1111111111111111", "ml_dsa_87", "!!!not base64!!!"),
            Resource(FirstKeyKid, "ml_dsa_87", FirstKeyB64),
        });

        Assert.Equal(1, set.Count);
        Assert.NotNull(set.Find(FirstKeyKid));
        Assert.Null(set.Find("0000000000000000"));
        Assert.Null(set.Find("1111111111111111"));

        // Kept for diagnostics — a set that fetched three rows and can use one is a very
        // different situation from an empty account, and both are silent otherwise.
        Assert.Equal(3, set.Keys.Count);
    }

    /// <summary>Retired keys are the entire point — they must be usable for verification.</summary>
    [Fact]
    public void FromResources_KeepsRetiredKeys()
    {
        var set = SigningKeySet.FromResources(new[]
        {
            Resource(FirstKeyKid, "ml_dsa_87", FirstKeyB64, status: "retired"),
            Resource(SecondKeyKid, "ml_dsa_87", SecondKeyB64, status: "active"),
        });

        Assert.Equal(2, set.Count);
        var retired = set.Find(FirstKeyKid);
        Assert.NotNull(retired);
        Assert.True(retired!.IsRetired);
        Assert.False(set.Find(SecondKeyKid)!.IsRetired);
    }

    [Fact]
    public void Find_MatchesExactly_AndIsCaseSensitive()
    {
        var set = SigningKeySet.FromPublicKeys(FirstKeyB64);

        Assert.Null(set.Find(FirstKeyKid.ToUpperInvariant()));
        Assert.Null(set.Find(FirstKeyKid[..^1]));
        Assert.Null(set.Find(""));
        Assert.Null(set.Find(null!));
    }

    [Fact]
    public void AnEmptySet_IsBuildable_AndFindsNothing()
    {
        Assert.True(SigningKeySet.Empty.IsEmpty);
        Assert.Equal(0, SigningKeySet.Empty.Count);
        Assert.Null(SigningKeySet.Empty.Find(FirstKeyKid));
        Assert.Empty(SigningKeySet.FromResources(Array.Empty<SigningKeyResource>()).Keys);
        Assert.Equal(0, SigningKeySet.FromPublicKeys(Array.Empty<string>()).Count);
    }

    [Fact]
    public void Constructors_RejectNull()
    {
        Assert.Throws<ArgumentNullException>(() => new SigningKeySet(null!));
        Assert.Throws<ArgumentNullException>(() => SigningKeySet.FromResources(null!));
        Assert.Throws<ArgumentNullException>(() => SigningKeySet.FromPublicKeys((IEnumerable<string>)null!));
    }

    // The distinguishable conditions (unknown kid vs. unpublished account vs. forged file vs.
    // wrong license key) are exercised end-to-end through the public verification entry points in
    // SigningKeyRotationTests — that is the real call path. The two internal helpers behind them
    // are pinned here only for the parts a public test cannot reach.

    [Fact]
    public void FindVerifyingKey_TriesOnlyUsableKeys_InOrder_AndStopsAtTheFirstMatch()
    {
        var set = SigningKeySet.FromResources(new[]
        {
            Resource("0000000000000000", "ed25519", FirstKeyB64),         // unusable: a retired algorithm
            Resource("1111111111111111", "ml_dsa_87", "!!!not base64!!!"), // unusable: undecodable
            Resource(FirstKeyKid, "ml_dsa_87", FirstKeyB64),
            Resource(SecondKeyKid, "ml_dsa_87", SecondKeyB64),
        });
        var tried = new List<byte[]>();

        var second = Convert.FromBase64String(SecondKeyB64);
        var found = set.FindVerifyingKey(publicKey => { tried.Add(publicKey); return publicKey.AsSpan().SequenceEqual(second); });

        Assert.Equal(SecondKeyKid, found!.KeyId);
        Assert.Equal(2, tried.Count);
        Assert.Null(set.FindVerifyingKey(_ => false));
        Assert.Null(SigningKeySet.Empty.FindVerifyingKey(_ => true));
    }

    [Fact]
    public void NoKeyVerified_NamesTheHeldKids_AndTheInputKind()
    {
        var set = SigningKeySet.FromPublicKeys(FirstKeyB64);

        var ex = set.NoKeyVerified("Machine file");
        Assert.Equal(typeof(SignatureVerificationException), ex.GetType());
        Assert.StartsWith("Machine file signature verification failed against every usable key", ex.Message, StringComparison.Ordinal);
        Assert.Contains(FirstKeyKid, ex.Message, StringComparison.Ordinal);
        Assert.Contains("the set held no usable key", SigningKeySet.Empty.NoKeyVerified("Offline proof").Message, StringComparison.Ordinal);
    }
}

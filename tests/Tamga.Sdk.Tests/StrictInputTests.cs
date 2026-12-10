using System.Text.Json.Nodes;
using Tamga.Sdk.Checkout;
using Tamga.Sdk.Tests.Support;
using Xunit;

namespace Tamga.Sdk.Tests;

/// <summary>
/// Strict input rules from the cross-SDK security reviews: offline files and proofs are parsed as
/// strict JSON (no duplicated key, no NaN/Infinity, an oversized number is the SDK's own error),
/// and a pre-epoch clock or a defaulted max age fails closed. Each test pins the exact exception
/// and the step that raised it.
/// </summary>
public class StrictInputTests
{
    private const long Now = OfflineFileBuilder.Iat + 100;

    private sealed class FixedClock(long unix) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.FromUnixTimeSeconds(unix);
    }

    private static string Kind(string kind) => kind == "LICENSE" ? "License" : "Machine";

    private static string PayloadJson(OfflineFileBuilder b, string kind) =>
        (kind == "LICENSE" ? b.LicensePayload() : b.MachinePayload()).ToJsonString();

    private static void Verify(OfflineFileBuilder b, string kind, string pem, long now = Now)
    {
        if (kind == "LICENSE")
        {
            LicenseFile.Parse(pem).VerifyWithClaims(b.PublicKey, OfflineFileBuilder.LicenseKey, now);
        }
        else
        {
            MachineFile.Parse(pem).VerifyWithClaims(b.PublicKey, OfflineFileBuilder.LicenseKey, OfflineFileBuilder.Fingerprint, now);
        }
    }

    public static TheoryData<string, string, string> MalformedPayloads() => new()
    {
        // kind, how to break the genuine payload JSON (find → replace), expected message fragment
        { "LICENSE", "\"jti\":", "duplicate key 'jti'" },
        { "MACHINE", "\"jti\":", "duplicate key 'jti'" },
        { "LICENSE", "NaN", "'N' is an invalid start of a value" },
        { "MACHINE", "NaN", "'N' is an invalid start of a value" },
        { "LICENSE", "1e400", "" },
        { "MACHINE", "1e400", "" },
        { "LICENSE", "99999999999999999999999", "" },
        { "MACHINE", "99999999999999999999999", "" },
    };

    /// <summary>A genuinely signed payload that is not strict JSON fails at the payload step, as the file's format error.</summary>
    [Theory]
    [MemberData(nameof(MalformedPayloads))]
    public void ASignedFilePayloadThatIsNotStrictJson_IsAFormatError(string kind, string breakage, string fragment)
    {
        using var b = new OfflineFileBuilder();
        var json = PayloadJson(b, kind);
        json = breakage switch
        {
            "\"jti\":" => json.Replace("\"jti\":", "\"jti\":\"first\",\"jti\":", StringComparison.Ordinal),
            _ => json.Replace($"\"exp\":{OfflineFileBuilder.Iat + 3600}", $"\"exp\":{breakage}", StringComparison.Ordinal),
        };
        Assert.Contains(breakage == "\"jti\":" ? "\"jti\":\"first\"" : breakage, json, StringComparison.Ordinal);
        var pem = b.PlainPemFromJson(kind, json);

        var ex = Assert.Throws<OfflineFileFormatException>(() => Verify(b, kind, pem));

        Assert.StartsWith($"{Kind(kind)} file payload JSON is malformed", ex.Message, StringComparison.Ordinal);
        Assert.Contains(fragment, ex.Message, StringComparison.Ordinal);
    }

    /// <summary>The unsigned outer certificate is strict too: a second <c>alg</c> cannot be read one way by the gate and another way later.</summary>
    [Theory]
    [InlineData("LICENSE")]
    [InlineData("MACHINE")]
    public void ACertificateWithADuplicatedKey_IsRefusedAtParse(string kind)
    {
        using var b = new OfflineFileBuilder();
        var enc = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(PayloadJson(b, kind)));
        var cert = $"{{\"enc\":\"{enc}\",\"sig\":\"{b.SignEnc(kind, enc)}\",\"alg\":\"base64+ml-dsa-87\",\"alg\":\"aes-256-gcm+ml-dsa-87\"}}";
        var pem = OfflineFileBuilder.PemFromCertificateJson(kind, cert);

        var ex = Assert.Throws<OfflineFileFormatException>(() =>
        {
            if (kind == "LICENSE")
            {
                LicenseFile.Parse(pem);
            }
            else
            {
                MachineFile.Parse(pem);
            }
        });

        Assert.Equal($"{Kind(kind)} file certificate JSON is malformed: duplicate key 'alg'", ex.Message);
    }

    /// <summary>A clock before the Unix epoch fails closed, after the signature and before any claim is trusted.</summary>
    [Theory]
    [InlineData("LICENSE")]
    [InlineData("MACHINE")]
    public void APreEpochClock_FailsClosed_OnFiles(string kind)
    {
        using var b = new OfflineFileBuilder();
        var pem = b.PlainPemFromJson(kind, PayloadJson(b, kind));

        var ex = Assert.Throws<ArgumentOutOfRangeException>(() => Verify(b, kind, pem, now: -1));

        Assert.Equal("nowUnixSeconds", ex.ParamName);
    }

    // ── Offline proof v3 ─────────────────────────────────────────────────

    private static string ProofPayload(string iat = "1767225600") =>
        $"{{\"v\":3,\"iat\":{iat},\"kid\":\"k\",\"account\":{{\"id\":\"{OfflineFileBuilder.AccountId}\"}},"
        + $"\"license\":{{\"id\":\"{OfflineFileBuilder.LicenseId}\",\"product_id\":\"{OfflineFileBuilder.ProductId}\",\"suspended\":false}},"
        + $"\"machine\":{{\"id\":\"{OfflineFileBuilder.MachineId}\",\"fingerprint\":\"{OfflineFileBuilder.Fingerprint}\"}}}}";

    private static readonly ProofV3Expectations Expected = new()
    {
        AccountId = OfflineFileBuilder.AccountId,
        MachineId = OfflineFileBuilder.MachineId,
        Fingerprint = OfflineFileBuilder.Fingerprint,
    };

    [Fact]
    public void TheProofHelper_ProducesAProofThatVerifies()
    {
        using var b = new OfflineFileBuilder();
        var verified = ProofV3Verifier.Verify(b.ProofFromJson(ProofPayload()), b.KeySet, Expected, ProofMaxAge.Of(TimeSpan.FromHours(1)), new FixedClock(Now));
        Assert.Equal(OfflineFileBuilder.Iat, verified.IssuedAt);
    }

    [Theory]
    [InlineData("{\"v\":3,\"v\":3}", "Offline proof payload is not strict JSON: duplicate key 'v'")]
    [InlineData("{\"v\":3,\"iat\":NaN}", "Offline proof payload is not strict JSON: ")]
    [InlineData("{\"v\":3,\"iat\":Infinity}", "Offline proof payload is not strict JSON: ")]
    public void ASignedProofPayloadThatIsNotStrictJson_IsAFormatError(string payload, string expectedPrefix)
    {
        using var b = new OfflineFileBuilder();

        var ex = Assert.Throws<OfflineFileFormatException>(() =>
            ProofV3Verifier.Verify(b.ProofFromJson(payload), b.KeySet, Expected, ProofMaxAge.Unlimited, new FixedClock(Now)));

        Assert.StartsWith(expectedPrefix, ex.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("1e400", "Offline proof payload has no iat.")]
    [InlineData("99999999999999999999999", "Offline proof payload has no iat.")]
    [InlineData("-1", "Offline proof iat is negative.")]
    [InlineData("-9223372036854775808", "Offline proof iat is negative.")]
    public void AnOversizedOrNegativeProofIat_IsAFormatError_NeverAPassingAge(string iat, string expected)
    {
        using var b = new OfflineFileBuilder();

        var ex = Assert.Throws<OfflineFileFormatException>(() =>
            ProofV3Verifier.Verify(b.ProofFromJson(ProofPayload(iat)), b.KeySet, Expected, ProofMaxAge.Of(TimeSpan.FromHours(1)), new FixedClock(Now)));

        Assert.Equal(expected, ex.Message);
    }

    /// <summary>Only <see cref="ProofMaxAge.Unlimited"/> disables the age check; <c>default</c> is refused before any work.</summary>
    [Fact]
    public void ADefaultedProofMaxAge_IsRefused_OnlyTheExplicitSentinelIsUnlimited()
    {
        using var b = new OfflineFileBuilder();
        var proof = b.ProofFromJson(ProofPayload());

        var ex = Assert.Throws<ArgumentException>(() => ProofV3Verifier.Verify(proof, b.KeySet, Expected, default, new FixedClock(Now)));
        Assert.Equal("maxAge", ex.ParamName);
        Assert.False(default(ProofMaxAge).IsUnlimited);
        Assert.True(ProofMaxAge.Unlimited.IsUnlimited);
        Assert.NotEqual(default, ProofMaxAge.Unlimited);

        Assert.Equal(OfflineFileBuilder.Iat, ProofV3Verifier.Verify(proof, b.KeySet, Expected, ProofMaxAge.Unlimited, new FixedClock(Now + 100_000_000)).IssuedAt);
    }

    [Fact]
    public void APreEpochClock_FailsClosed_OnProofs()
    {
        using var b = new OfflineFileBuilder();

        var ex = Assert.Throws<ArgumentOutOfRangeException>(() =>
            ProofV3Verifier.Verify(b.ProofFromJson(ProofPayload()), b.KeySet, Expected, ProofMaxAge.Unlimited, new FixedClock(-1)));

        Assert.Equal("clock", ex.ParamName);
    }

    [Fact]
    public void StrictJson_AcceptsTheSameKeyInSiblingObjects_AndInArrays()
    {
        StrictJson.Validate("{\"a\":{\"k\":1},\"b\":{\"k\":2},\"c\":[{\"k\":1},{\"k\":2}]}"u8);
        Assert.Throws<System.Text.Json.JsonException>(() => StrictJson.Validate("{\"a\":[{\"k\":1,\"k\":2}]}"u8));
        Assert.ThrowsAny<System.Text.Json.JsonException>(() => StrictJson.Validate("{\"a\":1} {\"b\":2}"u8)); // the reader raises an internal JsonException subtype
        Assert.NotNull(JsonNode.Parse("{}"));
    }
    // ── Security review follow-ups ───────────────────────────────────────

    /// <summary>Properties bind case-insensitively, so two keys that differ only in case are one duplicate.</summary>
    [Fact]
    public void StrictJson_RejectsKeysThatDifferOnlyInCase_AtAnyDepth()
    {
        var top = Assert.Throws<System.Text.Json.JsonException>(() => StrictJson.Validate("{\"valid\":true,\"Valid\":false}"u8));
        Assert.Equal("duplicate key 'Valid'", top.Message);

        var nested = Assert.Throws<System.Text.Json.JsonException>(() => StrictJson.Validate("{\"meta\":[{\"ts\":1,\"TS\":2}]}"u8));
        Assert.Equal("duplicate key 'TS'", nested.Message);
    }

    /// <summary>A string that cannot be read as text is the gate's own <see cref="System.Text.Json.JsonException"/>, never an escaping <see cref="InvalidOperationException"/>.</summary>
    [Theory]
    [InlineData("{\"a\":\"\\ud800\"}")]
    [InlineData("{\"\\udc00\":1}")]
    public void StrictJson_RejectsALoneSurrogateEscape_AsAJsonException(string json)
    {
        var ex = Assert.Throws<System.Text.Json.JsonException>(() => StrictJson.Validate(System.Text.Encoding.UTF8.GetBytes(json)));

        Assert.StartsWith("a string is not valid text", ex.Message, StringComparison.Ordinal);
        Assert.IsType<InvalidOperationException>(ex.InnerException);
    }

    [Fact]
    public void StrictJson_RejectsInvalidUtf8_AsAJsonException()
    {
        byte[] json = [.. "{\"a\":\""u8, 0xC3, 0x28, .. "\"}"u8];

        Assert.ThrowsAny<System.Text.Json.JsonException>(() => StrictJson.Validate(json));
    }

    [Theory]
    [InlineData("LICENSE")]
    [InlineData("MACHINE")]
    public void ASignedFilePayloadWithACaseVariantDuplicate_IsAFormatError(string kind)
    {
        using var b = new OfflineFileBuilder();
        var json = PayloadJson(b, kind).Replace("\"jti\":", "\"JTI\":\"first\",\"jti\":", StringComparison.Ordinal);
        var pem = b.PlainPemFromJson(kind, json);

        var ex = Assert.Throws<OfflineFileFormatException>(() => Verify(b, kind, pem));

        Assert.Equal($"{Kind(kind)} file payload JSON is malformed: duplicate key 'jti'", ex.Message);
    }

    [Theory]
    [InlineData("{\"v\":3,\"V\":3}", "Offline proof payload is not strict JSON: duplicate key 'V'")]
    [InlineData("{\"v\":3,\"kid\":\"\\ud800\"}", "Offline proof payload is not strict JSON: a string is not valid text")]
    public void ASignedProofPayload_WithACaseVariantDuplicateOrALoneSurrogate_IsAFormatError(string payload, string expectedPrefix)
    {
        using var b = new OfflineFileBuilder();

        var ex = Assert.Throws<OfflineFileFormatException>(() =>
            ProofV3Verifier.Verify(b.ProofFromJson(payload), b.KeySet, Expected, ProofMaxAge.Unlimited, new FixedClock(Now)));

        Assert.StartsWith(expectedPrefix, ex.Message, StringComparison.Ordinal);
    }

    /// <summary>A malformed signature segment gets the same verdict as one no key verifies.</summary>
    [Theory]
    [InlineData("AAAA")]
    [InlineData("not+base64url")]
    [InlineData("padded==")]
    public void AProofWithAMalformedSignatureSegment_IsTheNoKeyVerifiedVerdict(string signatureSegment)
    {
        using var b = new OfflineFileBuilder();
        var genuine = b.ProofFromJson(ProofPayload());
        var proof = genuine[..(genuine.LastIndexOf('.') + 1)] + signatureSegment;

        var ex = Assert.Throws<SignatureVerificationException>(() =>
            ProofV3Verifier.Verify(proof, b.KeySet, Expected, ProofMaxAge.Unlimited, new FixedClock(Now)));

        Checkout.SigningKeyRotationTests.AssertNoKeyVerified(ex, "Offline proof", [b.Kid], notMentioned: "4627");
    }

    /// <summary>A signature one byte short or long is the same verdict, not a separate length error.</summary>
    [Theory]
    [InlineData(-1)]
    [InlineData(1)]
    public void AProofSignatureOfTheWrongLength_IsTheNoKeyVerifiedVerdict(int delta)
    {
        using var b = new OfflineFileBuilder();
        var genuine = b.ProofFromJson(ProofPayload());
        var dot = genuine.LastIndexOf('.');
        var signature = Convert.FromBase64String(PadBase64(genuine[(dot + 1)..].Replace('-', '+').Replace('_', '/')));
        byte[] reshaped = delta < 0 ? signature[..^1] : [.. signature, 0];
        var proof = genuine[..(dot + 1)] + Convert.ToBase64String(reshaped).TrimEnd('=').Replace('+', '-').Replace('/', '_');

        var ex = Assert.Throws<SignatureVerificationException>(() =>
            ProofV3Verifier.Verify(proof, b.KeySet, Expected, ProofMaxAge.Unlimited, new FixedClock(Now)));

        Checkout.SigningKeyRotationTests.AssertNoKeyVerified(ex, "Offline proof", [b.Kid], notMentioned: "4627");
    }

    private static string PadBase64(string value) => value.PadRight(value.Length + ((4 - (value.Length % 4)) % 4), '=');
}

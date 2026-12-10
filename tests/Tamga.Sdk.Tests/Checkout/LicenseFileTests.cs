using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Tamga.Sdk.Checkout;
using Tamga.Sdk.Crypto;
using Tamga.Sdk.Tests.Support;
using Xunit;

namespace Tamga.Sdk.Tests.Checkout;

public class LicenseFileTests
{
    private static (byte[] PublicKey, MlDsaKey PrivateKey) GenerateKeyPair()
    {
        var key = new MlDsaKey();
        return (key.Spki, key);
    }

    private static string BuildPayloadJson(Guid licenseId, string key, long? exp = null)
    {
        var meta = new JsonObject
        {
            ["iat"] = 1767225600L,
            ["jti"] = "test-jti",
            ["kid"] = "test-kid",
        };
        if (exp is { } value)
        {
            meta["exp"] = value;
        }

        return new JsonObject
        {
            ["data"] = new JsonObject
            {
                ["type"] = "licenses",
                ["id"] = licenseId.ToString(),
                ["attributes"] = new JsonObject
                {
                    ["policy_id"] = "01936f3e-0000-7000-8000-00000000c001",
                    ["product_id"] = "01936f3e-0000-7000-8000-00000000d001",
                    ["key"] = key,
                    ["suspended"] = false,
                },
            },
            // The claims live inside the signed bytes; a payload without them is refused.
            ["meta"] = meta,
        }.ToJsonString();
    }

    private static string WrapPem(string certJson)
    {
        var body = Convert.ToBase64String(Encoding.UTF8.GetBytes(certJson));
        return $"-----BEGIN LICENSE FILE-----\n{body}\n-----END LICENSE FILE-----";
    }

    /// <summary>Builds a syntactically/cryptographically valid .lic PEM exactly as the server would, for round-trip testing.</summary>
    private static string BuildValidPem(MlDsaKey privateKey, string enc, string alg)
    {
        var sig = Convert.ToBase64String(privateKey.Sign(SigningContext.LicenseFile, Encoding.UTF8.GetBytes(enc)));
        var certJson = JsonSerializer.Serialize(new { enc, sig, alg });
        return WrapPem(certJson);
    }

    [Fact]
    public void Parse_VerifyAndDecrypt_RoundTrips_PlainLicenseFile()
    {
        var (publicKey, privateKey) = GenerateKeyPair();
        using var _ = privateKey;
        var licenseId = Guid.NewGuid();
        var payloadJson = BuildPayloadJson(licenseId, "LIC-ABC-123");
        var enc = Convert.ToBase64String(Encoding.UTF8.GetBytes(payloadJson));
        var pem = BuildValidPem(privateKey, enc, "base64+ml-dsa-87");

        var licenseFile = LicenseFile.Parse(pem);
        Assert.True(licenseFile.Verify(publicKey));

        var license = licenseFile.VerifyAndDecrypt(publicKey, licenseKey: "LIC-ABC-123");
        Assert.Equal(licenseId, license.Id);
        Assert.Equal("LIC-ABC-123", license.Key);
    }

    [Fact]
    public void Parse_VerifyAndDecrypt_RoundTrips_EncryptedLicenseFile()
    {
        var (publicKey, privateKey) = GenerateKeyPair();
        using var _ = privateKey;
        var licenseId = Guid.NewGuid();
        const string licenseKey = "super-secret-license-key";
        var payloadJson = BuildPayloadJson(licenseId, licenseKey);
        var plaintext = Encoding.UTF8.GetBytes(payloadJson);

        var nonce = new byte[AesGcmCipher.NonceLength];
        System.Security.Cryptography.RandomNumberGenerator.Fill(nonce);
        var aesKey = Hkdf.DeriveLicenseFileKey(licenseKey);
        var (ciphertext, tag) = AesGcmCipher.Seal(aesKey, nonce, plaintext);
        var payload = new byte[nonce.Length + ciphertext.Length + tag.Length];
        Buffer.BlockCopy(nonce, 0, payload, 0, nonce.Length);
        Buffer.BlockCopy(ciphertext, 0, payload, nonce.Length, ciphertext.Length);
        Buffer.BlockCopy(tag, 0, payload, nonce.Length + ciphertext.Length, tag.Length);
        var enc = Convert.ToBase64String(payload);

        var pem = BuildValidPem(privateKey, enc, "aes-256-gcm+ml-dsa-87");
        var licenseFile = LicenseFile.Parse(pem);
        Assert.True(licenseFile.Verify(publicKey));

        var license = licenseFile.VerifyAndDecrypt(publicKey, licenseKey);
        Assert.Equal(licenseId, license.Id);
        Assert.Equal(licenseKey, license.Key);
    }

    [Fact]
    public void Verify_FailsClosed_OnTamperedSignature()
    {
        var (publicKey, privateKey) = GenerateKeyPair();
        using var _ = privateKey;
        var payloadJson = BuildPayloadJson(Guid.NewGuid(), "LIC-ABC");
        var enc = Convert.ToBase64String(Encoding.UTF8.GetBytes(payloadJson));
        var sigBytes = privateKey.Sign(SigningContext.LicenseFile, Encoding.UTF8.GetBytes(enc));
        sigBytes[0] ^= 0xFF;
        var certJson = JsonSerializer.Serialize(new { enc, sig = Convert.ToBase64String(sigBytes), alg = "base64+ml-dsa-87" });

        var licenseFile = LicenseFile.Parse(WrapPem(certJson));
        Assert.False(licenseFile.Verify(publicKey));
    }

    [Fact]
    public void Verify_FailsClosed_OnTamperedEncPayload()
    {
        var (publicKey, privateKey) = GenerateKeyPair();
        using var _ = privateKey;
        var payloadJson = BuildPayloadJson(Guid.NewGuid(), "LIC-ABC");
        var enc = Convert.ToBase64String(Encoding.UTF8.GetBytes(payloadJson));
        var sig = Convert.ToBase64String(privateKey.Sign(SigningContext.LicenseFile, Encoding.UTF8.GetBytes(enc)));

        var tamperedPayloadJson = BuildPayloadJson(Guid.NewGuid(), "LIC-XYZ");
        var tamperedEnc = Convert.ToBase64String(Encoding.UTF8.GetBytes(tamperedPayloadJson));
        var certJson = JsonSerializer.Serialize(new { enc = tamperedEnc, sig, alg = "base64+ml-dsa-87" });

        var licenseFile = LicenseFile.Parse(WrapPem(certJson));
        Assert.False(licenseFile.Verify(publicKey));
    }

    [Fact]
    public void Verify_FailsClosed_WhenSignatureCoversDecodedBytesInsteadOfBase64String()
    {
        // CRITICAL regression test: the server (and this SDK) signs/verifies over `enc`'s base64
        // STRING bytes, never the base64-decoded payload bytes. This fixture is deliberately
        // signed the WRONG way (over decoded bytes) to prove Verify() rejects it — if this test
        // ever starts passing as true, LicenseFile.Verify has regressed to the unsafe behavior.
        var (publicKey, privateKey) = GenerateKeyPair();
        using var _ = privateKey;
        var payloadJson = BuildPayloadJson(Guid.NewGuid(), "LIC-ABC");
        var payloadBytes = Encoding.UTF8.GetBytes(payloadJson);
        var enc = Convert.ToBase64String(payloadBytes);

        var wrongSignature = privateKey.Sign(SigningContext.LicenseFile, payloadBytes); // decoded bytes — WRONG
        var certJson = JsonSerializer.Serialize(new { enc, sig = Convert.ToBase64String(wrongSignature), alg = "base64+ml-dsa-87" });

        var licenseFile = LicenseFile.Parse(WrapPem(certJson));
        Assert.False(licenseFile.Verify(publicKey));
    }

    /// <summary>
    /// The alg gate is a property of the file, not of the entry point: Parse refuses anything but
    /// the two exact ML-DSA-87 strings, before any key exists to verify with. Every algorithm a
    /// pre-ML-DSA server issued, and the never-released ECDSA P-384 one, is refused here, never verified and never "upgraded".
    /// </summary>
    [Theory]
    [InlineData("base64+ed25519+v2")]
    [InlineData("aes-256-gcm+ed25519+v2")]
    [InlineData("base64+ed25519")]
    [InlineData("aes-256-gcm+ed25519")]
    [InlineData("base64+ecdsa-p256-sha256")]
    [InlineData("aes-256-gcm+ecdsa-p256-sha256")]
    [InlineData("base64+ecdsa-p256+v2")]
    [InlineData("base64+rsa-sha256+v2")]
    [InlineData("base64+rsa-pss-sha256+v2")]
    [InlineData("rsa-sha256")]
    [InlineData("base64+ml-dsa-87+v2")]
    [InlineData("base64+ml-dsa-87 ")]
    [InlineData(" base64+ml-dsa-87")]
    [InlineData("BASE64+ML-DSA-87")]
    [InlineData("base64+ml-dsa-65")]
    [InlineData("base64+ecdsa-p384-sha384")]
    [InlineData("aes-256-gcm+ecdsa-p384-sha384")]
    [InlineData("base64+ml-dsa-87junk")]
    [InlineData("xbase64+ml-dsa-87")]
    [InlineData("rot13+ml-dsa-87")]
    [InlineData("base64+mldsa87")]
    [InlineData("base64-ml-dsa-87")]
    [InlineData("base64")]
    [InlineData("")]
    public void Parse_RefusesAnAlgThatIsNotExactlyAnMlDsa87Value_BeforeAnySignatureWork(string alg)
    {
        var (_, privateKey) = GenerateKeyPair();
        using var _ = privateKey;
        var enc = Convert.ToBase64String(Encoding.UTF8.GetBytes(BuildPayloadJson(Guid.NewGuid(), "LIC-ABC")));
        // Correctly signed on purpose: the refusal must not depend on the signature being bad.
        var pem = BuildValidPem(privateKey, enc, alg);

        Assert.Throws<UnsupportedAlgorithmException>(() => LicenseFile.Parse(pem));
    }

    [Theory]
    [InlineData("base64+ml-dsa-87")]
    [InlineData("aes-256-gcm+ml-dsa-87")]
    public void Parse_AcceptsExactlyTheTwoAlgsTheServerEmits(string alg)
    {
        var (_, privateKey) = GenerateKeyPair();
        using var _ = privateKey;
        var enc = Convert.ToBase64String(Encoding.UTF8.GetBytes(BuildPayloadJson(Guid.NewGuid(), "LIC-ABC")));

        Assert.Equal(alg, LicenseFile.Parse(BuildValidPem(privateKey, enc, alg)).Certificate.Alg);
    }

    [Fact]
    public void Parse_Throws_OnMissingPemMarkers()
    {
        Assert.Throws<OfflineFileFormatException>(() => LicenseFile.Parse("not a pem file"));
    }

    [Fact]
    public void Parse_Throws_OnInvalidBase64Body()
    {
        Assert.Throws<OfflineFileFormatException>(() =>
            LicenseFile.Parse("-----BEGIN LICENSE FILE-----\n***not base64***\n-----END LICENSE FILE-----"));
    }

    [Fact]
    public void Parse_Throws_OfflineFileFormatException_NotArgumentOutOfRangeException_OnOverlappingMarkers()
    {
        // Security-review regression: a string short enough that the begin/end markers "overlap"
        // (it independently satisfies StartsWith(begin) and EndsWith(end) while being shorter than
        // begin.Length + end.Length) must still fail with the documented OfflineFileFormatException,
        // not an untyped ArgumentOutOfRangeException from the naive slice.
        const string overlapping = "-----BEGIN LICENSE FILE---------END LICENSE FILE-----";
        Assert.Throws<OfflineFileFormatException>(() => LicenseFile.Parse(overlapping));
    }

    [Theory]
    [InlineData("{\"enc\":\"AAAA\",\"sig\":\"AAAA\",\"alg\":null}")]
    [InlineData("{\"enc\":null,\"sig\":\"AAAA\",\"alg\":\"base64+ml-dsa-87\"}")]
    [InlineData("{\"enc\":\"AAAA\",\"sig\":null,\"alg\":\"base64+ml-dsa-87\"}")]
    public void Parse_Throws_OfflineFileFormatException_NotNullReferenceException_OnNullCertificateField(string certJson)
    {
        // An explicit JSON null binds into a non-nullable string on net8.0 (System.Text.Json does
        // not enforce nullable annotations there) and used to escape as an untyped
        // NullReferenceException from the alg parser or from Convert.FromBase64String.
        var pem = WrapPem(certJson);
        var ex = Record.Exception(() => LicenseFile.Parse(pem).Verify(new byte[32]));
        Assert.IsType<OfflineFileFormatException>(ex);
    }

    [Theory]
    [InlineData("{\"data\":null,\"meta\":{\"iat\":1,\"jti\":\"j\",\"kid\":\"k\"}}")]
    public void VerifyAndDecrypt_Throws_OfflineFileFormatException_OnNullPayloadData_AfterAValidSignature(string payloadJson)
    {
        var (publicKey, privateKey) = GenerateKeyPair();
        using var _ = privateKey;
        var enc = Convert.ToBase64String(Encoding.UTF8.GetBytes(payloadJson));
        var file = LicenseFile.Parse(BuildValidPem(privateKey, enc, "base64+ml-dsa-87"));

        var ex = Record.Exception(() => file.VerifyAndDecrypt(publicKey, "unused-for-plain-files"));

        Assert.IsType<OfflineFileFormatException>(ex);
    }

    [Fact]
    public void VerifyAndDecrypt_Throws_WhenSignatureInvalid()
    {
        var (publicKey, privateKey) = GenerateKeyPair();
        using var _ = privateKey;
        var enc = Convert.ToBase64String(Encoding.UTF8.GetBytes(BuildPayloadJson(Guid.NewGuid(), "LIC-ABC")));
        var sigBytes = privateKey.Sign(SigningContext.LicenseFile, Encoding.UTF8.GetBytes(enc));
        sigBytes[0] ^= 0xFF;
        var certJson = JsonSerializer.Serialize(new { enc, sig = Convert.ToBase64String(sigBytes), alg = "base64+ml-dsa-87" });

        var licenseFile = LicenseFile.Parse(WrapPem(certJson));
        Assert.Throws<SignatureVerificationException>(() => licenseFile.VerifyAndDecrypt(publicKey, "unused"));
    }

    [Fact]
    public void VerifyAndDecrypt_Throws_WhenEncryptedWithWrongLicenseKey()
    {
        var (publicKey, privateKey) = GenerateKeyPair();
        using var _ = privateKey;
        var payloadJson = BuildPayloadJson(Guid.NewGuid(), "LIC-ABC");
        var plaintext = Encoding.UTF8.GetBytes(payloadJson);
        var nonce = new byte[AesGcmCipher.NonceLength];
        var aesKey = Hkdf.DeriveLicenseFileKey("correct-key");
        var (ciphertext, tag) = AesGcmCipher.Seal(aesKey, nonce, plaintext);
        var payload = new byte[nonce.Length + ciphertext.Length + tag.Length];
        Buffer.BlockCopy(nonce, 0, payload, 0, nonce.Length);
        Buffer.BlockCopy(ciphertext, 0, payload, nonce.Length, ciphertext.Length);
        Buffer.BlockCopy(tag, 0, payload, nonce.Length + ciphertext.Length, tag.Length);
        var enc = Convert.ToBase64String(payload);
        var pem = BuildValidPem(privateKey, enc, "aes-256-gcm+ml-dsa-87");

        var licenseFile = LicenseFile.Parse(pem);
        // A verified signature followed by an AES-GCM failure is the wrong license key, not a
        // forgery (D16). Still a SignatureVerificationException for a 2.1.1 catch clause.
        var ex = Assert.Throws<LicenseKeyMismatchException>(() => licenseFile.VerifyAndDecrypt(publicKey, "wrong-key"));
        Assert.IsAssignableFrom<SignatureVerificationException>(ex);
    }

    // ── Expiry inside the signature ──────────────────────────────────────────

    private const long Exp = 1_767_229_200;

    [Fact]
    public void AnExpiredFileIsRefusedEvenThoughItsSignatureIsValid()
    {
        // The requested TTL lives inside the signed bytes, not only in the JSON:API envelope
        // around the certificate; otherwise a 24-hour trial file would stay cryptographically
        // valid forever and the client — which is the attacker — would simply keep the PEM.
        var (publicKey, privateKey) = GenerateKeyPair();
        using var _ = privateKey;
        var enc = Convert.ToBase64String(
            Encoding.UTF8.GetBytes(BuildPayloadJson(Guid.NewGuid(), "K", Exp)));
        var pem = BuildValidPem(privateKey, enc, "base64+ml-dsa-87");

        var licenseFile = LicenseFile.Parse(pem);
        var ex = Assert.Throws<LicenseFileExpiredException>(
            () => licenseFile.VerifyAndDecrypt(publicKey, "K", Exp + 3600));
        Assert.Equal(Exp, ex.ExpiresAt);
    }

    [Fact]
    public void AFileWithinItsTtlVerifies()
    {
        var (publicKey, privateKey) = GenerateKeyPair();
        using var _ = privateKey;
        var enc = Convert.ToBase64String(
            Encoding.UTF8.GetBytes(BuildPayloadJson(Guid.NewGuid(), "K", Exp)));
        var pem = BuildValidPem(privateKey, enc, "base64+ml-dsa-87");

        var (_license, claims) = LicenseFile.Parse(pem).VerifyWithClaims(publicKey, "K", Exp - 3600);
        Assert.Equal(Exp, claims.ExpiresAt);
        Assert.Equal("test-jti", claims.Id);
        Assert.Equal("test-kid", claims.KeyId);
    }

    [Fact]
    public void AFileWithoutAnExpClaimNeverExpires()
    {
        // Checkout without a `ttl` produces no `exp`. That must read as perpetual, not as
        // "expired at the epoch".
        var (publicKey, privateKey) = GenerateKeyPair();
        using var _ = privateKey;
        var enc = Convert.ToBase64String(Encoding.UTF8.GetBytes(BuildPayloadJson(Guid.NewGuid(), "K")));
        var pem = BuildValidPem(privateKey, enc, "base64+ml-dsa-87");

        var (_license, claims) = LicenseFile.Parse(pem)
            .VerifyWithClaims(publicKey, "K", long.MaxValue / 2);
        Assert.Null(claims.ExpiresAt);
    }

    [Fact]
    public void AnOldEd25519AlgIsRefusedOutright_AtParse()
    {
        // A file issued by a pre-ML-DSA server can never verify. The refusal lands at Parse, so it
        // cannot even reach a verifier — and CheckOutLicenseAsync, which parses the server's
        // certificate, surfaces it at checkout time.
        var (_, privateKey) = GenerateKeyPair();
        using var _ = privateKey;
        var enc = Convert.ToBase64String(Encoding.UTF8.GetBytes(BuildPayloadJson(Guid.NewGuid(), "K")));
        var pem = BuildValidPem(privateKey, enc, "base64+ed25519+v2");

        Assert.Throws<UnsupportedAlgorithmException>(() => LicenseFile.Parse(pem));
    }

    [Fact]
    public void APayloadWithoutMetaIsRefused()
    {
        // Second line behind the alg gate: a file must not reach the expiry check with nothing to
        // check.
        var (publicKey, privateKey) = GenerateKeyPair();
        using var _ = privateKey;
        var payloadWithoutMeta = new JsonObject
        {
            ["data"] = new JsonObject
            {
                ["type"] = "licenses",
                ["id"] = Guid.NewGuid().ToString(),
                ["attributes"] = new JsonObject { ["key"] = "K" },
            },
        }.ToJsonString();
        var enc = Convert.ToBase64String(Encoding.UTF8.GetBytes(payloadWithoutMeta));
        var pem = BuildValidPem(privateKey, enc, "base64+ml-dsa-87");

        var ex = Assert.Throws<OfflineFileFormatException>(
            () => LicenseFile.Parse(pem).VerifyAndDecrypt(publicKey, "K"));
        Assert.Contains("meta", ex.Message, StringComparison.Ordinal);
    }
}

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Tamga.Sdk.Checkout;
using Tamga.Sdk.Crypto;
using Tamga.Sdk.Models;
using Tamga.Sdk.Tests.Support;
using Xunit;

namespace Tamga.Sdk.Tests.Checkout;

/// <summary>
/// Locally-constructed round-trip coverage for <see cref="MachineFile"/>'s edge cases — TTL
/// validation, PEM-envelope hardening, alg refusal, and the parts of the pipeline that need a
/// deliberately broken input.
/// </summary>
/// <remarks>
/// These files are built here, so they prove only that this SDK is self-consistent. The authority
/// on the wire format is the shared vectors (<c>MlDsaVectorTests</c>), produced by the SERVER.
/// Anything asserted here about the format has to agree with those vectors — if the two ever
/// disagree, the vectors are right. Keep the shapes below (the exact ML-DSA-87 alg strings, the
/// signed <c>meta</c> claims, the dot-separated encrypted <c>enc</c>) in sync with them.
/// </remarks>
public class MachineFileTests
{
    /// <summary>A fixed issue time, so nothing here depends on the wall clock.</summary>
    private const long IssuedAt = 1_700_000_000;

    /// <summary>One hour of validity from <see cref="IssuedAt"/>.</summary>
    private const long ExpiresAt = IssuedAt + 3600;

    private static string BuildPayloadJson(Guid machineId, string fingerprint) => new JsonObject
    {
        ["data"] = new JsonObject
        {
            ["type"] = "machines",
            ["id"] = machineId.ToString(),
            ["attributes"] = new JsonObject
            {
                ["license_id"] = "01936f3e-0000-7000-8000-00000000b001",
                ["policy_id"] = "01936f3e-0000-7000-8000-00000000c001",
                ["fingerprint"] = fingerprint,
                ["name"] = "test-machine",
            },
        },
        // The claims live INSIDE the signed bytes. A payload without them must be refused, so every
        // fixture built here carries them.
        ["meta"] = new JsonObject
        {
            ["iat"] = IssuedAt,
            ["exp"] = ExpiresAt,
            ["jti"] = "01936f2a-0000-7000-8000-0000000000ff",
            ["kid"] = "0123456789abcdef",
        },
    }.ToJsonString();

    /// <summary>
    /// Builds an encrypted <c>enc</c> in the server's real shape:
    /// <c>base64(nonce) + "." + base64(ciphertext || tag)</c>, two independently-encoded halves.
    /// </summary>
    private static string BuildEncryptedEnc(byte[] plaintext, byte[] aesKey, byte[] nonce)
    {
        var (ciphertext, tag) = AesGcmCipher.Seal(aesKey, nonce, plaintext);
        var ciphertextAndTag = new byte[ciphertext.Length + tag.Length];
        Buffer.BlockCopy(ciphertext, 0, ciphertextAndTag, 0, ciphertext.Length);
        Buffer.BlockCopy(tag, 0, ciphertextAndTag, ciphertext.Length, tag.Length);
        return $"{Convert.ToBase64String(nonce)}.{Convert.ToBase64String(ciphertextAndTag)}";
    }

    private static string WrapPem(string certJson)
    {
        var body = Convert.ToBase64String(Encoding.UTF8.GetBytes(certJson));
        return $"-----BEGIN MACHINE FILE-----\n{body}\n-----END MACHINE FILE-----";
    }

    private static string BuildPem(string enc, byte[] signature, string alg)
    {
        var certJson = JsonSerializer.Serialize(new { enc, sig = Convert.ToBase64String(signature), alg });
        return WrapPem(certJson);
    }

    /// <summary>
    /// Builds a machine file whose signature is genuinely valid over an arbitrary <c>enc</c>
    /// string. Everything past the signature check — encoding split, base64 decode, payload parse,
    /// expiry — only runs on a file that already verified, so reaching those branches needs a
    /// correctly-signed file carrying a deliberately broken payload, not a corrupt one.
    /// </summary>
    private static (MachineFile File, byte[] PublicKey) SignedFileWithEnc(string enc, string alg)
    {
        var (publicKeyBytes, sign, _) = MakeSigner();
        var signature = sign(Encoding.UTF8.GetBytes(enc));
        return (MachineFile.Parse(BuildPem(enc, signature, alg)), publicKeyBytes);
    }

    private static MachineFile ParseSignedPlain(string encPlaintextOrRaw, bool alreadyBase64, out byte[] publicKey)
    {
        var enc = alreadyBase64 ? encPlaintextOrRaw : Convert.ToBase64String(Encoding.UTF8.GetBytes(encPlaintextOrRaw));
        var (file, key) = SignedFileWithEnc(enc, "base64+ml-dsa-87");
        publicKey = key;
        return file;
    }

    // ── Payload parsing, on files that DID verify ────────────────────────────

    [Theory]
    [InlineData("{\"data\":null,\"meta\":{\"iat\":1,\"jti\":\"j\",\"kid\":\"k\"}}")]
    public void VerifyAndDecrypt_RejectsNullPayloadData_AfterAValidSignature(string payloadJson)
    {
        var file = ParseSignedPlain(payloadJson, alreadyBase64: false, out var publicKey);

        var ex = Record.Exception(() => file.VerifyAndDecrypt(publicKey, "k", "fp", IssuedAt));

        Assert.IsType<OfflineFileFormatException>(ex);
    }

    [Fact]
    public void VerifyAndDecrypt_RejectsAPayloadThatIsNotJson()
    {
        var file = ParseSignedPlain("this is not json at all {", alreadyBase64: false, out var publicKey);

        var ex = Assert.Throws<OfflineFileFormatException>(() =>
            file.VerifyAndDecrypt(publicKey, "k", "fp", IssuedAt));
        Assert.Contains("payload JSON is malformed", ex.Message);
    }

    /// <summary>
    /// A literal <c>null</c> is valid JSON that deserializes to <see langword="null"/> — so it
    /// passes the parse and has to be caught by the explicit null check rather than by the
    /// <c>JsonException</c> handler above.
    /// </summary>
    [Fact]
    public void VerifyAndDecrypt_RejectsALiteralNullPayload()
    {
        var file = ParseSignedPlain("null", alreadyBase64: false, out var publicKey);

        var ex = Assert.Throws<OfflineFileFormatException>(() =>
            file.VerifyAndDecrypt(publicKey, "k", "fp", IssuedAt));
        Assert.Contains("payload was empty", ex.Message);
    }

    /// <summary>
    /// The second line behind the alg gate. A file whose signed payload carries no <c>meta</c>
    /// would otherwise reach the expiry check with nothing to check — i.e. it would never expire.
    /// </summary>
    [Fact]
    public void VerifyAndDecrypt_RejectsAFileWhosePayloadHasNoSignedClaims()
    {
        var payload = new JsonObject
        {
            ["data"] = new JsonObject { ["type"] = "machines", ["id"] = Guid.NewGuid().ToString() },
        }.ToJsonString();
        var file = ParseSignedPlain(payload, alreadyBase64: false, out var publicKey);

        var ex = Assert.Throws<OfflineFileFormatException>(() =>
            file.VerifyAndDecrypt(publicKey, "k", "fp", IssuedAt));
        Assert.Contains("missing the signed 'meta' claims", ex.Message);
    }

    [Fact]
    public void VerifyAndDecrypt_RejectsAPlainEncThatIsNotBase64()
    {
        var file = ParseSignedPlain("!!! definitely not base64 !!!", alreadyBase64: true, out var publicKey);

        var ex = Assert.Throws<OfflineFileFormatException>(() =>
            file.VerifyAndDecrypt(publicKey, "k", "fp", IssuedAt));
        Assert.Contains("'enc' is not valid base64", ex.Message);
    }

    // ── The dot-separated encrypted `enc` ────────────────────────────────────

    private const string EncryptedAlg = "aes-256-gcm+ml-dsa-87";

    [Fact]
    public void VerifyAndDecrypt_RejectsAnEncryptedEncWithNoSeparator()
    {
        var (file, publicKey) = SignedFileWithEnc(Convert.ToBase64String(new byte[32]), EncryptedAlg);

        var ex = Assert.Throws<OfflineFileFormatException>(() =>
            file.VerifyAndDecrypt(publicKey, "k", "fp", IssuedAt));
        Assert.Contains("missing its '.' separator", ex.Message);
    }

    /// <summary>
    /// Standard base64 has no <c>.</c>, so a second separator cannot have come from the server's
    /// encoder — splitting on the first one and hoping would silently decode a truncated
    /// ciphertext.
    /// </summary>
    [Fact]
    public void VerifyAndDecrypt_RejectsAnEncryptedEncWithTwoSeparators()
    {
        var half = Convert.ToBase64String(new byte[12]);
        var (file, publicKey) = SignedFileWithEnc($"{half}.{half}.{half}", EncryptedAlg);

        var ex = Assert.Throws<OfflineFileFormatException>(() =>
            file.VerifyAndDecrypt(publicKey, "k", "fp", IssuedAt));
        Assert.Contains("more than one '.' separator", ex.Message);
    }

    [Theory]
    [InlineData("!!!not base64!!!", "nonce")]
    public void VerifyAndDecrypt_RejectsAnEncryptedHalfThatIsNotBase64(string badHalf, string which)
    {
        var good = Convert.ToBase64String(new byte[32]);
        var (file, publicKey) = SignedFileWithEnc($"{badHalf}.{good}", EncryptedAlg);

        var ex = Assert.Throws<OfflineFileFormatException>(() =>
            file.VerifyAndDecrypt(publicKey, "k", "fp", IssuedAt));
        Assert.Contains($"{which} is not valid base64", ex.Message);
    }

    [Fact]
    public void VerifyAndDecrypt_RejectsAWrongLengthNonce()
    {
        var shortNonce = Convert.ToBase64String(new byte[8]);
        var ciphertext = Convert.ToBase64String(new byte[32]);
        var (file, publicKey) = SignedFileWithEnc($"{shortNonce}.{ciphertext}", EncryptedAlg);

        var ex = Assert.Throws<OfflineFileFormatException>(() =>
            file.VerifyAndDecrypt(publicKey, "k", "fp", IssuedAt));
        Assert.Contains("nonce is 8 bytes", ex.Message);
    }

    /// <summary>
    /// The ciphertext half is <c>ciphertext || tag</c>, so anything shorter than the 16-byte GCM
    /// tag cannot be split into the two spans the opener needs — caught here rather than as an
    /// out-of-range slice deeper in.
    /// </summary>
    [Fact]
    public void VerifyAndDecrypt_RejectsACiphertextShorterThanTheGcmTag()
    {
        var nonce = Convert.ToBase64String(new byte[AesGcmCipher.NonceLength]);
        var tooShort = Convert.ToBase64String(new byte[4]);
        var (file, publicKey) = SignedFileWithEnc($"{nonce}.{tooShort}", EncryptedAlg);

        var ex = Assert.Throws<OfflineFileFormatException>(() =>
            file.VerifyAndDecrypt(publicKey, "k", "fp", IssuedAt));
        Assert.Contains("expected at least the 16-byte GCM tag", ex.Message);
    }

    // ── Verifier with an unusable public key ─────────────────────────────────
    //
    // Bytes that are not an ML-DSA-87 SPKI are refused before the library sees them, and the
    // verifier must then fail CLOSED. Short-circuiting to `false` is the whole point: a null-dereference or a
    // thrown import error would be an unverified file taking a different code path from a forged
    // one.

    private static MachineFile SignedPlainFile(out byte[] publicKey)
    {
        var payloadJson = BuildPayloadJson(Guid.NewGuid(), "fp-abc");
        var enc = Convert.ToBase64String(Encoding.UTF8.GetBytes(payloadJson));
        var (key, sign, alg) = MakeSigner();
        publicKey = key;
        return MachineFile.Parse(BuildPem(enc, sign(Encoding.UTF8.GetBytes(enc)), alg));
    }

    [Fact]
    public void Verify_FailsClosed_WhenThePublicKeyCannotBeImported()
    {
        var file = SignedPlainFile(out _);
        var garbage = new byte[MlDsa87.SpkiLength];
        RandomNumberGenerator.Fill(garbage);

        Assert.False(file.Verify(garbage));
        Assert.Throws<SignatureVerificationException>(() => file.VerifyAndDecrypt(garbage, "k", "fp", IssuedAt));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(32)]
    [InlineData(120)]
    [InlineData(2592)]
    [InlineData(2613)]
    [InlineData(2615)]
    public void Verify_FailsClosed_OnAPublicKeyOfTheWrongLength(int length)
    {
        var file = SignedPlainFile(out _);

        Assert.False(file.Verify(new byte[length]));
        Assert.Throws<SignatureVerificationException>(() => file.VerifyAndDecrypt(new byte[length], "k", "fp", IssuedAt));
    }

    [Fact]
    public void Verify_FailsClosed_OnAKeyForAnotherPublicKeyAlgorithm()
    {
        var file = SignedPlainFile(out _);
        using var p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        using var rsa = RSA.Create(2048);

        Assert.False(file.Verify(p384.ExportSubjectPublicKeyInfo()));
        Assert.False(file.Verify(rsa.ExportSubjectPublicKeyInfo()));
        Assert.False(file.Verify(new byte[32]));
    }

    /// <summary>
    /// A key of the right SHAPE (the exact ML-DSA-87 SPKI prefix and length) that is not the signer's
    /// must come back as a failed verification, never an exception, on every platform.
    /// </summary>
    [Fact]
    public void Verify_FailsClosed_OnAWellShapedKeyThatIsNotTheSigners()
    {
        var file = SignedPlainFile(out var good);
        var other = (byte[])good.Clone();
        for (var i = 22; i < other.Length; i++)
        {
            other[i] = 0x01;
        }

        Assert.True(MlDsa87.HasSpkiShape(other));
        Assert.False(file.Verify(other));
        Assert.Throws<SignatureVerificationException>(() => file.VerifyAndDecrypt(other, "k", "fp", IssuedAt));
    }

    [Fact]
    public void Parse_VerifyAndDecrypt_RoundTrips_PlainMachineFile()
    {
        var machineId = Guid.NewGuid();
        var payloadJson = BuildPayloadJson(machineId, "fp-plain-abc");
        var enc = Convert.ToBase64String(Encoding.UTF8.GetBytes(payloadJson));
        var (publicKeyBytes, sign, alg) = MakeSigner();
        var signature = sign(Encoding.UTF8.GetBytes(enc));

        var machineFile = MachineFile.Parse(BuildPem(enc, signature, alg));

        Assert.True(machineFile.Verify(publicKeyBytes));
        var machine = machineFile.VerifyAndDecrypt(publicKeyBytes, licenseKey: "unused", fingerprint: "fp-plain-abc", nowUnixSeconds: IssuedAt);
        Assert.Equal(machineId, machine.Id);
        Assert.Equal("fp-plain-abc", machine.Fingerprint);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(2000)]
    [InlineData(4626)]
    public void Verify_FailsClosed_OnAFlippedSignatureByte(int index)
    {
        var payloadJson = BuildPayloadJson(Guid.NewGuid(), "fp-abc");
        var enc = Convert.ToBase64String(Encoding.UTF8.GetBytes(payloadJson));
        var (publicKeyBytes, sign, alg) = MakeSigner();
        var signature = sign(Encoding.UTF8.GetBytes(enc));
        signature[index] ^= 0xFF;

        var machineFile = MachineFile.Parse(BuildPem(enc, signature, alg));

        Assert.False(machineFile.Verify(publicKeyBytes));
    }

    [Theory]
    [InlineData(4626)]
    [InlineData(4628)]
    [InlineData(96)]
    [InlineData(64)]
    [InlineData(0)]
    public void Verify_FailsClosed_OnASignatureThatIsNot4627Bytes(int length)
    {
        var enc = Convert.ToBase64String(Encoding.UTF8.GetBytes(BuildPayloadJson(Guid.NewGuid(), "fp-abc")));
        var (publicKeyBytes, sign, alg) = MakeSigner();
        var real = sign(Encoding.UTF8.GetBytes(enc));
        var resized = new byte[length];
        Array.Copy(real, resized, Math.Min(length, real.Length));

        var machineFile = MachineFile.Parse(BuildPem(enc, resized, alg));

        Assert.False(machineFile.Verify(publicKeyBytes));
    }

    [Fact]
    public void Verify_FailsClosed_OnASignatureMadeUnderTheLicenceFileContext()
    {
        var enc = Convert.ToBase64String(Encoding.UTF8.GetBytes(BuildPayloadJson(Guid.NewGuid(), "fp-abc")));
        using var key = new MlDsaKey();
        var signature = key.Sign(SigningContext.LicenseFile, Encoding.UTF8.GetBytes(enc));

        var machineFile = MachineFile.Parse(BuildPem(enc, signature, "base64+ml-dsa-87"));

        Assert.False(machineFile.Verify(key.Spki));
    }

    [Fact]
    public void VerifyAndDecrypt_RoundTrips_EncryptedMachineFile_ViaHkdf()
    {
        var machineId = Guid.NewGuid();
        const string fingerprint = "fp-encrypted-abc";
        const string licenseKey = "the-license-key";
        var payloadJson = BuildPayloadJson(machineId, fingerprint);
        var plaintext = Encoding.UTF8.GetBytes(payloadJson);

        var nonce = new byte[AesGcmCipher.NonceLength];
        RandomNumberGenerator.Fill(nonce);
        var aesKey = Hkdf.DeriveMachineFileKey(licenseKey, fingerprint);
        var enc = BuildEncryptedEnc(plaintext, aesKey, nonce);

        var (publicKeyBytes, sign, _) = MakeSigner();
        var signature = sign(Encoding.UTF8.GetBytes(enc));
        var pem = BuildPem(enc, signature, "aes-256-gcm+ml-dsa-87");

        var machineFile = MachineFile.Parse(pem);
        var machine = machineFile.VerifyAndDecrypt(publicKeyBytes, licenseKey, fingerprint, IssuedAt);
        Assert.Equal(machineId, machine.Id);
    }

    [Fact]
    public void VerifyAndDecrypt_FailsClosed_WithWrongFingerprint()
    {
        // CRITICAL: wrong HKDF `info` (fingerprint) must derive a different key and fail AES-GCM
        // authentication — never silently decrypt garbage.
        var machineId = Guid.NewGuid();
        const string realFingerprint = "fp-real";
        const string licenseKey = "the-license-key";
        var payloadJson = BuildPayloadJson(machineId, realFingerprint);
        var plaintext = Encoding.UTF8.GetBytes(payloadJson);

        var nonce = new byte[AesGcmCipher.NonceLength];
        var aesKey = Hkdf.DeriveMachineFileKey(licenseKey, realFingerprint);
        var enc = BuildEncryptedEnc(plaintext, aesKey, nonce);

        var (publicKeyBytes, sign, _) = MakeSigner();
        var signature = sign(Encoding.UTF8.GetBytes(enc));
        var pem = BuildPem(enc, signature, "aes-256-gcm+ml-dsa-87");

        var machineFile = MachineFile.Parse(pem);
        // Wrong HKDF `info` derives a different key and fails AES-GCM authentication after a
        // verified signature — that is the wrong-key-material verdict, never silent garbage.
        var ex = Assert.Throws<LicenseKeyMismatchException>(() =>
            machineFile.VerifyAndDecrypt(publicKeyBytes, licenseKey, "fp-wrong", IssuedAt));
        Assert.IsAssignableFrom<SignatureVerificationException>(ex);
    }

    /// <summary>
    /// The alg gate is a property of the file: Parse refuses anything but the two exact
    /// ML-DSA-87 strings, before any key or signature is looked at. Every algorithm a pre-ML-DSA server
    /// issued is refused, never verified.
    /// </summary>
    [Theory]
    [InlineData("base64+ed25519+v2")]
    [InlineData("aes-256-gcm+ed25519+v2")]
    [InlineData("base64+ed25519")]
    [InlineData("aes-256-gcm+rsa-sha256")]
    [InlineData("base64+rsa-sha256+v2")]
    [InlineData("aes-256-gcm+rsa-sha256+v2")]
    [InlineData("base64+rsa-pss-sha256+v2")]
    [InlineData("base64+ecdsa-p256+v2")]
    [InlineData("base64+ecdsa-p256-sha256")]
    [InlineData("rsa-sha256")]
    [InlineData("base64+ml-dsa-87+v2")]
    [InlineData("BASE64+ML-DSA-87")]
    [InlineData("base64+ml-dsa-65")]
    [InlineData("base64+ecdsa-p384-sha384")]
    [InlineData("aes-256-gcm+ecdsa-p384-sha384")]
    [InlineData("base64+ml-dsa-87junk")]
    [InlineData("xbase64+ml-dsa-87")]
    [InlineData("base64-ml-dsa-87")]
    [InlineData("base64")]
    [InlineData("")]
    public void Parse_RefusesAnAlgThatIsNotExactlyAnMlDsa87Value_BeforeAnyKeyOrSignatureWork(string alg)
    {
        var enc = Convert.ToBase64String(Encoding.UTF8.GetBytes(BuildPayloadJson(Guid.NewGuid(), "fp-abc")));
        var (_, sign, _) = MakeSigner();

        Assert.Throws<UnsupportedAlgorithmException>(() => MachineFile.Parse(BuildPem(enc, sign(Encoding.UTF8.GetBytes(enc)), alg)));
    }

    [Theory]
    [InlineData("{\"enc\":\"AAAA\",\"sig\":\"AAAA\",\"alg\":null}")]
    [InlineData("{\"enc\":null,\"sig\":\"AAAA\",\"alg\":\"base64+ml-dsa-87\"}")]
    [InlineData("{\"enc\":\"AAAA\",\"sig\":null,\"alg\":\"base64+ml-dsa-87\"}")]
    public void Parse_Throws_OfflineFileFormatException_NotNullReferenceException_OnNullCertificateField(string certJson)
    {
        // An explicit JSON null binds into a non-nullable string on net8.0 (System.Text.Json does
        // not enforce nullable annotations there) and used to escape as an untyped exception.
        var body = Convert.ToBase64String(Encoding.UTF8.GetBytes(certJson));
        var pem = $"-----BEGIN MACHINE FILE-----\n{body}\n-----END MACHINE FILE-----";

        var ex = Record.Exception(() => MachineFile.Parse(pem).VerifyAndDecrypt(new byte[MlDsa87.SpkiLength], "k", "fp", IssuedAt));
        Assert.IsType<OfflineFileFormatException>(ex);
    }

    [Fact]
    public void Parse_Throws_OfflineFileFormatException_NotArgumentOutOfRangeException_OnOverlappingMarkers()
    {
        // Security-review regression (see LicenseFileTests' equivalent) — same shared
        // PemEnvelope.Strip logic, same overlap hazard for the MACHINE FILE markers.
        const string beginMarker = "-----BEGIN MACHINE FILE-----";
        const string endMarker = "-----END MACHINE FILE-----";
        var overlapping = beginMarker + endMarker[1..];

        Assert.Throws<OfflineFileFormatException>(() => MachineFile.Parse(overlapping));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(31536001)]
    public void ValidateTtl_Throws_ForOutOfRangeValues(int ttl)
    {
        Assert.Throws<TtlInvalidException>(() => MachineFile.ValidateTtl(ttl));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(31536000)]
    [InlineData(86400)]
    public void ValidateTtl_DoesNotThrow_ForValidValues(int ttl)
    {
        MachineFile.ValidateTtl(ttl);
    }

    /// <summary>Builds a (publicKeyBytes, signFn, alg) tuple with a freshly-generated ML-DSA-87 test key.</summary>
    private static (byte[] PublicKey, Func<byte[], byte[]> Sign, string Alg) MakeSigner()
    {
        var key = new MlDsaKey();
        return (key.Spki, msg => key.Sign(SigningContext.MachineFile, msg), "base64+ml-dsa-87");
    }
}

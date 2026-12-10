using System.Reflection;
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
/// The defect this round exists to close: an offline file signed BEFORE a key rotation must still
/// verify, and a file naming a key the caller does not hold must NOT be reported as a forgery.
/// </summary>
/// <remarks>
/// Those two are different incidents with opposite responses — one says "refresh the key set", the
/// other says "refuse the customer" — and collapsing them is what locks a paying customer out of a
/// perfectly authentic file while sending support to the wrong place.
/// </remarks>
public class SigningKeyRotationTests
{
    /// <summary>
    /// The payloads below are issued at this instant; the always-on <c>iat</c> sanity check refuses
    /// any earlier clock, so tests that are not about time use it rather than 0.
    /// </summary>
    private const long ClockAtIssue = 1767225600;

    private sealed class FixedTime(long unix) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.FromUnixTimeSeconds(unix);
    }

    /// <summary>The server-issued machine-file fixtures were all issued at this instant.</summary>
    private const long FixtureIssuedAt = 1796083200;

    private sealed record Signer(string PublicKeyB64, byte[] PublicKey, MlDsaKey PrivateKey) : IDisposable
    {
        public string Kid => Tamga.Sdk.Crypto.MlDsa87.KeyId(PublicKeyB64);

        public void Dispose() => PrivateKey.Dispose();
    }

    private static Signer NewSigner()
    {
        var key = new MlDsaKey();
        var raw = key.Spki;
        return new Signer(Convert.ToBase64String(raw), raw, key);
    }

    private static string LicensePayload(Guid licenseId, string kid, long? exp = null)
    {
        var meta = new JsonObject { ["iat"] = 1767225600L, ["jti"] = "test-jti", ["kid"] = kid };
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
                    ["key"] = "LIC-ROTATE-1",
                    ["suspended"] = false,
                    ["uses"] = 1,
                },
            },
            ["meta"] = meta,
        }.ToJsonString();
    }

    private static string MachinePayload(Guid machineId, string fingerprint, string kid, long? exp = null)
    {
        var meta = new JsonObject { ["iat"] = 1767225600L, ["jti"] = "test-jti", ["kid"] = kid };
        if (exp is { } value)
        {
            meta["exp"] = value;
        }

        return new JsonObject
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
                },
            },
            ["meta"] = meta,
        }.ToJsonString();
    }

    private static string BuildLicensePem(Signer signer, string payloadJson, string alg = "base64+ml-dsa-87")
    {
        var enc = Convert.ToBase64String(Encoding.UTF8.GetBytes(payloadJson));
        var sig = Convert.ToBase64String(signer.PrivateKey.Sign(SigningContext.LicenseFile, Encoding.UTF8.GetBytes(enc)));
        var certJson = JsonSerializer.Serialize(new { enc, sig, alg });
        var body = Convert.ToBase64String(Encoding.UTF8.GetBytes(certJson));
        return $"-----BEGIN LICENSE FILE-----\n{body}\n-----END LICENSE FILE-----";
    }

    private static string BuildMachinePem(Signer signer, string payloadJson, string alg = "base64+ml-dsa-87")
    {
        var enc = Convert.ToBase64String(Encoding.UTF8.GetBytes(payloadJson));
        var sig = Convert.ToBase64String(signer.PrivateKey.Sign(SigningContext.MachineFile, Encoding.UTF8.GetBytes(enc)));
        var certJson = JsonSerializer.Serialize(new { enc, sig, alg });
        var body = Convert.ToBase64String(Encoding.UTF8.GetBytes(certJson));
        return $"-----BEGIN MACHINE FILE-----\n{body}\n-----END MACHINE FILE-----";
    }

    // ── THE DEFECT ────────────────────────────────────────────────────────────

    /// <summary>
    /// M22, stated directly: a file signed by the OLD key, after the account has rotated to a new
    /// one, still verifies — because the key set carries the retired key and the file's own
    /// <c>kid</c> selects it.
    /// </summary>
    [Fact]
    public void LicenseFile_SignedBeforeARotation_StillVerifiesAgainstTheKeySet()
    {
        using var oldKey = NewSigner();
        using var newKey = NewSigner();

        var licenseId = Guid.NewGuid();
        var pem = BuildLicensePem(oldKey, LicensePayload(licenseId, oldKey.Kid));
        var file = LicenseFile.Parse(pem);

        // Rotation happened: the ACTIVE key is the new one, the old one is retired but published.
        var keySet = SigningKeySet.FromResources(new[]
        {
            SigningKeyResourceFor(newKey.Kid, newKey.PublicKeyB64, "active"),
            SigningKeyResourceFor(oldKey.Kid, oldKey.PublicKeyB64, "retired"),
        });

        var (license, claims, usedKey) = file.VerifyWithKeySet(keySet, "LIC-ROTATE-1", ClockAtIssue);

        Assert.Equal(licenseId, license.Id);
        Assert.Equal(oldKey.Kid, claims.KeyId);
        Assert.Equal(oldKey.Kid, usedKey.KeyId);
        Assert.True(usedKey.IsRetired, "the file was signed by the retired key, and that is the point");

        // And the single-key path against the CURRENT key is exactly the lockout this fixes.
        Assert.Throws<SignatureVerificationException>(
            () => file.VerifyAndDecrypt(newKey.PublicKey, "LIC-ROTATE-1", ClockAtIssue));
    }

    /// <summary>
    /// The other half: dropping retired keys from the set reintroduces the lockout. This is the
    /// assertion that goes red if <c>FromResources</c> ever starts filtering on
    /// <c>status == "active"</c>.
    /// </summary>
    [Fact]
    public void LicenseFile_SignedBeforeARotation_FailsWhenTheKeySetOmitsTheRetiredKey()
    {
        using var oldKey = NewSigner();
        using var newKey = NewSigner();

        var file = LicenseFile.Parse(BuildLicensePem(oldKey, LicensePayload(Guid.NewGuid(), oldKey.Kid)));
        var activeOnly = SigningKeySet.FromResources(new[] { SigningKeyResourceFor(newKey.Kid, newKey.PublicKeyB64, "active") });

        var ex = Assert.Throws<SignatureVerificationException>(
            () => file.VerifyWithKeySet(activeOnly, "LIC-ROTATE-1", ClockAtIssue));

        AssertNoKeyVerified(ex, "License file", held: [newKey.Kid], notMentioned: oldKey.Kid);
    }

    /// <summary>
    /// No held key verifies → one verdict, whatever the unverified payload claims: an authentic
    /// file from a key the set lacks and a forgery naming a held key both fail the signature step,
    /// and neither message carries anything read from the payload (it is never decoded).
    /// </summary>
    [Fact]
    public void LicenseFile_NoHeldKeyVerifies_IsOneSignatureVerdict_WithoutReadingTheClaimedKid()
    {
        using var unknownKey = NewSigner();
        using var trustedKey = NewSigner();
        var keySet = SigningKeySet.FromPublicKeys(trustedKey.PublicKeyB64);

        var authentic = LicenseFile.Parse(BuildLicensePem(unknownKey, LicensePayload(Guid.NewGuid(), unknownKey.Kid)));
        var stale = Assert.Throws<SignatureVerificationException>(
            () => authentic.VerifyWithKeySet(keySet, "LIC-ROTATE-1", ClockAtIssue));
        AssertNoKeyVerified(stale, "License file", held: [trustedKey.Kid], notMentioned: unknownKey.Kid);

        var forged = LicenseFile.Parse(BuildLicensePem(unknownKey, LicensePayload(Guid.NewGuid(), "e3b0c44298fc1c14")));
        var forgery = Assert.Throws<SignatureVerificationException>(
            () => forged.VerifyWithKeySet(keySet, "LIC-ROTATE-1", ClockAtIssue));
        AssertNoKeyVerified(forgery, "License file", held: [trustedKey.Kid], notMentioned: "e3b0c44298fc1c14");
    }

    /// <summary>The single "no key verified" verdict: exact type, failing step, the held kids, and nothing from the payload.</summary>
    internal static void AssertNoKeyVerified(SignatureVerificationException ex, string what, string[] held, string notMentioned)
    {
        Assert.Equal(typeof(SignatureVerificationException), ex.GetType());
        Assert.StartsWith($"{what} signature verification failed against every usable key in the supplied key set", ex.Message, StringComparison.Ordinal);
        foreach (var kid in held)
        {
            Assert.Contains(kid, ex.Message, StringComparison.Ordinal);
        }

        if (held.Length == 0)
        {
            Assert.Contains("the set held no usable key", ex.Message, StringComparison.Ordinal);
        }

        Assert.DoesNotContain(notMentioned, ex.Message, StringComparison.Ordinal);
    }

    /// <summary>
    /// Every usable key is tried against the signature, so a file verifies against whichever
    /// held key signed it — the <c>kid</c> no longer gates which key may verify, it only labels a
    /// failure. Here the claim names <c>other</c> while <c>signer</c> made the signature, and both
    /// are held: the file is authentic under a trusted key, so it is good, and the key returned is
    /// the one that actually verified it.
    /// </summary>
    [Fact]
    public void LicenseFile_VerifiesAgainstWhicheverHeldKeySigned_EvenWhenTheKidNamesAnotherHeldKey()
    {
        using var signer = NewSigner();
        using var other = NewSigner();

        var file = LicenseFile.Parse(BuildLicensePem(signer, LicensePayload(Guid.NewGuid(), other.Kid)));
        var keySet = SigningKeySet.FromPublicKeys(signer.PublicKeyB64, other.PublicKeyB64);

        var (license, claims, usedKey) = file.VerifyWithKeySet(keySet, "LIC-ROTATE-1", ClockAtIssue);

        Assert.Equal("LIC-ROTATE-1", license.Key);
        Assert.Equal(other.Kid, claims.KeyId);
        Assert.Equal(signer.Kid, usedKey.KeyId);
    }

    /// <summary>The signed <c>exp</c> claim is enforced on the key-set path too — it is not opt-in.</summary>
    [Fact]
    public void LicenseFile_KeySetPath_StillEnforcesTheSignedExpiry()
    {
        using var signer = NewSigner();
        var file = LicenseFile.Parse(BuildLicensePem(signer, LicensePayload(Guid.NewGuid(), signer.Kid, exp: 1767226600)));
        var keySet = SigningKeySet.FromPublicKeys(signer.PublicKeyB64);

        Assert.Throws<LicenseFileExpiredException>(() => file.VerifyWithKeySet(keySet, "LIC-ROTATE-1", 1767228600));

        // ...and the same file is fine before its expiry.
        Assert.Equal(signer.Kid, file.VerifyWithKeySet(keySet, "LIC-ROTATE-1", 1767226100).Claims.KeyId);
    }

    /// <summary>An encrypted file works the same way — the kid is read after AES-GCM authenticates the payload.</summary>
    [Fact]
    public void LicenseFile_KeySetPath_HandlesAnEncryptedFile()
    {
        using var signer = NewSigner();
        const string licenseKey = "super-secret-license-key";

        var plaintext = Encoding.UTF8.GetBytes(LicensePayload(Guid.NewGuid(), signer.Kid));
        var nonce = new byte[AesGcmCipher.NonceLength];
        System.Security.Cryptography.RandomNumberGenerator.Fill(nonce);
        var aesKey = Hkdf.DeriveLicenseFileKey(licenseKey);
        var (ciphertext, tag) = AesGcmCipher.Seal(aesKey, nonce, plaintext);

        var payload = new byte[nonce.Length + ciphertext.Length + tag.Length];
        Buffer.BlockCopy(nonce, 0, payload, 0, nonce.Length);
        Buffer.BlockCopy(ciphertext, 0, payload, nonce.Length, ciphertext.Length);
        Buffer.BlockCopy(tag, 0, payload, nonce.Length + ciphertext.Length, tag.Length);

        var enc = Convert.ToBase64String(payload);
        var sig = Convert.ToBase64String(signer.PrivateKey.Sign(SigningContext.LicenseFile, Encoding.UTF8.GetBytes(enc)));
        var certJson = JsonSerializer.Serialize(new { enc, sig, alg = "aes-256-gcm+ml-dsa-87" });
        var pem = $"-----BEGIN LICENSE FILE-----\n{Convert.ToBase64String(Encoding.UTF8.GetBytes(certJson))}\n-----END LICENSE FILE-----";

        var keySet = SigningKeySet.FromPublicKeys(signer.PublicKeyB64);
        var license = LicenseFile.Parse(pem).VerifyAndDecrypt(keySet, licenseKey, ClockAtIssue);

        Assert.Equal("LIC-ROTATE-1", license.Key);
    }

    [Fact]
    public void LicenseFile_KeySetPath_RejectsANullKeySet()
    {
        using var signer = NewSigner();
        var file = LicenseFile.Parse(BuildLicensePem(signer, LicensePayload(Guid.NewGuid(), signer.Kid)));

        Assert.Throws<ArgumentNullException>(() => file.VerifyWithKeySet(null!, "unused", ClockAtIssue));
    }

    // ── D16: verify first; label with the kid; wrong key material is not a forgery ────────────

    private static string EncryptedLicensePem(Signer signer, string payloadJson, string licenseKey)
    {
        var plaintext = Encoding.UTF8.GetBytes(payloadJson);
        var nonce = new byte[AesGcmCipher.NonceLength];
        System.Security.Cryptography.RandomNumberGenerator.Fill(nonce);
        var (ciphertext, tag) = AesGcmCipher.Seal(Hkdf.DeriveLicenseFileKey(licenseKey), nonce, plaintext);

        var payload = new byte[nonce.Length + ciphertext.Length + tag.Length];
        Buffer.BlockCopy(nonce, 0, payload, 0, nonce.Length);
        Buffer.BlockCopy(ciphertext, 0, payload, nonce.Length, ciphertext.Length);
        Buffer.BlockCopy(tag, 0, payload, nonce.Length + ciphertext.Length, tag.Length);

        var enc = Convert.ToBase64String(payload);
        var sig = Convert.ToBase64String(signer.PrivateKey.Sign(SigningContext.LicenseFile, Encoding.UTF8.GetBytes(enc)));
        var certJson = JsonSerializer.Serialize(new { enc, sig, alg = "aes-256-gcm+ml-dsa-87" });
        return $"-----BEGIN LICENSE FILE-----\n{Convert.ToBase64String(Encoding.UTF8.GetBytes(certJson))}\n-----END LICENSE FILE-----";
    }

    /// <summary>
    /// The signature is checked before a byte of <c>enc</c> is decoded. A garbage <c>enc</c> under
    /// a signature no held key made is a signature failure — NOT a format error, which would prove
    /// attacker-controlled bytes had been parsed first. This is the assertion the old
    /// decode-first order fails.
    /// </summary>
    [Fact]
    public void LicenseFile_KeySetPath_VerifiesBeforeDecoding_SoAnUnverifiableGarbageEncIsASignatureFailure()
    {
        using var stranger = NewSigner();
        using var trusted = NewSigner();

        const string garbageEnc = "!!! not base64 !!!";
        var sig = Convert.ToBase64String(stranger.PrivateKey.Sign(SigningContext.LicenseFile, Encoding.UTF8.GetBytes(garbageEnc)));
        var certJson = JsonSerializer.Serialize(new { enc = garbageEnc, sig, alg = "base64+ml-dsa-87" });
        var file = LicenseFile.Parse($"-----BEGIN LICENSE FILE-----\n{Convert.ToBase64String(Encoding.UTF8.GetBytes(certJson))}\n-----END LICENSE FILE-----");

        var ex = Assert.Throws<SignatureVerificationException>(
            () => file.VerifyWithKeySet(SigningKeySet.FromPublicKeys(trusted.PublicKeyB64), "unused", ClockAtIssue));

        // Nothing in `enc` was decoded: the one "no key verified" verdict, never the wrong-key subclass.
        AssertNoKeyVerified(ex, "License file", held: [trusted.Kid], notMentioned: stranger.Kid);
    }

    /// <summary>
    /// After a good signature the ciphertext is the server's, so an AES-GCM tag failure can only
    /// mean the wrong license key. That is its own type — still a SignatureVerificationException
    /// for every catch clause written against 2.1.1, and never a key-selection failure.
    /// </summary>
    [Fact]
    public void LicenseFile_KeySetPath_ReportsAWrongLicenseKey_AsLicenseKeyMismatch_NotAsAForgery()
    {
        using var signer = NewSigner();
        var file = LicenseFile.Parse(EncryptedLicensePem(signer, LicensePayload(Guid.NewGuid(), signer.Kid), "right-key"));
        var keySet = SigningKeySet.FromPublicKeys(signer.PublicKeyB64);

        var ex = Assert.Throws<LicenseKeyMismatchException>(() => file.VerifyWithKeySet(keySet, "wrong-key", ClockAtIssue));

        Assert.IsAssignableFrom<SignatureVerificationException>(ex);
        Assert.NotNull(ex.InnerException);

        // And the same file opens with the right key.
        Assert.Equal("LIC-ROTATE-1", file.VerifyAndDecrypt(keySet, "right-key", ClockAtIssue).Key);
    }

    /// <summary>An encrypted file from a stale key set, correct license key: nothing is decrypted before a key verifies, so it is the same signature verdict.</summary>
    [Fact]
    public void LicenseFile_KeySetPath_EncryptedFile_StaleKeySet_CorrectLicenseKey_IsASignatureFailure()
    {
        using var signer = NewSigner();
        using var trusted = NewSigner();
        var file = LicenseFile.Parse(EncryptedLicensePem(signer, LicensePayload(Guid.NewGuid(), signer.Kid), "right-key"));

        var ex = Assert.Throws<SignatureVerificationException>(
            () => file.VerifyWithKeySet(SigningKeySet.FromPublicKeys(trusted.PublicKeyB64), "right-key", ClockAtIssue));

        AssertNoKeyVerified(ex, "License file", held: [trusted.Kid], notMentioned: signer.Kid);
    }

    /// <summary>
    /// An encrypted file from a stale key set AND the wrong license key: no key verifies and the
    /// kid cannot be read, so the only honest label is a signature failure. Not
    /// LicenseKeyMismatch — that claims a verified signature.
    /// </summary>
    [Fact]
    public void LicenseFile_KeySetPath_EncryptedFile_StaleKeySet_WrongLicenseKey_IsASignatureFailure()
    {
        using var signer = NewSigner();
        using var trusted = NewSigner();
        var file = LicenseFile.Parse(EncryptedLicensePem(signer, LicensePayload(Guid.NewGuid(), signer.Kid), "right-key"));

        var ex = Assert.Throws<SignatureVerificationException>(
            () => file.VerifyWithKeySet(SigningKeySet.FromPublicKeys(trusted.PublicKeyB64), "wrong-key", ClockAtIssue));

        Assert.IsType<SignatureVerificationException>(ex);
    }

    [Fact]
    public void MachineFile_KeySetPath_VerifiesBeforeDecoding_SoAnUnverifiableGarbageEncIsASignatureFailure()
    {
        using var stranger = NewSigner();
        using var trusted = NewSigner();

        const string garbageEnc = "!!! not base64 !!!";
        var sig = Convert.ToBase64String(stranger.PrivateKey.Sign(SigningContext.MachineFile, Encoding.UTF8.GetBytes(garbageEnc)));
        var certJson = JsonSerializer.Serialize(new { enc = garbageEnc, sig, alg = "base64+ml-dsa-87" });
        var file = MachineFile.Parse($"-----BEGIN MACHINE FILE-----\n{Convert.ToBase64String(Encoding.UTF8.GetBytes(certJson))}\n-----END MACHINE FILE-----");

        var ex = Assert.Throws<SignatureVerificationException>(() => file.VerifyWithKeySet(
            SigningKeySet.FromPublicKeys(trusted.PublicKeyB64), "unused", "fp", ClockAtIssue));

        AssertNoKeyVerified(ex, "Machine file", held: [trusted.Kid], notMentioned: stranger.Kid);
    }

    [Fact]
    public void MachineFile_KeySetPath_ReportsAWrongFingerprint_AsLicenseKeyMismatch_NotAsAForgery()
    {
        using var signer = NewSigner();
        const string fingerprint = "fp-d16";
        const string licenseKey = "the-license-key";

        var plaintext = Encoding.UTF8.GetBytes(MachinePayload(Guid.NewGuid(), fingerprint, signer.Kid));
        var nonce = new byte[AesGcmCipher.NonceLength];
        System.Security.Cryptography.RandomNumberGenerator.Fill(nonce);
        var (ciphertext, tag) = AesGcmCipher.Seal(Hkdf.DeriveMachineFileKey(licenseKey, fingerprint), nonce, plaintext);
        var ciphertextAndTag = new byte[ciphertext.Length + tag.Length];
        Buffer.BlockCopy(ciphertext, 0, ciphertextAndTag, 0, ciphertext.Length);
        Buffer.BlockCopy(tag, 0, ciphertextAndTag, ciphertext.Length, tag.Length);
        var enc = $"{Convert.ToBase64String(nonce)}.{Convert.ToBase64String(ciphertextAndTag)}";
        var sig = Convert.ToBase64String(signer.PrivateKey.Sign(SigningContext.MachineFile, Encoding.UTF8.GetBytes(enc)));
        var certJson = JsonSerializer.Serialize(new { enc, sig, alg = "aes-256-gcm+ml-dsa-87" });
        var file = MachineFile.Parse($"-----BEGIN MACHINE FILE-----\n{Convert.ToBase64String(Encoding.UTF8.GetBytes(certJson))}\n-----END MACHINE FILE-----");
        var keySet = SigningKeySet.FromPublicKeys(signer.PublicKeyB64);

        var ex = Assert.Throws<LicenseKeyMismatchException>(() => file.VerifyWithKeySet(
            keySet, licenseKey, "fp-other-machine", ClockAtIssue));

        Assert.IsAssignableFrom<SignatureVerificationException>(ex);
        Assert.Equal(fingerprint, file.VerifyAndDecrypt(keySet, licenseKey, fingerprint, ClockAtIssue).Fingerprint);
    }

    // ── Machine files ─────────────────────────────────────────────────────────

    [Fact]
    public void MachineFile_SignedBeforeARotation_StillVerifiesAgainstTheKeySet()
    {
        using var oldKey = NewSigner();
        using var newKey = NewSigner();

        const string fingerprint = "fp-rotate-1";
        var machineId = Guid.NewGuid();
        var file = MachineFile.Parse(BuildMachinePem(oldKey, MachinePayload(machineId, fingerprint, oldKey.Kid)));

        var keySet = SigningKeySet.FromResources(new[]
        {
            SigningKeyResourceFor(newKey.Kid, newKey.PublicKeyB64, "active"),
            SigningKeyResourceFor(oldKey.Kid, oldKey.PublicKeyB64, "retired"),
        });

        var (machine, claims, usedKey) = file.VerifyWithKeySet(
            keySet, "LIC-ROTATE-1", fingerprint, ClockAtIssue);

        Assert.Equal(machineId, machine.Id);
        Assert.Equal(oldKey.Kid, claims.KeyId);
        Assert.Equal(oldKey.Kid, usedKey.KeyId);
    }

    [Fact]
    public void MachineFile_SignedByAKeyTheSetLacks_IsASignatureFailure_WithoutReadingTheClaimedKid()
    {
        using var unknown = NewSigner();
        using var trusted = NewSigner();

        const string fingerprint = "fp-rotate-2";
        var file = MachineFile.Parse(BuildMachinePem(unknown, MachinePayload(Guid.NewGuid(), fingerprint, unknown.Kid)));
        var keySet = SigningKeySet.FromPublicKeys(trusted.PublicKeyB64);

        var ex = Assert.Throws<SignatureVerificationException>(() => file.VerifyWithKeySet(
            keySet, "LIC-ROTATE-1", fingerprint, ClockAtIssue));

        AssertNoKeyVerified(ex, "Machine file", held: [trusted.Kid], notMentioned: unknown.Kid);
    }

    [Fact]
    public void MachineFile_KeySetPath_StillEnforcesTheSignedExpiry()
    {
        using var signer = NewSigner();
        const string fingerprint = "fp-rotate-6";
        var file = MachineFile.Parse(BuildMachinePem(signer, MachinePayload(Guid.NewGuid(), fingerprint, signer.Kid, exp: 1767226600)));
        var keySet = SigningKeySet.FromPublicKeys(signer.PublicKeyB64);

        Assert.Throws<LicenseFileExpiredException>(() => file.VerifyWithKeySet(
            keySet, "unused", fingerprint, 1767228600));
    }

    [Fact]
    public void MachineFile_KeySetPath_RejectsANullKeySet()
    {
        using var signer = NewSigner();
        var file = MachineFile.Parse(BuildMachinePem(signer, MachinePayload(Guid.NewGuid(), "fp", signer.Kid)));

        Assert.Throws<ArgumentNullException>(() => file.VerifyWithKeySet(
            null!, "unused", "fp", ClockAtIssue));
    }

    // ── Server-issued fixtures ────────────────────────────────────────────────

    // ── Local-clock overloads and remaining edges ─────────────────────────────

    /// <summary>The local-clock overloads work on a file that carries no <c>exp</c> claim at all.</summary>
    [Fact]
    public void KeySetPath_LocalClockOverloads_VerifyAFileWithNoExpiry()
    {
        using var signer = NewSigner();
        var keySet = SigningKeySet.FromPublicKeys(signer.PublicKeyB64);

        var licenseFile = LicenseFile.Parse(BuildLicensePem(signer, LicensePayload(Guid.NewGuid(), signer.Kid)));
        Assert.Equal("LIC-ROTATE-1", licenseFile.VerifyAndDecrypt(keySet, "LIC-ROTATE-1").Key);

        const string fingerprint = "fp-local-clock";
        var machineFile = MachineFile.Parse(BuildMachinePem(signer, MachinePayload(Guid.NewGuid(), fingerprint, signer.Kid)));
        Assert.Equal(fingerprint, machineFile.VerifyAndDecrypt(keySet, "unused", fingerprint).Fingerprint);
    }

    /// <summary>
    /// The <c>alg</c> gate is ahead of every entry point, the key-set one included: an encoding
    /// prefix that is neither <c>base64</c> nor <c>aes-256-gcm</c> is refused at Parse, not guessed at.
    /// </summary>
    [Fact]
    public void LicenseFile_AnUnrecognisedEncodingPrefix_IsRefusedAtParse_BeforeTheKeySetIsConsulted()
    {
        using var signer = NewSigner();
        var pem = BuildLicensePem(signer, LicensePayload(Guid.NewGuid(), signer.Kid), alg: "rot13+ml-dsa-87");

        Assert.Throws<UnsupportedAlgorithmException>(() => LicenseFile.Parse(pem));
    }

    /// <summary>
    /// A machine file naming a key the caller DOES hold, signed by a different key, is a forgery —
    /// the machine-file mirror of the license-file case.
    /// </summary>
    [Fact]
    public void MachineFile_ForgedSignatureUnderATrustedKid_IsASignatureFailure()
    {
        using var forger = NewSigner();
        using var trusted = NewSigner();

        const string fingerprint = "fp-forged";
        var file = MachineFile.Parse(BuildMachinePem(forger, MachinePayload(Guid.NewGuid(), fingerprint, trusted.Kid)));

        var ex = Assert.Throws<SignatureVerificationException>(() => file.VerifyWithKeySet(
            SigningKeySet.FromPublicKeys(trusted.PublicKeyB64), "unused", fingerprint, ClockAtIssue));

        AssertNoKeyVerified(ex, "Machine file", held: [trusted.Kid], notMentioned: forger.Kid);
    }

    /// <summary>The failure names what the set DID hold; an empty set says so rather than printing an empty list.</summary>
    [Fact]
    public void NoKeyVerified_NamesTheHeldKeyIds_OrSaysTheSetWasEmpty()
    {
        using var signer = NewSigner();
        using var trusted = NewSigner();

        var file = LicenseFile.Parse(BuildLicensePem(signer, LicensePayload(Guid.NewGuid(), signer.Kid)));
        var ex = Assert.Throws<SignatureVerificationException>(() => file.VerifyWithKeySet(
            SigningKeySet.FromPublicKeys(trusted.PublicKeyB64), "unused", ClockAtIssue));
        AssertNoKeyVerified(ex, "License file", held: [trusted.Kid], notMentioned: signer.Kid);

        var emptyEx = Assert.Throws<SignatureVerificationException>(() => file.VerifyWithKeySet(
            SigningKeySet.Empty, "unused", ClockAtIssue));
        AssertNoKeyVerified(emptyEx, "License file", held: [], notMentioned: signer.Kid);
    }

    // ── Entry-point contract ──────────────────────────────────────────────────

    /// <summary>
    /// The single-key entry points keep their shape (a <c>ReadOnlySpan&lt;byte&gt;</c> public key,
    /// now an ML-DSA-87 SPKI) beside the key-set overloads. The machine-file ones lost only their
    /// <c>LicenseScheme</c> parameter: there is one signature algorithm, so nothing to dispatch on.
    /// </summary>
    [Fact]
    public void TheSingleKeyEntryPoints_AreUnchanged()
    {
        Assert.NotNull(typeof(LicenseFile).GetMethod(
            nameof(LicenseFile.Verify), new[] { typeof(ReadOnlySpan<byte>) }));
        Assert.NotNull(typeof(LicenseFile).GetMethod(
            nameof(LicenseFile.VerifyAndDecrypt), new[] { typeof(ReadOnlySpan<byte>), typeof(string) }));
        Assert.NotNull(typeof(LicenseFile).GetMethod(
            nameof(LicenseFile.VerifyAndDecrypt), new[] { typeof(ReadOnlySpan<byte>), typeof(string), typeof(long) }));
        Assert.NotNull(typeof(LicenseFile).GetMethod(
            nameof(LicenseFile.VerifyWithClaims), new[] { typeof(ReadOnlySpan<byte>), typeof(string), typeof(long) }));

        Assert.NotNull(typeof(MachineFile).GetMethod(
            nameof(MachineFile.Verify), new[] { typeof(ReadOnlySpan<byte>) }));
        Assert.NotNull(typeof(MachineFile).GetMethod(
            nameof(MachineFile.VerifyAndDecrypt), new[] { typeof(ReadOnlySpan<byte>), typeof(string), typeof(string) }));
        Assert.NotNull(typeof(MachineFile).GetMethod(
            nameof(MachineFile.VerifyAndDecrypt), new[] { typeof(ReadOnlySpan<byte>), typeof(string), typeof(string), typeof(long) }));
        Assert.NotNull(typeof(MachineFile).GetMethod(
            nameof(MachineFile.VerifyWithClaims), new[] { typeof(ReadOnlySpan<byte>), typeof(string), typeof(string), typeof(long) }));
    }

    /// <summary>
    /// The refactor that let both paths share one payload pipeline must not have changed what the
    /// single-key path does: same order of checks, same exception for the same input.
    /// </summary>
    [Fact]
    public void TheSingleKeyPath_StillBehavesExactlyAsBefore()
    {
        using var signer = NewSigner();
        using var other = NewSigner();

        var pem = BuildLicensePem(signer, LicensePayload(Guid.NewGuid(), signer.Kid));
        var file = LicenseFile.Parse(pem);

        Assert.True(file.Verify(signer.PublicKey));
        Assert.False(file.Verify(other.PublicKey));
        Assert.Equal("LIC-ROTATE-1", file.VerifyAndDecrypt(signer.PublicKey, "LIC-ROTATE-1", ClockAtIssue).Key);
        Assert.Throws<SignatureVerificationException>(() => file.VerifyAndDecrypt(other.PublicKey, "LIC-ROTATE-1", ClockAtIssue));

        // An old-algorithm file is refused before anything else — at Parse, so no verifier and no key
        // is ever involved. An Ed25519 alg with a perfectly good signature is UnsupportedAlgorithm,
        // not a signature failure, on every entry point.
        var old = BuildLicensePem(signer, LicensePayload(Guid.NewGuid(), signer.Kid), alg: "base64+ed25519+v2");
        Assert.Throws<UnsupportedAlgorithmException>(() => LicenseFile.Parse(old));
    }

    private static SigningKeyResource SigningKeyResourceFor(string kid, string publicKey, string status) =>
        JsonSerializer.Deserialize<SigningKeyResource>(
            $$"""
              {
                "type": "signing-keys",
                "id": "{{kid}}",
                "attributes": { "algorithm": "ml_dsa_87", "publicKey": "{{publicKey}}", "status": "{{status}}", "created": "2026-01-01T00:00:00Z" }
              }
              """,
            TamgaJsonOptions.Default)!;
}

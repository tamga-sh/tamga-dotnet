using System.Text.Json.Nodes;
using Tamga.Sdk.Checkout;
using Tamga.Sdk.Crypto;
using Tamga.Sdk.Models;
using Tamga.Sdk.Tests.Support;
using Xunit;

namespace Tamga.Sdk.Tests.Checkout;

/// <summary>
/// The server-issued licence and machine files (Fixtures/MlDsa/ml_dsa_vectors.json) through the real
/// verifiers — single key and key set — plus the wrong-context, cross-kind and "old algorithm is
/// an error" cases. The files were produced by the server's vector generator with an ML-DSA-87
/// implementation independent of this SDK, so passing them proves the wire format, not just
/// self-consistency.
/// </summary>
public class MlDsaVectorTests
{
    private const long IssuedAt = 1764460800;
    private const long Now = IssuedAt + 3600;

    private sealed class FixedTime(long unix) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.FromUnixTimeSeconds(unix);
    }

    private static JsonNode Licence(string kind) => MlDsaVectors.Main["licence_file"]![kind]!;

    private static string LicenceKey => Licence("encrypted")["license_key"]!.GetValue<string>();

    /// <summary>Rewrites the certificate's <c>alg</c> and re-wraps it; the signature stays the server's, so only the gate can refuse it.</summary>
    private static string WithAlg(string pem, string alg)
    {
        var body = pem.Replace("-----BEGIN LICENSE FILE-----", "").Replace("-----END LICENSE FILE-----", "")
            .Replace("-----BEGIN MACHINE FILE-----", "").Replace("-----END MACHINE FILE-----", "").ReplaceLineEndings("").Trim();
        var cert = JsonNode.Parse(Convert.FromBase64String(body))!.AsObject();
        cert["alg"] = alg;
        var rewrapped = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(cert.ToJsonString()));
        var marker = pem.Contains("MACHINE", StringComparison.Ordinal) ? "MACHINE" : "LICENSE";
        return $"-----BEGIN {marker} FILE-----\n{rewrapped}\n-----END {marker} FILE-----";
    }

    private const string VectorFingerprint = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

    private static void AssertTheVectorMachine(Machine machine)
    {
        Assert.Equal(Guid.Parse("01936f3e-0000-7000-8000-00000000e001"), machine.Id);
        Assert.Equal(Guid.Parse("01936f3e-0000-7000-8000-00000000b001"), machine.LicenseId);
        Assert.Equal(Guid.Parse("01936f3e-0000-7000-8000-00000000c001"), machine.PolicyId);
        Assert.Equal(VectorFingerprint, machine.Fingerprint);
        Assert.Equal("vector-host", machine.Hostname);
    }

    // ── Licence files ────────────────────────────────────────────────────────

    [Theory]
    [InlineData("plain")]
    [InlineData("encrypted")]
    public void TheServerIssuedLicenceFile_Verifies_WithTheSingleKeyPath(string kind)
    {
        var file = LicenseFile.Parse(MlDsaVectors.Certificate(Licence(kind)));

        Assert.True(file.Verify(MlDsaVectors.PublicKey));
        var license = file.VerifyAndDecrypt(MlDsaVectors.PublicKey, LicenceKey, Now);
        Assert.Equal(Guid.Parse("01936f3e-0000-7000-8000-00000000b001"), license.Id);
        Assert.Equal(Guid.Parse("01936f3e-0000-7000-8000-00000000d001"), license.ProductId);
    }

    [Theory]
    [InlineData("plain")]
    [InlineData("encrypted")]
    public void TheServerIssuedLicenceFile_Verifies_WithTheKeySetPath(string kind)
    {
        var file = LicenseFile.Parse(MlDsaVectors.Certificate(Licence(kind)));
        var keySet = SigningKeySet.FromPublicKeys(MlDsaVectors.PublicKeyB64);

        var verified = file.VerifyWithKeySet(keySet, LicenceKey, new LicenseVerifyOptions { TimeProvider = new FixedTime(Now) });
        Assert.Equal(MlDsaVectors.Kid, verified.Claims.KeyId);
    }

    [Fact]
    public void TheServerIssuedEncryptedLicenceFile_WithTheWrongLicenseKey_IsAKeyMismatch_NotAForgery()
    {
        var file = LicenseFile.Parse(MlDsaVectors.Certificate(Licence("encrypted")));

        // The signature verifies; only AES-256-GCM (HKDF over the licence key) refuses.
        Assert.True(file.Verify(MlDsaVectors.PublicKey));
        Assert.Throws<LicenseKeyMismatchException>(() => file.VerifyAndDecrypt(MlDsaVectors.PublicKey, "TAMGA-WRONG-KEY", Now));
    }

    [Fact]
    public void TheServerIssuedLicenceFile_CarriesTheVectorKid_InItsSignedPayload()
    {
        var pem = MlDsaVectors.Certificate(Licence("plain"));
        var body = pem.Replace("-----BEGIN LICENSE FILE-----", "").Replace("-----END LICENSE FILE-----", "").ReplaceLineEndings("").Trim();
        var cert = JsonNode.Parse(Convert.FromBase64String(body))!;
        var payload = JsonNode.Parse(Convert.FromBase64String(cert["enc"]!.GetValue<string>()))!;

        Assert.Equal(MlDsaVectors.Kid, payload["meta"]!["kid"]!.GetValue<string>());
        Assert.Equal("base64+ml-dsa-87", cert["alg"]!.GetValue<string>());
    }

    [Fact]
    public void TheServerIssuedLicenceFile_DoesNotVerify_UnderAnotherKey()
    {
        var file = LicenseFile.Parse(MlDsaVectors.Certificate(Licence("plain")));
        var other = Convert.FromBase64String(MlDsaVectors.OtherPublicKeyB64);

        Assert.False(file.Verify(other));
        Assert.Throws<SignatureVerificationException>(() => file.VerifyAndDecrypt(other, LicenceKey, Now));
        // None of the set's keys verifies: the signature verdict, naming the held kid, not the file's.
        var otherSet = SigningKeySet.FromPublicKeys(MlDsaVectors.OtherPublicKeyB64);
        var ex = Assert.Throws<SignatureVerificationException>(() => file.VerifyWithKeySet(
            otherSet, LicenceKey, new LicenseVerifyOptions { TimeProvider = new FixedTime(Now) }));
        SigningKeyRotationTests.AssertNoKeyVerified(ex, "License file", held: [otherSet.KeyIds.Single()], notMentioned: MlDsaVectors.Kid);
    }

    [Fact]
    public void ATamperedServerIssuedLicenceFile_DoesNotVerify()
    {
        var pem = MlDsaVectors.Certificate(Licence("plain"));
        var body = pem.Replace("-----BEGIN LICENSE FILE-----", "").Replace("-----END LICENSE FILE-----", "").ReplaceLineEndings("").Trim();
        var cert = JsonNode.Parse(Convert.FromBase64String(body))!.AsObject();
        var sig = Convert.FromBase64String(cert["sig"]!.GetValue<string>());
        sig[10] ^= 0x01;
        cert["sig"] = Convert.ToBase64String(sig);
        var tampered = $"-----BEGIN LICENSE FILE-----\n{Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(cert.ToJsonString()))}\n-----END LICENSE FILE-----";

        Assert.False(LicenseFile.Parse(tampered).Verify(MlDsaVectors.PublicKey));
    }

    [Theory]
    [InlineData("base64+ed25519+v2")]
    [InlineData("base64+ecdsa-p256+v2")]
    [InlineData("base64+rsa-sha256+v2")]
    [InlineData("base64+ecdsa-p384-sha384")]
    [InlineData("base64+ml-dsa-87+v2")]
    public void TheServerIssuedPlainLicenceFile_WithAnOldAlg_IsRefusedAtParse(string alg)
    {
        var pem = WithAlg(MlDsaVectors.Certificate(Licence("plain")), alg);

        Assert.Throws<UnsupportedAlgorithmException>(() => LicenseFile.Parse(pem));
    }

    [Fact]
    public void TheServerIssuedPlainLicenceFile_RelabelledAsEncrypted_NeverOpens()
    {
        // Same signature, same enc, but alg now says AES-256-GCM: `alg` is outside the signature, so
        // the swap passes Parse and the signature check — and must then fail on the payload, never
        // yield the plain bytes.
        var pem = WithAlg(MlDsaVectors.Certificate(Licence("plain")), "aes-256-gcm+ml-dsa-87");
        var file = LicenseFile.Parse(pem);

        Assert.True(file.Verify(MlDsaVectors.PublicKey));
        var ex = Assert.Throws<LicenseKeyMismatchException>(() => file.VerifyAndDecrypt(MlDsaVectors.PublicKey, LicenceKey, Now));
        Assert.StartsWith("License file decryption failed authentication", ex.Message, StringComparison.Ordinal);
    }

    // ── Machine files ────────────────────────────────────────────────────────

    [Fact]
    public void TheServerIssuedMachineFile_Verifies_WithTheSingleKeyPath()
    {
        var file = MachineFile.Parse(MlDsaVectors.Certificate(MlDsaVectors.Main["machine_file"]!));

        Assert.True(file.Verify(MlDsaVectors.PublicKey));
        AssertTheVectorMachine(file.VerifyAndDecrypt(MlDsaVectors.PublicKey, LicenceKey, VectorFingerprint, Now));
    }

    [Fact]
    public void TheServerIssuedMachineFile_Verifies_WithTheKeySetPath()
    {
        var file = MachineFile.Parse(MlDsaVectors.Certificate(MlDsaVectors.Main["machine_file"]!));
        var keySet = SigningKeySet.FromPublicKeys(MlDsaVectors.PublicKeyB64);

        var verified = file.VerifyWithKeySet(keySet, LicenceKey, VectorFingerprint, new MachineVerifyOptions { TimeProvider = new FixedTime(Now) });
        AssertTheVectorMachine(verified.Machine);
        Assert.Equal(MlDsaVectors.Kid, verified.Claims.KeyId);
        Assert.Equal(MlDsaVectors.Kid, verified.Key!.KeyId);
    }

    [Fact]
    public void TheServerIssuedMachineFile_DoesNotVerify_UnderAnotherKey()
    {
        var file = MachineFile.Parse(MlDsaVectors.Certificate(MlDsaVectors.Main["machine_file"]!));

        Assert.False(file.Verify(Convert.FromBase64String(MlDsaVectors.OtherPublicKeyB64)));
    }

    [Theory]
    [InlineData("base64+ed25519+v2")]
    [InlineData("base64+ecdsa-p256+v2")]
    [InlineData("base64+rsa-sha256+v2")]
    [InlineData("base64+ecdsa-p384-sha384")]
    public void TheServerIssuedMachineFile_WithAnOldAlg_IsRefusedAtParse(string alg)
    {
        var pem = WithAlg(MlDsaVectors.Certificate(MlDsaVectors.Main["machine_file"]!), alg);

        Assert.Throws<UnsupportedAlgorithmException>(() => MachineFile.Parse(pem));
    }

    // ── Key set ──────────────────────────────────────────────────────────────

    [Fact]
    public void TheVectorKey_BuildsAKeySet_AndItsKidMatchesTheServers()
    {
        var keySet = SigningKeySet.FromPublicKeys(MlDsaVectors.PublicKeyB64);

        var key = Assert.Single(keySet.Keys);
        Assert.Equal(MlDsaVectors.Kid, key.KeyId);
    }

    [Theory]
    [InlineData("AAAA")]
    [InlineData("not base64 !!")]
    public void AKeySet_RefusesAKeyThatIsNotAnMlDsa87Spki(string publicKey)
    {
        Assert.Throws<ArgumentException>(() => SigningKeySet.FromPublicKeys(publicKey));
    }

    [Fact]
    public void AKeySet_RefusesAKeyForAnotherAlgorithm()
    {
        using var p384 = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP384);
        using var rsa = System.Security.Cryptography.RSA.Create(2048);
        var rawKey = MlDsaVectors.PublicKey[22..];

        Assert.Throws<ArgumentException>(() => SigningKeySet.FromPublicKeys(Convert.ToBase64String(p384.ExportSubjectPublicKeyInfo())));
        Assert.Throws<ArgumentException>(() => SigningKeySet.FromPublicKeys(Convert.ToBase64String(rsa.ExportSubjectPublicKeyInfo())));
        Assert.Throws<ArgumentException>(() => SigningKeySet.FromPublicKeys(Convert.ToBase64String(rawKey)));
    }

    // ── Wrong context: each certificate is genuinely signed, under the wrong FIPS 204 context ──

    private static string WrongContext(string name) => MlDsaVectors.Main["wrong_context"]![name]!.GetValue<string>();

    /// <summary>
    /// A machine-file enc signed under the licence-file context, carried under the MACHINE FILE
    /// label: the machine verifier uses the machine context and refuses it. Relabelled as a licence
    /// file it would verify — which is why the label is only a gate and the context comes from the
    /// API the caller chose, and why the payload type check stays on top of it.
    /// </summary>
    [Fact]
    public void WrongContext_MachineFileSignedAsLicenceFile_IsRejected()
    {
        var file = MachineFile.Parse(WrongContext("machine_file_signed_as_licence_file"));
        var keySet = SigningKeySet.FromPublicKeys(MlDsaVectors.PublicKeyB64);

        Assert.False(file.Verify(MlDsaVectors.PublicKey));
        AssertSingleKeySignatureFailure("Machine file", () => file.VerifyAndDecrypt(MlDsaVectors.PublicKey, "unused", "unused", Now));
        var ex = Assert.Throws<SignatureVerificationException>(() =>
            file.VerifyWithKeySet(keySet, "unused", "unused", new MachineVerifyOptions { TimeProvider = new FixedTime(Now) }));
        Assert.Equal(keySet.NoKeyVerified("Machine file").Message, ex.Message);
    }

    [Fact]
    public void WrongContext_LicenceFileSignedAsMachineFile_IsRejected()
    {
        var file = LicenseFile.Parse(WrongContext("licence_file_signed_as_machine_file"));
        var keySet = SigningKeySet.FromPublicKeys(MlDsaVectors.PublicKeyB64);

        Assert.False(file.Verify(MlDsaVectors.PublicKey));
        AssertSingleKeySignatureFailure("License file", () => file.VerifyAndDecrypt(MlDsaVectors.PublicKey, LicenceKey, Now));
        var ex = Assert.Throws<SignatureVerificationException>(() =>
            file.VerifyWithKeySet(keySet, LicenceKey, new LicenseVerifyOptions { TimeProvider = new FixedTime(Now) }));
        Assert.Equal(keySet.NoKeyVerified("License file").Message, ex.Message);
    }

    [Fact]
    public void WrongContext_MachineFileSignedWithAnEmptyContext_IsRejected()
    {
        var file = MachineFile.Parse(WrongContext("machine_file_signed_with_empty_context"));

        Assert.False(file.Verify(MlDsaVectors.PublicKey));
        AssertSingleKeySignatureFailure("Machine file", () => file.VerifyAndDecrypt(MlDsaVectors.PublicKey, "unused", "unused", Now));
    }

    /// <summary>The single-key paths' signature-step error: the exact base type and its signature message.</summary>
    private static void AssertSingleKeySignatureFailure(string what, Action verify)
    {
        var ex = Assert.Throws<SignatureVerificationException>(verify);
        Assert.StartsWith($"{what} signature verification failed", ex.Message, StringComparison.Ordinal);
    }

    // ── Wrong context: offline proofs and a signed validation response ──

    public static TheoryData<string> WrongContextProofNames()
    {
        var data = new TheoryData<string>();
        foreach (var entry in MlDsaVectors.Main["wrong_context"]!["offline_proofs"]!.AsObject())
        {
            data.Add(entry.Key);
        }

        return data;
    }

    private static ProofV3Expectations ProofExpectations()
    {
        var e = MlDsaVectors.Load("offline-proof-v3.json")["expected"]!;
        return new ProofV3Expectations
        {
            AccountId = Guid.Parse(e["account_id"]!.GetValue<string>()),
            MachineId = Guid.Parse(e["machine_id"]!.GetValue<string>()),
            Fingerprint = e["fingerprint"]!.GetValue<string>(),
            LicenseId = Guid.Parse(e["license_id"]!.GetValue<string>()),
            ProductId = Guid.Parse(e["product_id"]!.GetValue<string>()),
            Dataset = JsonNode.Parse(e["dataset"]!.ToJsonString()),
        };
    }

    /// <summary>A genuine v3 proof signed under another context (or none) fails at the signature, before any claim is read.</summary>
    [Theory]
    [MemberData(nameof(WrongContextProofNames))]
    public void WrongContext_OfflineProof_IsRejectedAtTheSignature(string name)
    {
        var proof = MlDsaVectors.Main["wrong_context"]!["offline_proofs"]![name]!.GetValue<string>();
        var keySet = SigningKeySet.FromPublicKeys(MlDsaVectors.PublicKeyB64);

        var expected = keySet.NoKeyVerified("Offline proof").Message;
        Assert.Equal(expected, Assert.Throws<SignatureVerificationException>(() =>
            ProofV3Verifier.Verify(proof, keySet, ProofExpectations(), ProofMaxAge.Unlimited, new FixedTime(Now))).Message);
        Assert.Equal(expected, Assert.Throws<SignatureVerificationException>(() =>
            MachineProof.Parse(proof).Verify(keySet, ProofExpectations(), ProofMaxAge.Unlimited, new FixedTime(Now))).Message);
    }

    /// <summary>
    /// The control for the case above: the licence-context proof IS a genuine signature over the
    /// middle segment under that context, so the rejection comes from the context and nothing else.
    /// </summary>
    [Fact]
    public void WrongContext_OfflineProofSignedAsLicenceFile_IsAGenuineLicenceContextSignature()
    {
        var parts = MlDsaVectors.Main["wrong_context"]!["offline_proofs"]!["signed_as_licence_file"]!.GetValue<string>().Split('.');
        var message = System.Text.Encoding.ASCII.GetBytes(parts[1]);
        var signature = Base64UrlDecode(parts[2]);

        Assert.True(MlDsa87.Verify(MlDsaVectors.PublicKey, SigningContext.LicenseFile, message, signature));
        Assert.False(MlDsa87.Verify(MlDsaVectors.PublicKey, SigningContext.OfflineProof, message, signature));
    }

    public static TheoryData<string> WrongContextResponseNames()
    {
        var data = new TheoryData<string>();
        foreach (var c in MlDsaVectors.Main["wrong_context"]!["validation_responses"]!.AsArray())
        {
            data.Add(c!["name"]!.GetValue<string>());
        }

        return data;
    }

    private static JsonNode WrongContextResponse(string name) =>
        MlDsaVectors.Main["wrong_context"]!["validation_responses"]!.AsArray().Single(c => c!["name"]!.GetValue<string>() == name)!;

    /// <summary>
    /// A validation response whose envelope is correct in every other respect (nonce, digests,
    /// keyid, created) but signed under another context is refused at the signature step.
    /// </summary>
    [Theory]
    [MemberData(nameof(WrongContextResponseNames))]
    public void WrongContext_ValidationResponse_IsRejectedAtTheSignatureStep(string name)
    {
        var c = WrongContextResponse(name);
        Assert.Equal("signature", c["outcome"]!["failed_step"]!.GetValue<string>());
        var body = c["request"]!["body"]?.GetValue<string>();
        var nonce = c["request"]!["headers"]!["Tamga-Accept-Signature"]!.GetValue<string>().Split("nonce=\"")[1].TrimEnd('"');

        var ex = Assert.Throws<ResponseSignatureInvalidException>(() => ResponseSignatureVerifier.Verify(
            new ResponseSigningOptions(SigningKeySet.FromPublicKeys(MlDsaVectors.PublicKeyB64), Require: true),
            c["request"]!["method"]!.GetValue<string>(),
            new Uri("https://api.tamga.test" + c["request"]!["path"]!.GetValue<string>()),
            nonce,
            body is null ? null : System.Text.Encoding.UTF8.GetBytes(body),
            c["response"]!["status"]!.GetValue<int>(),
            System.Text.Encoding.UTF8.GetBytes(c["response"]!["envelope"]!.GetValue<string>())));

        Assert.Equal("RESPONSE_SIGNATURE_INVALID", ex.Code);
        Assert.Contains("signature does not verify", ex.Message, StringComparison.Ordinal);
    }

    /// <summary>The control: the vector's signature verifies over its signature base under the offline-proof context only.</summary>
    [Fact]
    public void WrongContext_ValidationResponseSignedAsOfflineProof_IsAGenuineOfflineProofContextSignature()
    {
        var c = WrongContextResponse("valid_case_signed_as_offline_proof");
        var signed = JsonNode.Parse(c["response"]!["envelope"]!.GetValue<string>())!["meta"]!["signed"]!;
        var signatureValue = signed["signature"]!.GetValue<string>();
        var signature = Convert.FromBase64String(signatureValue["sig1=:".Length..^1]);
        var message = System.Text.Encoding.UTF8.GetBytes(c["signature_base"]!.GetValue<string>());

        Assert.True(MlDsa87.Verify(MlDsaVectors.PublicKey, SigningContext.OfflineProof, message, signature));
        Assert.False(MlDsa87.Verify(MlDsaVectors.PublicKey, SigningContext.ValidationResponse, message, signature));
    }

    private static byte[] Base64UrlDecode(string value)
    {
        var padded = value.Replace('-', '+').Replace('_', '/');
        return Convert.FromBase64String(padded.PadRight(padded.Length + ((4 - (padded.Length % 4)) % 4), '='));
    }

    // ── Cross-kind: the caller's expected kind picks the context, the label must match it ──

    [Fact]
    public void AGenuineMachineFile_PassedToTheLicenceFileVerifier_IsRejected()
    {
        var machinePem = MlDsaVectors.Certificate(MlDsaVectors.Main["machine_file"]!);

        // Under its own label: the licence-file API refuses the label before any crypto.
        Assert.Throws<OfflineFileFormatException>(() => LicenseFile.Parse(machinePem));

        // Relabelled (the label is not signed): the signature was made under the machine context,
        // so the licence verifier, which always uses the licence context, refuses it.
        var relabelled = machinePem.Replace("MACHINE FILE", "LICENSE FILE", StringComparison.Ordinal);
        var file = LicenseFile.Parse(relabelled);
        Assert.False(file.Verify(MlDsaVectors.PublicKey));
        Assert.Throws<SignatureVerificationException>(() =>
            file.VerifyWithKeySet(SigningKeySet.FromPublicKeys(MlDsaVectors.PublicKeyB64), LicenceKey, new LicenseVerifyOptions { TimeProvider = new FixedTime(Now) }));
    }

    [Fact]
    public void AGenuineLicenceFile_PassedToTheMachineFileVerifier_IsRejected()
    {
        var licencePem = MlDsaVectors.Certificate(Licence("plain"));

        Assert.Throws<OfflineFileFormatException>(() => MachineFile.Parse(licencePem));

        var relabelled = licencePem.Replace("LICENSE FILE", "MACHINE FILE", StringComparison.Ordinal);
        var file = MachineFile.Parse(relabelled);
        Assert.False(file.Verify(MlDsaVectors.PublicKey));
        Assert.Throws<SignatureVerificationException>(() =>
            file.VerifyWithKeySet(SigningKeySet.FromPublicKeys(MlDsaVectors.PublicKeyB64), "unused", "unused", new MachineVerifyOptions { TimeProvider = new FixedTime(Now) }));
    }

    /// <summary>
    /// The opposite half of the rule: a wrong-context certificate under the label of the kind its
    /// signature WAS made for verifies — the context, not the label, is what the signature binds.
    /// Pinned so a regression to "label picks the context" cannot pass by refusing everything.
    /// </summary>
    [Fact]
    public void AWrongContextCertificate_VerifiesOnlyThroughTheApiOfTheKindItWasSignedAs()
    {
        var signedAsLicence = WrongContext("machine_file_signed_as_licence_file").Replace("MACHINE FILE", "LICENSE FILE", StringComparison.Ordinal);
        var signedAsMachine = WrongContext("licence_file_signed_as_machine_file").Replace("LICENSE FILE", "MACHINE FILE", StringComparison.Ordinal);

        Assert.True(LicenseFile.Parse(signedAsLicence).Verify(MlDsaVectors.PublicKey));
        Assert.True(MachineFile.Parse(signedAsMachine).Verify(MlDsaVectors.PublicKey));
    }
}

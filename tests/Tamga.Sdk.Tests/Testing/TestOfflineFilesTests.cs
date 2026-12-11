using System.Text.Json.Nodes;
using Tamga.Sdk.Checkout;
using Tamga.Sdk.Crypto;
using Tamga.Sdk.Testing;
using Xunit;

namespace Tamga.Sdk.Tests.Testing;

/// <summary>Every file the builders produce must go through the SDK's public verifiers, plain and encrypted.</summary>
public sealed class TestOfflineFilesTests : IDisposable
{
    private readonly TestSigningKey _key = TestSigningKey.Generate();

    private SigningKeySet Keys => SigningKeySet.FromPublicKeys(_key.PublicKeyBase64);

    public void Dispose() => _key.Dispose();

    [Fact]
    public void ALicenseFile_RoundTripsThroughTheVerifier()
    {
        var pem = TestOfflineFiles.LicenseFile(_key, new TestLicenseOptions { Entitlements = ["alpha", "beta"], Name = "Acme", Expiry = DateTimeOffset.UtcNow.AddDays(30) });

        var verified = LicenseFile.Parse(pem).VerifyWithKeySet(Keys, TestDefaults.LicenseKey, new LicenseVerifyOptions
        {
            ExpectedProductId = TestDefaults.ProductId,
            ExpectedPolicyIds = [TestDefaults.PolicyId],
            RequiredEntitlements = ["alpha"],
            RequireExpiry = true,
        });

        Assert.StartsWith("-----BEGIN LICENSE FILE-----\n", pem, StringComparison.Ordinal);
        Assert.EndsWith("\n-----END LICENSE FILE-----", pem, StringComparison.Ordinal);
        Assert.Equal(TestDefaults.LicenseId, verified.License.Id);
        Assert.Equal(TestDefaults.LicenseKey, verified.License.Key);
        Assert.Equal("Acme", verified.License.Name);
        Assert.False(verified.License.Suspended);
        Assert.Equal(["alpha", "beta"], verified.License.Entitlements);
        Assert.NotNull(verified.License.Expiry);
        Assert.Equal(_key.KeyId, verified.Claims.KeyId);
        Assert.Equal(_key.KeyId, verified.Key!.KeyId);
        Assert.Equal("base64+ml-dsa-87", LicenseFile.Parse(pem).Certificate.Alg);
    }

    [Fact]
    public void AnEncryptedLicenseFile_RoundTripsThroughTheVerifier_AndOnlyUnderItsLicenseKey()
    {
        var pem = TestOfflineFiles.EncryptedLicenseFile(_key, new TestLicenseOptions { LicenseKey = "SOME-OTHER-KEY" });
        var file = LicenseFile.Parse(pem);

        var license = file.VerifyAndDecrypt(Keys, "SOME-OTHER-KEY", new LicenseVerifyOptions { RequireEncrypted = true });

        Assert.Equal("aes-256-gcm+ml-dsa-87", file.Certificate.Alg);
        Assert.Equal("SOME-OTHER-KEY", license.Key);
        Assert.Throws<LicenseKeyMismatchException>(() => file.VerifyAndDecrypt(Keys, TestDefaults.LicenseKey));
    }

    [Fact]
    public void APlainMachineFile_RoundTripsThroughTheVerifier()
    {
        var pem = TestOfflineFiles.MachineFile(_key, new TestMachineOptions { Name = "build-agent" });

        var verified = MachineFile.Parse(pem).VerifyWithKeySet(Keys, TestDefaults.LicenseKey, TestDefaults.Fingerprint, new MachineVerifyOptions
        {
            ExpectedLicenseId = TestDefaults.LicenseId,
            ExpectedPolicyIds = [TestDefaults.PolicyId],
            RequireExpiry = true,
        });

        Assert.StartsWith("-----BEGIN MACHINE FILE-----\n", pem, StringComparison.Ordinal);
        Assert.Equal(TestDefaults.MachineId, verified.Machine.Id);
        Assert.Equal(TestDefaults.Fingerprint, verified.Machine.Fingerprint);
        Assert.Equal("build-agent", verified.Machine.Name);
        Assert.Equal(_key.KeyId, verified.Claims.KeyId);
    }

    [Fact]
    public void AnEncryptedMachineFile_RoundTripsThroughTheVerifier_AndOnlyForItsLicenseKeyAndFingerprint()
    {
        var pem = TestOfflineFiles.EncryptedMachineFile(_key, new TestMachineOptions { LicenseKey = "KEY-2", Fingerprint = "fp-2" });
        var file = MachineFile.Parse(pem);

        var machine = file.VerifyAndDecrypt(Keys, "KEY-2", "fp-2");

        Assert.Equal("aes-256-gcm+ml-dsa-87", file.Certificate.Alg);
        Assert.Equal("fp-2", machine.Fingerprint);
        Assert.Throws<LicenseKeyMismatchException>(() => file.VerifyAndDecrypt(Keys, "KEY-2", "another-fingerprint"));
        Assert.Throws<LicenseKeyMismatchException>(() => file.VerifyAndDecrypt(Keys, "KEY-3", "fp-2"));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ALicenseAndAMachineBuiltWithDefaults_VerifyTogether(bool encrypted)
    {
        var license = encrypted ? TestOfflineFiles.EncryptedLicenseFile(_key) : TestOfflineFiles.LicenseFile(_key);
        var machine = encrypted ? TestOfflineFiles.EncryptedMachineFile(_key) : TestOfflineFiles.MachineFile(_key);

        var verified = OfflineFiles.VerifyLicenseAndMachine(license, machine, TestDefaults.LicenseKey, TestDefaults.Fingerprint, Keys);

        Assert.Equal(verified.License.License.Id, verified.Machine.Machine.LicenseId);
    }

    [Fact]
    public void ARawJsonPayload_IsSignedAsIs()
    {
        var payload = TestOfflineFiles.LicensePayload(_key, new TestLicenseOptions { Name = "custom" });

        var plain = LicenseFile.Parse(TestOfflineFiles.LicenseFile(_key, payload)).VerifyAndDecrypt(Keys, TestDefaults.LicenseKey);
        var sealedFile = LicenseFile.Parse(TestOfflineFiles.EncryptedLicenseFile(_key, payload, TestDefaults.LicenseKey)).VerifyAndDecrypt(Keys, TestDefaults.LicenseKey);
        var machinePayload = TestOfflineFiles.MachinePayload(_key, new TestMachineOptions { Name = "raw" });
        var machine = MachineFile.Parse(TestOfflineFiles.MachineFile(_key, machinePayload)).VerifyAndDecrypt(Keys, TestDefaults.LicenseKey, TestDefaults.Fingerprint);
        var sealedMachine = MachineFile.Parse(TestOfflineFiles.EncryptedMachineFile(_key, machinePayload, TestDefaults.LicenseKey, TestDefaults.Fingerprint))
            .VerifyAndDecrypt(Keys, TestDefaults.LicenseKey, TestDefaults.Fingerprint);

        Assert.Equal("custom", plain.Name);
        Assert.Equal("custom", sealedFile.Name);
        Assert.Equal("raw", machine.Name);
        Assert.Equal("raw", sealedMachine.Name);
    }

    [Fact]
    public void TheOptions_ReachTheSignedPayload()
    {
        var issued = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);
        var licenseId = Guid.Parse("01936f3e-0000-7000-8000-0000000000aa");
        var payload = JsonNode.Parse(TestOfflineFiles.LicensePayload(_key, new TestLicenseOptions
        {
            LicenseId = licenseId,
            IssuedAt = issued,
            Ttl = TimeSpan.FromMinutes(5),
            Jti = "jti-fixed",
            KeyId = "0123456789abcdef",
            Suspended = true,
            Customize = root => root["extra"] = "yes",
        }))!;

        Assert.Equal(licenseId.ToString(), (string?)payload["data"]!["id"]);
        Assert.Equal(1_800_000_000L, (long)payload["meta"]!["iat"]!);
        Assert.Equal(1_800_000_300L, (long)payload["meta"]!["exp"]!);
        Assert.Equal("jti-fixed", (string?)payload["meta"]!["jti"]);
        Assert.Equal("0123456789abcdef", (string?)payload["meta"]!["kid"]);
        Assert.True((bool)payload["data"]!["attributes"]!["suspended"]!);
        Assert.Equal("yes", (string?)payload["extra"]);
    }

    [Fact]
    public void NeverExpires_OmitsExp_AndAnExplicitExpiresAt_WinsOverTtl()
    {
        var issued = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);

        var never = JsonNode.Parse(TestOfflineFiles.MachinePayload(_key, new TestMachineOptions { NeverExpires = true }))!;
        var explicitExp = JsonNode.Parse(TestOfflineFiles.MachinePayload(_key, new TestMachineOptions { IssuedAt = issued, ExpiresAt = issued.AddDays(1), Ttl = TimeSpan.FromSeconds(1) }))!;

        Assert.Null(never["meta"]!["exp"]);
        Assert.Equal(1_800_086_400L, (long)explicitExp["meta"]!["exp"]!);
    }

    [Fact]
    public void AnExpiredFile_IsRefusedByTheVerifier()
    {
        var pem = TestOfflineFiles.LicenseFile(_key, new TestLicenseOptions { IssuedAt = DateTimeOffset.UtcNow.AddDays(-2), Ttl = TimeSpan.FromHours(1) });

        Assert.Throws<LicenseFileExpiredException>(() => LicenseFile.Parse(pem).VerifyAndDecrypt(Keys, TestDefaults.LicenseKey));
    }

    [Fact]
    public void ASuspendedLicenseFile_IsRefusedByTheVerifier()
    {
        var pem = TestOfflineFiles.LicenseFile(_key, new TestLicenseOptions { Suspended = true });

        Assert.Throws<LicenseSuspendedException>(() => LicenseFile.Parse(pem).VerifyAndDecrypt(Keys, TestDefaults.LicenseKey));
    }

    [Fact]
    public void AFileWithoutTheRequiredEntitlement_IsRefusedByTheVerifier()
    {
        var pem = TestOfflineFiles.LicenseFile(_key, new TestLicenseOptions { Entitlements = ["alpha"] });

        Assert.Throws<EntitlementsMissingException>(() => LicenseFile.Parse(pem)
            .VerifyAndDecrypt(Keys, TestDefaults.LicenseKey, new LicenseVerifyOptions { RequiredEntitlements = ["beta"] }));
    }

    [Fact]
    public void AFileFromAnotherKey_IsRefused()
    {
        using var stranger = TestSigningKey.Generate();

        Assert.Throws<SignatureVerificationException>(() => LicenseFile.Parse(TestOfflineFiles.LicenseFile(stranger)).VerifyAndDecrypt(Keys, TestDefaults.LicenseKey));
        Assert.Throws<SignatureVerificationException>(() => MachineFile.Parse(TestOfflineFiles.MachineFile(stranger)).VerifyAndDecrypt(Keys, TestDefaults.LicenseKey, TestDefaults.Fingerprint));
    }

    [Fact]
    public void AFileWithATamperedSignedByte_IsRefused()
    {
        var pem = TestOfflineFiles.LicenseFile(_key);
        var file = LicenseFile.Parse(pem);
        var tampered = file.Certificate with { Enc = FlipFirstBase64Char(file.Certificate.Enc) };

        Assert.True(file.Verify(_key.PublicKeySpki));
        Assert.False(LicenseFileWith(tampered).Verify(_key.PublicKeySpki));
    }

    [Fact]
    public void AFileSignedUnderTheOtherFormatsContext_IsRefused()
    {
        // A machine file signed with the licence-file context, and the reverse: domain separation holds.
        var machinePayload = TestOfflineFiles.MachinePayload(_key);
        var licensePayload = TestOfflineFiles.LicensePayload(_key);

        var machineAsLicense = ResignUnder(TestOfflineFiles.MachineFile(_key, machinePayload), "MACHINE", MlDsa87.LicenseFileContext);
        var licenseAsMachine = ResignUnder(TestOfflineFiles.LicenseFile(_key, licensePayload), "LICENSE", MlDsa87.MachineFileContext);

        Assert.False(MachineFile.Parse(machineAsLicense).Verify(_key.PublicKeySpki));
        Assert.False(LicenseFile.Parse(licenseAsMachine).Verify(_key.PublicKeySpki));
        Assert.True(MachineFile.Parse(TestOfflineFiles.MachineFile(_key, machinePayload)).Verify(_key.PublicKeySpki));
    }

    [Fact]
    public void AFileSignedBeforeARotation_VerifiesThroughTheRetiredKey()
    {
        using var rotated = TestSigningKey.Generate();
        var oldLicense = TestOfflineFiles.LicenseFile(_key);
        var newLicense = TestOfflineFiles.LicenseFile(rotated);
        var oldMachine = TestOfflineFiles.EncryptedMachineFile(_key);
        var set = TestSigningKey.CreateKeySet(rotated, _key);

        var old = LicenseFile.Parse(oldLicense).VerifyWithKeySet(set, TestDefaults.LicenseKey, new LicenseVerifyOptions());
        var current = LicenseFile.Parse(newLicense).VerifyWithKeySet(set, TestDefaults.LicenseKey, new LicenseVerifyOptions());
        var machine = MachineFile.Parse(oldMachine).VerifyAndDecrypt(set, TestDefaults.LicenseKey, TestDefaults.Fingerprint);

        Assert.Equal(_key.KeyId, old.Key!.KeyId);
        Assert.Equal(rotated.KeyId, current.Key!.KeyId);
        Assert.Equal(TestDefaults.MachineId, machine.Id);
        Assert.Throws<SignatureVerificationException>(() => LicenseFile.Parse(oldLicense).VerifyAndDecrypt(SigningKeySet.FromPublicKeys(rotated.PublicKeyBase64), TestDefaults.LicenseKey));
    }

    [Fact]
    public void TheBuilders_RefuseNulls()
    {
        Assert.Throws<ArgumentNullException>(() => TestOfflineFiles.LicensePayload(null!));
        Assert.Throws<ArgumentNullException>(() => TestOfflineFiles.MachinePayload(null!));
        Assert.Throws<ArgumentNullException>(() => TestOfflineFiles.LicenseFile(null!));
        Assert.Throws<ArgumentNullException>(() => TestOfflineFiles.LicenseFile(_key, (string)null!));
        Assert.Throws<ArgumentNullException>(() => TestOfflineFiles.MachineFile(_key, (string)null!));
        Assert.Throws<ArgumentNullException>(() => TestOfflineFiles.EncryptedLicenseFile(_key, "{}", null!));
        Assert.Throws<ArgumentNullException>(() => TestOfflineFiles.EncryptedMachineFile(_key, "{}", "k", null!));
    }

    private static string FlipFirstBase64Char(string value) => (value[0] == 'A' ? 'B' : 'A') + value[1..];

    private static LicenseFile LicenseFileWith(LicenseFileCertificate certificate)
    {
        var json = System.Text.Json.JsonSerializer.Serialize(new { enc = certificate.Enc, sig = certificate.Sig, alg = certificate.Alg });
        var body = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(json));
        return LicenseFile.Parse($"-----BEGIN LICENSE FILE-----\n{body}\n-----END LICENSE FILE-----");
    }

    /// <summary>Re-signs a file's <c>enc</c> under another context string, leaving everything else as built.</summary>
    private string ResignUnder(string pem, string kind, string context)
    {
        var inner = pem.Split('\n')[1];
        var cert = JsonNode.Parse(System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(inner)))!;
        var enc = (string)cert["enc"]!;
        cert["sig"] = Convert.ToBase64String(_key.SignWithRawContext(System.Text.Encoding.UTF8.GetBytes(enc), System.Text.Encoding.ASCII.GetBytes(context)));
        return $"-----BEGIN {kind} FILE-----\n{Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(cert.ToJsonString()))}\n-----END {kind} FILE-----";
    }
}

using System.Text.Json.Nodes;
using Tamga.Sdk.Checkout;
using Tamga.Sdk.Models;
using Tamga.Sdk.Tests.Support;
using Xunit;

namespace Tamga.Sdk.Tests.Checkout;

public class VerifyOptionsTests
{
    private const long Now = OfflineFileBuilder.Iat + 100;

    private static LicenseVerifyOptions At(long now, Func<LicenseVerifyOptions, LicenseVerifyOptions>? tweak = null)
    {
        var options = new LicenseVerifyOptions { TimeProvider = new FixedClock(now) };
        return tweak is null ? options : tweak(options);
    }

    private sealed class FixedClock(long unixSeconds) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.FromUnixTimeSeconds(unixSeconds);
    }

    // ── B1: lossless models and the raw payload ──────────────────────────────

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void VerifiedLicense_ExposesEveryId_EntitlementsAndTheRawPayload(bool encrypted)
    {
        using var b = new OfflineFileBuilder();
        var payload = b.LicensePayload(a =>
        {
            a["owner_id"] = "01936f3e-0000-7000-8000-00000000f001";
            a["group_id"] = "01936f3e-0000-7000-8000-00000000f002";
            a["environment_id"] = "01936f3e-0000-7000-8000-00000000f003";
            a["max_cores"] = 8;
            a["max_memory"] = 4096;
            a["max_disk"] = 20480;
            a["max_processes"] = 3;
            a["future_signed_field"] = "kept";
        });

        var verified = LicenseFile.Parse(b.LicensePem(payload, encrypted)).VerifyWithKeySet(b.KeySet, OfflineFileBuilder.LicenseKey, At(Now));

        var l = verified.License;
        Assert.Equal(OfflineFileBuilder.ProductId, l.ProductId);
        Assert.Equal(OfflineFileBuilder.PolicyId, l.PolicyId);
        Assert.Equal(Guid.Parse("01936f3e-0000-7000-8000-00000000f001"), l.OwnerId);
        Assert.Equal(Guid.Parse("01936f3e-0000-7000-8000-00000000f002"), l.GroupId);
        Assert.Equal(Guid.Parse("01936f3e-0000-7000-8000-00000000f003"), l.EnvironmentId);
        Assert.Equal((8, 4096L, 20480L, 3), (l.MaxCores, l.MaxMemory, l.MaxDisk, l.MaxProcesses));
        Assert.Equal(new[] { "alpha", "beta" }, l.Entitlements);
        Assert.Equal("kept", verified.Raw.GetProperty("data").GetProperty("attributes").GetProperty("future_signed_field").GetString());
        Assert.Equal(b.Kid, verified.Key!.KeyId);
    }

    [Fact]
    public void VerifiedMachine_ExposesTheLicenseAndPolicyIds_AndTheRawPayload()
    {
        using var b = new OfflineFileBuilder();
        var payload = b.MachinePayload(a => a["owner_id"] = "01936f3e-0000-7000-8000-00000000f001");

        var verified = MachineFile.Parse(b.MachinePem(payload, encrypted: true)).VerifyWithKeySet(
            LicenseScheme.Ed25519Sign, b.KeySet, OfflineFileBuilder.LicenseKey, OfflineFileBuilder.Fingerprint,
            new MachineVerifyOptions { TimeProvider = new FixedClock(Now) });

        Assert.Equal(OfflineFileBuilder.LicenseId, verified.Machine.LicenseId);
        Assert.Equal(OfflineFileBuilder.PolicyId, verified.Machine.PolicyId);
        Assert.Equal(Guid.Parse("01936f3e-0000-7000-8000-00000000f001"), verified.Machine.OwnerId);
        Assert.Equal("m1", verified.Raw.GetProperty("data").GetProperty("attributes").GetProperty("name").GetString());
    }

    [Fact]
    public void AVerifiedLicenseFile_WithoutTheSignedIds_IsMalformed()
    {
        using var b = new OfflineFileBuilder();
        var payload = b.LicensePayload(a => a.Remove("product_id"));

        Assert.Throws<OfflineFileFormatException>(() =>
            LicenseFile.Parse(b.LicensePem(payload, false)).VerifyWithKeySet(b.KeySet, OfflineFileBuilder.LicenseKey, At(Now)));
    }

    // ── B3: every option, pass and fail ──────────────────────────────────────

    [Fact]
    public void ExpectedProductId_PassesOnMatch_AndFailsOnAnotherProduct()
    {
        using var b = new OfflineFileBuilder();
        var pem = b.LicensePem(b.LicensePayload(), true);

        LicenseFile.Parse(pem).VerifyWithKeySet(b.KeySet, OfflineFileBuilder.LicenseKey, At(Now, o => o with { ExpectedProductId = OfflineFileBuilder.ProductId }));

        var ex = Assert.Throws<ProductMismatchException>(() =>
            LicenseFile.Parse(pem).VerifyWithKeySet(b.KeySet, OfflineFileBuilder.LicenseKey, At(Now, o => o with { ExpectedProductId = Guid.NewGuid() })));
        Assert.Equal("PRODUCT_MISMATCH", ex.Code);
    }

    [Fact]
    public void ExpectedPolicyIds_PassesWhenTheSetHoldsThePolicy_AndFailsOtherwise()
    {
        using var b = new OfflineFileBuilder();
        var pem = b.LicensePem(b.LicensePayload(), true);

        LicenseFile.Parse(pem).VerifyWithKeySet(b.KeySet, OfflineFileBuilder.LicenseKey,
            At(Now, o => o with { ExpectedPolicyIds = [Guid.NewGuid(), OfflineFileBuilder.PolicyId] }));

        var ex = Assert.Throws<PolicyMismatchException>(() => LicenseFile.Parse(pem).VerifyWithKeySet(b.KeySet, OfflineFileBuilder.LicenseKey,
            At(Now, o => o with { ExpectedPolicyIds = [Guid.NewGuid()] })));
        Assert.Equal("POLICY_MISMATCH", ex.Code);
    }

    [Fact]
    public void RequireEncrypted_RefusesAPlainFile_AndAcceptsAnEncryptedOne()
    {
        using var b = new OfflineFileBuilder();
        var options = At(Now, o => o with { RequireEncrypted = true });

        var ex = Assert.Throws<FileEncryptionRequiredException>(() =>
            LicenseFile.Parse(b.LicensePem(b.LicensePayload(), false)).VerifyWithKeySet(b.KeySet, OfflineFileBuilder.LicenseKey, options));
        Assert.Equal("ENCRYPTION_REQUIRED", ex.Code);

        LicenseFile.Parse(b.LicensePem(b.LicensePayload(), true)).VerifyWithKeySet(b.KeySet, OfflineFileBuilder.LicenseKey, options);
    }

    [Fact]
    public void RequireExpiry_RefusesAFileWithoutExp()
    {
        using var b = new OfflineFileBuilder();
        var noExp = b.LicensePem(b.LicensePayload(meta: m => m.Remove("exp")), true);

        var ex = Assert.Throws<ExpiryRequiredException>(() => LicenseFile.Parse(noExp)
            .VerifyWithKeySet(b.KeySet, OfflineFileBuilder.LicenseKey, At(Now, o => o with { RequireExpiry = true })));
        Assert.Equal("EXPIRY_REQUIRED", ex.Code);

        // Not required: an exp-less file still verifies, as before.
        LicenseFile.Parse(noExp).VerifyWithKeySet(b.KeySet, OfflineFileBuilder.LicenseKey, At(Now));
    }

    [Fact]
    public void EnforceLicenseState_RefusesASuspendedLicense_AndCarriesTheVerifiedResult()
    {
        using var b = new OfflineFileBuilder();
        var pem = b.LicensePem(b.LicensePayload(a => a["suspended"] = true), true);

        var ex = Assert.Throws<LicenseSuspendedException>(() =>
            LicenseFile.Parse(pem).VerifyWithKeySet(b.KeySet, OfflineFileBuilder.LicenseKey, At(Now)));
        Assert.Equal(OfflineFileBuilder.LicenseId, ex.License!.Id);
        Assert.Equal(b.Kid, ex.Claims!.KeyId);
        Assert.Equal("LICENSE_SUSPENDED", ex.Error.Code);

        // Opt-out is explicit.
        LicenseFile.Parse(pem).VerifyWithKeySet(b.KeySet, OfflineFileBuilder.LicenseKey, At(Now, o => o with { EnforceLicenseState = false }));
    }

    [Fact]
    public void EnforceLicenseState_RefusesAnExpiredLicense_OnlyBeyondTheSkewTolerance()
    {
        using var b = new OfflineFileBuilder();
        var expiry = DateTimeOffset.FromUnixTimeSeconds(Now + 10).ToString("O");
        var pem = b.LicensePem(b.LicensePayload(a => a["expiry"] = expiry, m => m.Remove("exp")), true);

        LicenseFile.Parse(pem).VerifyWithKeySet(b.KeySet, OfflineFileBuilder.LicenseKey, At(Now + 10 + 60));

        var ex = Assert.Throws<LicenseExpiredException>(() =>
            LicenseFile.Parse(pem).VerifyWithKeySet(b.KeySet, OfflineFileBuilder.LicenseKey, At(Now + 10 + 61)));
        Assert.Equal(OfflineFileBuilder.LicenseId, ex.License!.Id);
        Assert.NotNull(ex.Claims);
    }

    [Fact]
    public void AFileExpiredByItsExpClaim_CarriesTheVerifiedLicense()
    {
        using var b = new OfflineFileBuilder();
        var pem = b.LicensePem(b.LicensePayload(), true);

        var ex = Assert.Throws<LicenseFileExpiredException>(() =>
            LicenseFile.Parse(pem).VerifyWithKeySet(b.KeySet, OfflineFileBuilder.LicenseKey, At(OfflineFileBuilder.Iat + 3600 + 61)));
        Assert.Equal(OfflineFileBuilder.LicenseId, ex.License!.Id);
        Assert.Equal(OfflineFileBuilder.Iat + 3600, ex.Claims!.ExpiresAt);
    }

    [Fact]
    public void RequiredEntitlements_PassWhenPresent_FailWhenMissing_AndFailClosedWhenAbsent()
    {
        using var b = new OfflineFileBuilder();
        var pem = b.LicensePem(b.LicensePayload(), true);

        LicenseFile.Parse(pem).VerifyWithKeySet(b.KeySet, OfflineFileBuilder.LicenseKey, At(Now, o => o with { RequiredEntitlements = ["alpha", "beta"] }));

        var missing = Assert.Throws<EntitlementsMissingException>(() => LicenseFile.Parse(pem)
            .VerifyWithKeySet(b.KeySet, OfflineFileBuilder.LicenseKey, At(Now, o => o with { RequiredEntitlements = ["alpha", "gamma"] })));
        Assert.Equal(new[] { "gamma" }, missing.Missing);
        Assert.Equal("ENTITLEMENTS_MISSING", missing.Code);

        // An older server signs no entitlements at all: required => fail closed.
        var legacy = b.LicensePem(b.LicensePayload(a => a.Remove("entitlements")), true);
        var unavailable = Assert.Throws<EntitlementsUnavailableException>(() => LicenseFile.Parse(legacy)
            .VerifyWithKeySet(b.KeySet, OfflineFileBuilder.LicenseKey, At(Now, o => o with { RequiredEntitlements = ["alpha"] })));
        Assert.Equal("ENTITLEMENTS_UNAVAILABLE", unavailable.Code);
        Assert.Null(LicenseFile.Parse(legacy).VerifyWithKeySet(b.KeySet, OfflineFileBuilder.LicenseKey, At(Now)).License.Entitlements);
    }

    // ── Always-on checks ─────────────────────────────────────────────────────

    [Fact]
    public void APlainLicense_WithTheWrongKey_IsALicenseKeyMismatch_OnEveryOverload()
    {
        using var b = new OfflineFileBuilder();
        var pem = b.LicensePem(b.LicensePayload(), encrypted: false);

        Assert.Throws<LicenseKeyMismatchException>(() => LicenseFile.Parse(pem).VerifyWithKeySet(b.KeySet, "someone-elses-key", At(Now)));
        Assert.Throws<LicenseKeyMismatchException>(() => LicenseFile.Parse(pem).VerifyAndDecrypt(b.PublicKey, "someone-elses-key", Now));
        Assert.Throws<LicenseKeyMismatchException>(() => LicenseFile.Parse(pem).VerifyWithKeySet(b.KeySet, "someone-elses-key", Now));
    }

    [Fact]
    public void APlainLicense_ThatCarriesNoKey_SkipsTheKeyCompare()
    {
        using var b = new OfflineFileBuilder();
        var pem = b.LicensePem(b.LicensePayload(a => a["key"] = null), false);

        LicenseFile.Parse(pem).VerifyWithKeySet(b.KeySet, "anything", At(Now));
    }

    [Fact]
    public void AnIatInTheFuture_IsFileNotYetValid_OnEveryOverload_AndOnMachineFilesToo()
    {
        using var b = new OfflineFileBuilder();
        var licPem = b.LicensePem(b.LicensePayload(), true);
        var machinePem = b.MachinePem(b.MachinePayload(), true);
        var rolledBack = OfflineFileBuilder.Iat - 61;

        var ex = Assert.Throws<FileNotYetValidException>(() => LicenseFile.Parse(licPem).VerifyWithKeySet(b.KeySet, OfflineFileBuilder.LicenseKey, rolledBack));
        Assert.Equal("FILE_NOT_YET_VALID", ex.Code);
        Assert.Throws<FileNotYetValidException>(() => LicenseFile.Parse(licPem).VerifyAndDecrypt(b.PublicKey, OfflineFileBuilder.LicenseKey, rolledBack));
        Assert.Throws<FileNotYetValidException>(() => MachineFile.Parse(machinePem).VerifyWithKeySet(
            LicenseScheme.Ed25519Sign, b.KeySet, OfflineFileBuilder.LicenseKey, OfflineFileBuilder.Fingerprint, rolledBack));

        // Inside the 60 s skew it is fine.
        LicenseFile.Parse(licPem).VerifyWithKeySet(b.KeySet, OfflineFileBuilder.LicenseKey, OfflineFileBuilder.Iat - 60);
    }

    [Fact]
    public void ThePlainWrongKeyAndRawPayload_NeverLeakThroughToString()
    {
        using var b = new OfflineFileBuilder();
        var verified = LicenseFile.Parse(b.LicensePem(b.LicensePayload(), false)).VerifyWithKeySet(b.KeySet, OfflineFileBuilder.LicenseKey, At(Now));

        Assert.DoesNotContain(OfflineFileBuilder.LicenseKey, verified.ToString());
        Assert.DoesNotContain(OfflineFileBuilder.LicenseKey, verified.License.ToString());
        Assert.Contains("***", verified.License.ToString());
    }

    // ── B4: machine files and the pair helper ────────────────────────────────

    private static MachineVerifyOptions MachineAt(long now, Func<MachineVerifyOptions, MachineVerifyOptions>? tweak = null)
    {
        var o = new MachineVerifyOptions { TimeProvider = new FixedClock(now) };
        return tweak is null ? o : tweak(o);
    }

    [Fact]
    public void APlainMachineFile_WithAnotherFingerprint_IsAFingerprintMismatch()
    {
        using var b = new OfflineFileBuilder();
        var pem = b.MachinePem(b.MachinePayload(), encrypted: false);

        var ex = Assert.Throws<FingerprintMismatchException>(() => MachineFile.Parse(pem).VerifyWithKeySet(
            LicenseScheme.Ed25519Sign, b.KeySet, OfflineFileBuilder.LicenseKey, "another-machine", MachineAt(Now)));
        Assert.Equal("FINGERPRINT_MISMATCH", ex.Code);

        Assert.Throws<FingerprintMismatchException>(() => MachineFile.Parse(pem).VerifyAndDecrypt(
            LicenseScheme.Ed25519Sign, b.PublicKey, OfflineFileBuilder.LicenseKey, "another-machine", Now));

        MachineFile.Parse(pem).VerifyWithKeySet(
            LicenseScheme.Ed25519Sign, b.KeySet, OfflineFileBuilder.LicenseKey, OfflineFileBuilder.Fingerprint, MachineAt(Now));
    }

    [Fact]
    public void APlainMachineFile_IsNotAccepted_WhenTheCallerPassesAnEmptyFingerprint()
    {
        using var b = new OfflineFileBuilder();
        var pem = b.MachinePem(b.MachinePayload(), encrypted: false);

        Assert.Throws<FingerprintMismatchException>(() => MachineFile.Parse(pem).VerifyWithKeySet(
            LicenseScheme.Ed25519Sign, b.KeySet, OfflineFileBuilder.LicenseKey, string.Empty, MachineAt(Now)));
    }

    [Fact]
    public void MachineOptions_RequireEncryptedAndExpiry_AndTheExpectedLicenseAndPolicy()
    {
        using var b = new OfflineFileBuilder();
        var plain = MachineFile.Parse(b.MachinePem(b.MachinePayload(), false));
        Assert.Throws<FileEncryptionRequiredException>(() => plain.VerifyWithKeySet(LicenseScheme.Ed25519Sign, b.KeySet,
            OfflineFileBuilder.LicenseKey, OfflineFileBuilder.Fingerprint, MachineAt(Now, o => o with { RequireEncrypted = true })));

        var noExp = MachineFile.Parse(b.MachinePem(b.MachinePayload(meta: m => m.Remove("exp")), true));
        Assert.Throws<ExpiryRequiredException>(() => noExp.VerifyWithKeySet(LicenseScheme.Ed25519Sign, b.KeySet,
            OfflineFileBuilder.LicenseKey, OfflineFileBuilder.Fingerprint, MachineAt(Now, o => o with { RequireExpiry = true })));

        var file = MachineFile.Parse(b.MachinePem(b.MachinePayload(), true));
        Assert.Throws<LicenseMismatchException>(() => file.VerifyWithKeySet(LicenseScheme.Ed25519Sign, b.KeySet,
            OfflineFileBuilder.LicenseKey, OfflineFileBuilder.Fingerprint, MachineAt(Now, o => o with { ExpectedLicenseId = Guid.NewGuid() })));
        Assert.Throws<PolicyMismatchException>(() => file.VerifyWithKeySet(LicenseScheme.Ed25519Sign, b.KeySet,
            OfflineFileBuilder.LicenseKey, OfflineFileBuilder.Fingerprint, MachineAt(Now, o => o with { ExpectedPolicyIds = [Guid.NewGuid()] })));
    }

    public static TheoryData<string> MissingMachineIds() => new() { "license_id", "policy_id" };

    /// <summary>
    /// Every verified .machine must carry the ids the server signs (license_id, policy_id since
    /// tamga-api 2026-09-06): absent is a format error at EVERY entry point, never a pass.
    /// </summary>
    [Theory]
    [MemberData(nameof(MissingMachineIds))]
    public void AMachineFileWithoutASignedId_IsMalformed_OnEveryEntryPoint(string missing)
    {
        using var b = new OfflineFileBuilder();
        var pem = b.MachinePem(b.MachinePayload(a => a.Remove(missing)), encrypted: true);
        var scheme = LicenseScheme.Ed25519Sign;
        var key = OfflineFileBuilder.LicenseKey;
        var fp = OfflineFileBuilder.Fingerprint;

        // New options-taking overloads, single key and key set.
        Assert.Throws<OfflineFileFormatException>(() => MachineFile.Parse(pem).VerifyWithClaims(scheme, b.PublicKey, key, fp, MachineAt(Now)));
        Assert.Throws<OfflineFileFormatException>(() => MachineFile.Parse(pem).VerifyAndDecrypt(scheme, b.PublicKey, key, fp, MachineAt(Now)));
        Assert.Throws<OfflineFileFormatException>(() => MachineFile.Parse(pem).VerifyWithKeySet(scheme, b.KeySet, key, fp, MachineAt(Now)));

        // The original (long nowUnixSeconds) overloads.
        Assert.Throws<OfflineFileFormatException>(() => MachineFile.Parse(pem).VerifyAndDecrypt(scheme, b.PublicKey, key, fp, Now));
        Assert.Throws<OfflineFileFormatException>(() => MachineFile.Parse(pem).VerifyWithClaims(scheme, b.PublicKey, key, fp, Now));
        Assert.Throws<OfflineFileFormatException>(() => MachineFile.Parse(pem).VerifyWithKeySet(scheme, b.KeySet, key, fp, Now));
        Assert.Throws<OfflineFileFormatException>(() => MachineFile.Parse(pem).VerifyAndDecrypt(scheme, b.KeySet, key, fp, Now));

        // The clock-less overloads.
        Assert.Throws<OfflineFileFormatException>(() => MachineFile.Parse(pem).VerifyAndDecrypt(scheme, b.PublicKey, key, fp));
        Assert.Throws<OfflineFileFormatException>(() => MachineFile.Parse(pem).VerifyAndDecrypt(scheme, b.KeySet, key, fp));
    }

    [Fact]
    public void ALegacyFileWithoutIds_StillFailsAnExpectation_NotWithANullReference()
    {
        // The internal legacy seam lets a file without ids through the SHAPE stage; an expectation
        // about the missing id must then fail with the typed mismatch, never an NRE.
        using var b = new OfflineFileBuilder();
        var pem = b.MachinePem(b.MachinePayload(a => { a.Remove("license_id"); a.Remove("policy_id"); }), encrypted: true);
        var legacy = new MachineVerifyOptions { TimeProvider = new FixedClock(Now), AllowLegacyFilesWithoutIds = true };

        Assert.Throws<PolicyMismatchException>(() => MachineFile.Parse(pem).VerifyWithKeySet(
            LicenseScheme.Ed25519Sign, b.KeySet, OfflineFileBuilder.LicenseKey, OfflineFileBuilder.Fingerprint,
            legacy with { ExpectedPolicyIds = [OfflineFileBuilder.PolicyId] }));
        Assert.Throws<LicenseMismatchException>(() => MachineFile.Parse(pem).VerifyWithKeySet(
            LicenseScheme.Ed25519Sign, b.KeySet, OfflineFileBuilder.LicenseKey, OfflineFileBuilder.Fingerprint,
            legacy with { ExpectedLicenseId = OfflineFileBuilder.LicenseId }));
        Assert.Null(MachineFile.Parse(pem).VerifyWithKeySet(
            LicenseScheme.Ed25519Sign, b.KeySet, OfflineFileBuilder.LicenseKey, OfflineFileBuilder.Fingerprint, legacy).Machine.LicenseId);
    }

    [Theory]
    [MemberData(nameof(MissingMachineIds))]
    public void AMachineFileWithoutASignedId_IsMalformed_InThePairHelper(string missing)
    {
        using var b = new OfflineFileBuilder();

        var ex = Assert.Throws<OfflineFileFormatException>(() => OfflineFiles.VerifyLicenseAndMachine(
            b.LicensePem(b.LicensePayload(), true),
            b.MachinePem(b.MachinePayload(a => a.Remove(missing)), true),
            OfflineFileBuilder.LicenseKey, OfflineFileBuilder.Fingerprint, b.KeySet, Strict(Now)));
        Assert.Contains(missing, ex.Message);
    }

    [Fact]
    public void AMachineFileWithBothIds_AndTheOptionalOnesAbsent_Verifies()
    {
        using var b = new OfflineFileBuilder();
        var pem = b.MachinePem(b.MachinePayload(), encrypted: true);

        var machine = MachineFile.Parse(pem).VerifyWithKeySet(
            LicenseScheme.Ed25519Sign, b.KeySet, OfflineFileBuilder.LicenseKey, OfflineFileBuilder.Fingerprint, MachineAt(Now)).Machine;

        Assert.Equal(OfflineFileBuilder.LicenseId, machine.LicenseId);
        Assert.Equal(OfflineFileBuilder.PolicyId, machine.PolicyId);
        Assert.Null(machine.OwnerId);
    }

    private static LicenseVerifyOptions Strict(long now) => At(now, o => o with
    {
        ExpectedProductId = OfflineFileBuilder.ProductId,
        RequireEncrypted = true,
        RequireExpiry = true,
    });

    [Fact]
    public void VerifyLicenseAndMachine_ReturnsBothVerifiedFiles_ForAMatchedPair()
    {
        using var b = new OfflineFileBuilder();

        var pair = OfflineFiles.VerifyLicenseAndMachine(
            b.LicensePem(b.LicensePayload(), true), b.MachinePem(b.MachinePayload(), true),
            OfflineFileBuilder.LicenseKey, OfflineFileBuilder.Fingerprint, b.KeySet, Strict(Now));

        Assert.Equal(OfflineFileBuilder.LicenseId, pair.License.License.Id);
        Assert.Equal(OfflineFileBuilder.MachineId, pair.Machine.Machine.Id);
    }

    [Fact]
    public void VerifyLicenseAndMachine_RejectsAMachineOfAnotherLicense_AndAnotherPolicy()
    {
        using var b = new OfflineFileBuilder();
        var lic = b.LicensePem(b.LicensePayload(), true);

        var otherLicense = b.MachinePem(b.MachinePayload(a => a["license_id"] = Guid.NewGuid().ToString()), true);
        var ex = Assert.Throws<LicenseMismatchException>(() => OfflineFiles.VerifyLicenseAndMachine(
            lic, otherLicense, OfflineFileBuilder.LicenseKey, OfflineFileBuilder.Fingerprint, b.KeySet, Strict(Now)));
        Assert.Equal("LICENSE_MISMATCH", ex.Code);

        var otherPolicy = b.MachinePem(b.MachinePayload(a => a["policy_id"] = Guid.NewGuid().ToString()), true);
        Assert.Throws<PolicyMismatchException>(() => OfflineFiles.VerifyLicenseAndMachine(
            lic, otherPolicy, OfflineFileBuilder.LicenseKey, OfflineFileBuilder.Fingerprint, b.KeySet, Strict(Now)));
    }

    [Fact]
    public void VerifyLicenseAndMachine_AppliesTheLicenseOptions_AndRefusesAPlainMachineWhenEncryptionIsRequired()
    {
        using var b = new OfflineFileBuilder();
        var lic = b.LicensePem(b.LicensePayload(), true);

        Assert.Throws<ProductMismatchException>(() => OfflineFiles.VerifyLicenseAndMachine(
            lic, b.MachinePem(b.MachinePayload(), true), OfflineFileBuilder.LicenseKey, OfflineFileBuilder.Fingerprint, b.KeySet,
            At(Now, o => o with { ExpectedProductId = Guid.NewGuid() })));

        Assert.Throws<FileEncryptionRequiredException>(() => OfflineFiles.VerifyLicenseAndMachine(
            lic, b.MachinePem(b.MachinePayload(), false), OfflineFileBuilder.LicenseKey, OfflineFileBuilder.Fingerprint, b.KeySet, Strict(Now)));
    }

    [Fact]
    public void VerifyLicenseAndMachine_RejectsAnEncryptedMachineFileWhoseSignedFingerprintDiffers()
    {
        using var b = new OfflineFileBuilder();

        // Decrypts (the key derives from the caller's fingerprint) but names another machine inside.
        Assert.Throws<FingerprintMismatchException>(() => OfflineFiles.VerifyLicenseAndMachine(
            b.LicensePem(b.LicensePayload(), true),
            b.MachinePem(b.MachinePayload(a => a["fingerprint"] = "some-other-machine"), true),
            OfflineFileBuilder.LicenseKey, OfflineFileBuilder.Fingerprint, b.KeySet, Strict(Now)));
    }

    [Fact]
    public void VerifyLicenseAndMachine_RejectsAnotherFingerprint()
    {
        using var b = new OfflineFileBuilder();

        Assert.ThrowsAny<Exception>(() => OfflineFiles.VerifyLicenseAndMachine(
            b.LicensePem(b.LicensePayload(), true), b.MachinePem(b.MachinePayload(), true),
            OfflineFileBuilder.LicenseKey, "not-this-machine", b.KeySet, Strict(Now)));
    }

    // ── Convenience overloads, deconstruction and printing ───────────────────

    [Fact]
    public void TheLicenseOnlyOverloads_ReturnTheLicense_OnSingleKeyAndKeySetPaths()
    {
        using var b = new OfflineFileBuilder();
        var file = LicenseFile.Parse(b.LicensePem(b.LicensePayload(), true));
        var options = At(Now);

        Assert.Equal(OfflineFileBuilder.LicenseId, file.VerifyAndDecrypt(b.PublicKey, OfflineFileBuilder.LicenseKey, options).Id);
        Assert.Equal(OfflineFileBuilder.LicenseId, file.VerifyAndDecrypt(b.KeySet, OfflineFileBuilder.LicenseKey, options).Id);
        Assert.Equal(OfflineFileBuilder.LicenseId, file.VerifyWithClaims(b.PublicKey, OfflineFileBuilder.LicenseKey, options).License.Id);
    }

    [Fact]
    public void TheMachineOverloads_ReturnTheMachine_AndVerifiedRecordsDeconstructAndRedactTheirRawPayload()
    {
        using var b = new OfflineFileBuilder();
        var file = MachineFile.Parse(b.MachinePem(b.MachinePayload(), true));
        var options = MachineAt(Now);

        var machine = file.VerifyAndDecrypt(LicenseScheme.Ed25519Sign, b.PublicKey, OfflineFileBuilder.LicenseKey, OfflineFileBuilder.Fingerprint, options);
        var verified = file.VerifyWithClaims(LicenseScheme.Ed25519Sign, b.PublicKey, OfflineFileBuilder.LicenseKey, OfflineFileBuilder.Fingerprint, options);
        var (deconstructedMachine, claims) = verified;
        var (license, licenseClaims) = LicenseFile.Parse(b.LicensePem(b.LicensePayload(), true)).VerifyWithClaims(b.PublicKey, OfflineFileBuilder.LicenseKey, At(Now));

        Assert.Equal(OfflineFileBuilder.MachineId, machine.Id);
        Assert.Equal(machine.Id, deconstructedMachine.Id);
        Assert.Equal(b.Kid, claims.KeyId);
        Assert.Equal(OfflineFileBuilder.LicenseId, license.Id);
        Assert.Equal(b.Kid, licenseClaims.KeyId);
        Assert.DoesNotContain("m1", verified.ToString());
        Assert.Contains("***", verified.ToString());
    }

    [Fact]
    public void TheVerificationErrors_ExposeWhatTheyFound()
    {
        var product = new ProductMismatchException(Guid.NewGuid(), Guid.Empty);
        var policy = new PolicyMismatchException(Guid.NewGuid(), "no");
        var notYet = new FileNotYetValidException(42);
        var tooOld = new ProofTooOldException(1, 2);

        Assert.NotEqual(product.Expected, product.Actual);
        Assert.NotNull(policy.Actual);
        Assert.Equal(42, notYet.IssuedAt);
        Assert.Contains("older", tooOld.Message);
        Assert.Equal("ENCRYPTION_REQUIRED", new FileEncryptionRequiredException("License file").Code);
        Assert.Equal("ENCRYPTION_REQUIRED", new EncryptionRequiredException(new TamgaApiError { Code = "ENCRYPTION_REQUIRED" }).Error.Code);
        Assert.Null(new ActivationRejectedException(ValidationCode.Expired, "d", Guid.NewGuid(), null).RollbackException);
    }

    // ── B3 order: product/policy before exp/iat/state ────────────────────────

    [Fact]
    public void AnExpiredOrSuspendedFileOfAnotherProduct_IsAProductMismatch_NotAStateError()
    {
        using var b = new OfflineFileBuilder();
        var wrongProduct = At(Now + 100_000, o => o with { ExpectedProductId = Guid.NewGuid() });

        // exp (iat + 3600) has long passed at this clock; the product is checked first.
        Assert.Throws<ProductMismatchException>(() => LicenseFile.Parse(b.LicensePem(b.LicensePayload(), true))
            .VerifyWithKeySet(b.KeySet, OfflineFileBuilder.LicenseKey, wrongProduct));

        var suspended = b.LicensePem(b.LicensePayload(a => a["suspended"] = true), true);
        Assert.Throws<ProductMismatchException>(() => LicenseFile.Parse(suspended)
            .VerifyWithKeySet(b.KeySet, OfflineFileBuilder.LicenseKey, At(Now, o => o with { ExpectedProductId = Guid.NewGuid() })));
        Assert.Throws<PolicyMismatchException>(() => LicenseFile.Parse(suspended)
            .VerifyWithKeySet(b.KeySet, OfflineFileBuilder.LicenseKey, At(Now, o => o with { ExpectedPolicyIds = [Guid.NewGuid()] })));

        // The same files with the right product DO reach the state errors that carry the license.
        Assert.Throws<LicenseSuspendedException>(() => LicenseFile.Parse(suspended)
            .VerifyWithKeySet(b.KeySet, OfflineFileBuilder.LicenseKey, At(Now, o => o with { ExpectedProductId = OfflineFileBuilder.ProductId })));
        Assert.Throws<LicenseFileExpiredException>(() => LicenseFile.Parse(b.LicensePem(b.LicensePayload(), true))
            .VerifyWithKeySet(b.KeySet, OfflineFileBuilder.LicenseKey, At(Now + 100_000, o => o with { ExpectedProductId = OfflineFileBuilder.ProductId })));
    }

    [Fact]
    public void ARequiredEntitlement_MatchesExactlyAndCaseSensitively()
    {
        using var b = new OfflineFileBuilder();
        var pem = b.LicensePem(b.LicensePayload(a => a["entitlements"] = new JsonArray("pro")), true);

        Assert.Throws<EntitlementsMissingException>(() => LicenseFile.Parse(pem).VerifyWithKeySet(
            b.KeySet, OfflineFileBuilder.LicenseKey, At(Now, o => o with { RequiredEntitlements = ["Pro"] })));
        Assert.Throws<EntitlementsMissingException>(() => LicenseFile.Parse(pem).VerifyWithKeySet(
            b.KeySet, OfflineFileBuilder.LicenseKey, At(Now, o => o with { RequiredEntitlements = ["pro "] })));
        LicenseFile.Parse(pem).VerifyWithKeySet(
            b.KeySet, OfflineFileBuilder.LicenseKey, At(Now, o => o with { RequiredEntitlements = ["pro"] }));
    }
}

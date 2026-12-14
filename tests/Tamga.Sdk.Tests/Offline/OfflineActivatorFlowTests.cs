using System.Security.Cryptography;
using System.Text;
using Tamga.Sdk.Checkout;
using Tamga.Sdk.Offline;
using Tamga.Sdk.Testing;
using Tamga.Sdk.Tests.Support;
using Xunit;

namespace Tamga.Sdk.Tests.Offline;

/// <summary>Request, import, renewal and the refusals of the import order, with bundles signed by the test signer.</summary>
public sealed class OfflineActivatorFlowTests
{
    private static OfflineHarness NewHarness() => new();

    [Fact]
    public void AnActivationRunsRequestImportVerify()
    {
        var h = NewHarness();
        Assert.Equal(OfflineStatusState.None, h.Activator.Status().State);

        var request = h.Activator.CreateRequest(OfflineRequestKind.Activate, new OfflineMachineInfo { Name = "pc", Cores = 8 });
        Assert.Equal(OfflineStatusState.Pending, h.Activator.Status().State);
        Assert.Equal(OfflineRequestKind.Activate, h.Activator.Status().PendingKind);
        var imported = h.Activator.ImportBundle(h.Answer(request));
        var verified = h.Activator.VerifyInstalled();

        Assert.Equal(OfflineStatusState.Installed, h.Activator.Status().State);
        Assert.Null(h.Activator.Status().PendingKind);
        Assert.Equal(TestDefaults.LicenseId, imported.License.License.Id);
        Assert.Equal(TestDefaults.MachineId, imported.Machine.Machine.Id);
        Assert.Equal(OfflineRequestKind.Activate, imported.Bundle.Kind);
        Assert.Equal(imported.Bundle, verified.Bundle);
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(OfflineHarness.Start + 3600), h.Activator.Status().ExpiresAt);
    }

    [Fact]
    public void ARequestCarriesItsFileNameBytesAndUrl()
    {
        var h = new OfflineHarness(configure: c => new OfflineConfig
        {
            AccountId = c.AccountId,
            ProductId = c.ProductId,
            LicenseKey = c.LicenseKey,
            Fingerprint = c.Fingerprint,
            TrustedKeys = c.TrustedKeys,
            State = c.State,
            TimeProvider = c.TimeProvider,
            PageBaseUrl = "https://console.example.com/",
        });

        var request = h.Activator.CreateRequest(OfflineRequestKind.Activate);

        var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(OfflineHarness.Fingerprint))).ToLowerInvariant()[..8];
        Assert.Equal($"tamga-activate-{hash}.req", request.FileName);
        Assert.Equal(Encoding.ASCII.GetBytes(request.Text + "\n"), request.FileBytes);
        Assert.Equal($"https://console.example.com/{TestDefaults.AccountId:D}/activate#r={request.Text}", request.Url);
        Assert.StartsWith("tor1.", request.Text, StringComparison.Ordinal);
        Assert.True(request.Text.Length <= 1536);
    }

    [Fact]
    public void WithoutAPageBaseUrlThereIsNoUrl() =>
        Assert.Null(NewHarness().Activator.CreateRequest(OfflineRequestKind.Activate).Url);

    [Fact]
    public void ARequestIsIdempotentPerKindUntilDiscarded()
    {
        var h = NewHarness();

        var first = h.Activator.CreateRequest(OfflineRequestKind.Activate, new OfflineMachineInfo { Name = "one" });
        var again = h.Activator.CreateRequest(OfflineRequestKind.Activate, new OfflineMachineInfo { Name = "two" });
        var shown = h.Activator.PendingRequest();
        h.Activator.DiscardPending();
        var fresh = h.Activator.CreateRequest(OfflineRequestKind.Activate);

        Assert.Equal(first.Text, again.Text);
        Assert.Equal(first.Text, shown.Text);
        Assert.NotEqual(first.Text, fresh.Text);
    }

    [Fact]
    public void ARequestSurvivesARestart()
    {
        var h = NewHarness();
        var request = h.Activator.CreateRequest(OfflineRequestKind.Activate);

        var restarted = new OfflineActivator(h.Config);

        Assert.Equal(request.Text, restarted.PendingRequest().Text);
        restarted.ImportBundle(h.Answer(request));
        Assert.Equal(OfflineStatusState.Installed, restarted.Status().State);
    }

    [Fact]
    public void PendingRequestWithNothingPendingIsRefused()
    {
        var h = NewHarness();

        Assert.Equal("OFFLINE_NO_PENDING_REQUEST", Assert.Throws<OfflineNoPendingRequestException>(() => h.Activator.PendingRequest()).Code);
        h.Activator.DiscardPending();
        Assert.Equal(0, h.Backend.Stores);
    }

    [Fact]
    public void DeactivateIsNotMadeByCreateRequest()
    {
        var h = NewHarness();

        Assert.Throws<OfflineConfigurationException>(() => h.Activator.CreateRequest(OfflineRequestKind.Deactivate));
        Assert.Throws<OfflineConfigurationException>(() => h.Activator.CreateRequest((OfflineRequestKind)42));
    }

    [Fact]
    public void ABadMachineInfoIsAConfigurationError()
    {
        var h = NewHarness();

        Assert.Throws<OfflineConfigurationException>(() => h.Activator.CreateRequest(OfflineRequestKind.Activate, new OfflineMachineInfo { Cores = -1 }));
        Assert.Equal(OfflineStatusState.None, h.Activator.Status().State);
    }

    [Fact]
    public void AnOversizeRequestIsRefusedAndNotRemembered()
    {
        var h = NewHarness();
        var huge = new OfflineMachineInfo { Name = new string('n', 255), Hostname = new string('h', 255), Platform = new string('p', 255) };

        var ex = Assert.Throws<OfflineRequestTooLargeException>(() => h.Activator.CreateRequest(OfflineRequestKind.Activate, huge));

        Assert.Equal("OFFLINE_REQUEST_TOO_LARGE", ex.Code);
        Assert.Equal(OfflineStatusState.None, h.Activator.Status().State);
    }

    [Fact]
    public void ABundleCanBeImportedOnlyOnce()
    {
        var h = NewHarness();
        var bundle = h.Activate();
        h.Activator.CreateRequest(OfflineRequestKind.Renew);

        Assert.Throws<OfflineNonceMismatchException>(() => h.Activator.ImportBundle(bundle));
        h.Activator.DiscardPending();
        Assert.Throws<OfflineNoPendingRequestException>(() => h.Activator.ImportBundle(bundle));
    }

    [Fact]
    public void ReplayingAnImportedActivationHasNoPendingRequest()
    {
        var h = NewHarness();
        var bundle = h.Activate();

        Assert.Equal("OFFLINE_NO_PENDING_REQUEST", Assert.Throws<OfflineNoPendingRequestException>(() => h.Activator.ImportBundle(bundle)).Code);
        Assert.Equal(OfflineStatusState.Installed, h.Activator.Status().State);
    }

    [Fact]
    public void ABundleForAnotherRequestIsANonceMismatch()
    {
        var h = NewHarness();
        var request = h.Activator.CreateRequest(OfflineRequestKind.Activate);
        var other = new OfflineHarness();
        var foreign = other.Answer(other.Activator.CreateRequest(OfflineRequestKind.Activate));

        Assert.Equal("OFFLINE_NONCE_MISMATCH", Assert.Throws<OfflineNonceMismatchException>(() => h.Activator.ImportBundle(foreign)).Code);
        Assert.Equal(OfflineStatusState.Pending, h.Activator.Status().State);
        h.Activator.ImportBundle(h.Answer(request));
    }

    [Theory]
    [InlineData("nonce")]
    [InlineData("digest")]
    [InlineData("kind")]
    public void EachBindingToThePendingRequestIsChecked(string field)
    {
        var h = NewHarness();
        var request = h.Activator.CreateRequest(OfflineRequestKind.Activate);
        var options = field switch
        {
            "nonce" => new TestOfflineBundleOptions { RequestNonce = OfflineBase64Url.Encode(new byte[32]) },
            "digest" => new TestOfflineBundleOptions { RequestDigest = new string('0', 64) },
            _ => new TestOfflineBundleOptions { Kind = "renew" },
        };

        Assert.Throws<OfflineNonceMismatchException>(() => h.Activator.ImportBundle(h.Answer(request, options)));
    }

    [Fact]
    public void ABundleIssuedLongBeforeItsRequestIsRefused()
    {
        var h = NewHarness();
        var request = h.Activator.CreateRequest(OfflineRequestKind.Activate);

        var tooOld = h.Answer(request, new TestOfflineBundleOptions { IssuedAt = DateTimeOffset.FromUnixTimeSeconds(OfflineHarness.Start - 301) });
        var justInside = h.Answer(request, new TestOfflineBundleOptions { IssuedAt = DateTimeOffset.FromUnixTimeSeconds(OfflineHarness.Start - 300) });

        Assert.Throws<OfflineNonceMismatchException>(() => h.Activator.ImportBundle(tooOld));
        h.Activator.ImportBundle(justInside);
    }

    [Fact]
    public void APendingRequestExpiresAfterThirtyDays()
    {
        var h = NewHarness();
        var request = h.Activator.CreateRequest(OfflineRequestKind.Activate);
        var bundle = h.Answer(request, new TestOfflineBundleOptions { Ttl = TimeSpan.FromDays(90) });
        h.Clock.Unix += 30L * 24 * 3600 + 1;

        Assert.Throws<OfflineNoPendingRequestException>(() => h.Activator.ImportBundle(bundle));
        Assert.Throws<OfflineNoPendingRequestException>(() => h.Activator.PendingRequest());
        Assert.Equal(OfflineStatusState.None, h.Activator.Status().State);
        Assert.NotEqual(request.Text, h.Activator.CreateRequest(OfflineRequestKind.Activate).Text);
    }

    [Fact]
    public void ABundleForAnotherMachineIsAFingerprintMismatch()
    {
        var h = NewHarness();
        var request = h.Activator.CreateRequest(OfflineRequestKind.Activate);
        var other = new OfflineHarness(fingerprint: "another-fingerprint");
        var bundle = other.Answer(other.Activator.CreateRequest(OfflineRequestKind.Activate));

        Assert.Throws<FingerprintMismatchException>(() => h.Activator.ImportBundle(bundle));
        Assert.Equal(request.Text, h.Activator.PendingRequest().Text);
    }

    [Fact]
    public void ABundleForAnotherAccountIsInvalid()
    {
        var h = NewHarness();
        var request = h.Activator.CreateRequest(OfflineRequestKind.Activate);
        var bundle = h.Answer(request, new TestOfflineBundleOptions { Customize = r => r["data"]!["attributes"]!["account_id"] = "01936f3e-0000-7000-8000-00000000a999" });

        var ex = Assert.Throws<OfflineBundleInvalidException>(() => h.Activator.ImportBundle(bundle));

        Assert.Equal("OFFLINE_BUNDLE_INVALID", ex.Code);
    }

    [Fact]
    public void ABundleForAnotherProductIsInvalidAfterItsSignature()
    {
        var h = NewHarness();
        var request = h.Activator.CreateRequest(OfflineRequestKind.Activate);
        var bundle = h.Answer(request, new TestOfflineBundleOptions { Customize = r => r["data"]!["attributes"]!["product_id"] = "01936f3e-0000-7000-8000-00000000d999" });

        var ex = Assert.Throws<OfflineBundleInvalidException>(() => h.Activator.ImportBundle(bundle));

        Assert.Equal("OFFLINE_BUNDLE_INVALID", ex.Code);
        Assert.NotEqual(new OfflineBundleInvalidException().Message, ex.Message);
        Assert.Equal(OfflineStatusState.Pending, h.Activator.Status().State);
    }

    [Fact]
    public void ABundleForAnotherAccountIsInvalidAfterItsSignature()
    {
        var h = NewHarness();
        var request = h.Activator.CreateRequest(OfflineRequestKind.Activate);
        var bundle = h.Answer(request, new TestOfflineBundleOptions { Customize = r => r["data"]!["attributes"]!["account_id"] = "01936f3e-0000-7000-8000-00000000d998" });

        var ex = Assert.Throws<OfflineBundleInvalidException>(() => h.Activator.ImportBundle(bundle));

        Assert.Equal("OFFLINE_BUNDLE_INVALID", ex.Code);
    }

    [Theory]
    [InlineData("deactivate")]
    [InlineData("")]
    [InlineData("Activate")]
    public void ABundleOfAnUnknownKindIsInvalidAfterItsSignature(string kind)
    {
        var h = NewHarness();
        var request = h.Activator.CreateRequest(OfflineRequestKind.Activate);
        var bundle = h.Answer(request, new TestOfflineBundleOptions { Customize = r => r["data"]!["attributes"]!["kind"] = kind });

        var ex = Assert.Throws<OfflineBundleInvalidException>(() => h.Activator.ImportBundle(bundle));

        Assert.Equal("OFFLINE_BUNDLE_INVALID", ex.Code);
    }

    [Fact]
    public void AConfiguredLicenseIdIsEnforced()
    {
        var other = Guid.Parse("01936f3e-0000-7000-8000-00000000b999");
        var h = new OfflineHarness(configure: c => new OfflineConfig
        {
            AccountId = c.AccountId,
            ProductId = c.ProductId,
            LicenseKey = c.LicenseKey,
            Fingerprint = c.Fingerprint,
            TrustedKeys = c.TrustedKeys,
            State = c.State,
            TimeProvider = c.TimeProvider,
            LicenseId = other,
        });
        var request = h.Activator.CreateRequest(OfflineRequestKind.Activate);

        var ex = Assert.Throws<LicenseMismatchException>(() => h.Activator.ImportBundle(h.Answer(request)));

        Assert.Equal("LICENSE_MISMATCH", ex.Code);
        var accepted = h.Answer(request, new TestOfflineBundleOptions { LicenseId = other });
        Assert.Equal(other, h.Activator.ImportBundle(accepted).Bundle.LicenseId);
    }

    [Fact]
    public void AConfiguredLicenseIdAppearsInTheRequest()
    {
        var id = Guid.Parse("01936f3e-0000-7000-8000-00000000b777");
        var h = new OfflineHarness(configure: c => new OfflineConfig
        {
            AccountId = c.AccountId,
            ProductId = c.ProductId,
            LicenseKey = c.LicenseKey,
            Fingerprint = c.Fingerprint,
            TrustedKeys = c.TrustedKeys,
            State = c.State,
            TimeProvider = c.TimeProvider,
            LicenseId = id,
        });

        var request = h.Activator.CreateRequest(OfflineRequestKind.Activate);

        Assert.Contains(id.ToString("D"), RequestJson(request), StringComparison.Ordinal);
    }

    [Fact]
    public void AnUnexpectedPolicyIsRefused()
    {
        var h = new OfflineHarness(configure: c => new OfflineConfig
        {
            AccountId = c.AccountId,
            ProductId = c.ProductId,
            LicenseKey = c.LicenseKey,
            Fingerprint = c.Fingerprint,
            TrustedKeys = c.TrustedKeys,
            State = c.State,
            TimeProvider = c.TimeProvider,
            PolicyIds = [Guid.NewGuid()],
        });
        var request = h.Activator.CreateRequest(OfflineRequestKind.Activate);

        Assert.Throws<PolicyMismatchException>(() => h.Activator.ImportBundle(h.Answer(request)));
        Assert.Equal(OfflineStatusState.Pending, h.Activator.Status().State);
    }

    [Fact]
    public void ABundleSignedByARetiredKeyIsNotImported()
    {
        var key = TestSigningKey.FromSeed(new byte[32].Select((_, i) => (byte)(i + 9)).ToArray());
        var h = new OfflineHarness(key: key, keys: new SigningKeySet([key.ToSigningKey(retired: true)]));
        var request = h.Activator.CreateRequest(OfflineRequestKind.Activate);

        var ex = Assert.Throws<OfflineBundleInvalidException>(() => h.Activator.ImportBundle(h.Answer(request)));

        Assert.Equal(new OfflineBundleInvalidException().Message, ex.Message);
    }

    [Fact]
    public void ABundleSignedByAnUnknownKeyIsOpaquelyInvalid()
    {
        var h = NewHarness();
        var request = h.Activator.CreateRequest(OfflineRequestKind.Activate);
        var stranger = TestSigningKey.Generate();

        var ex = Assert.Throws<OfflineBundleInvalidException>(() => h.Activator.ImportBundle(TestOfflineBundles.Bundle(stranger, request.Text)));

        Assert.Equal(new OfflineBundleInvalidException().Message, ex.Message);
    }

    [Fact]
    public void AnImportChecksTheEnvelopeBeforeItTouchesTheState()
    {
        var h = NewHarness();
        h.Backend.Inner.Store([1, 2, 3]);

        Assert.Throws<OfflineBundleInvalidException>(() => h.Activator.ImportBundle("not a bundle"));
    }

    [Fact]
    public void FilesSignedByAnotherKeyAreRefusedAfterTheEnvelope()
    {
        var h = NewHarness();
        var request = h.Activator.CreateRequest(OfflineRequestKind.Activate);
        var bundle = h.Answer(request, new TestOfflineBundleOptions { FilesKey = TestSigningKey.Generate() });

        Assert.ThrowsAny<Exception>(() => h.Activator.ImportBundle(bundle));
        Assert.Equal(OfflineStatusState.Pending, h.Activator.Status().State);
    }

    [Fact]
    public void PlainFilesAreRefused()
    {
        var h = NewHarness();
        var request = h.Activator.CreateRequest(OfflineRequestKind.Activate);
        var plain = TestOfflineFiles.LicenseFile(h.Key, new TestLicenseOptions { IssuedAt = DateTimeOffset.FromUnixTimeSeconds(OfflineHarness.Start) });
        var bundle = h.Answer(request, new TestOfflineBundleOptions { LicenseFile = plain });

        Assert.Throws<FileEncryptionRequiredException>(() => h.Activator.ImportBundle(bundle));
    }

    [Theory]
    [InlineData("license")]
    [InlineData("machine")]
    [InlineData("exp")]
    public void FilesThatDisagreeWithTheSignedEnvelopeAreInvalid(string what)
    {
        var h = NewHarness();
        var request = h.Activator.CreateRequest(OfflineRequestKind.Activate);
        var other = Guid.Parse("01936f3e-0000-7000-8000-00000000e999");
        var options = what switch
        {
            "license" => new TestOfflineBundleOptions { Customize = r => r["data"]!["attributes"]!["license_id"] = other.ToString("D") },
            "machine" => new TestOfflineBundleOptions { Customize = r => r["data"]!["attributes"]!["machine_id"] = other.ToString("D") },
            _ => new TestOfflineBundleOptions { Customize = r => r["meta"]!["exp"] = OfflineHarness.Start + 7200 },
        };

        var ex = Assert.Throws<OfflineBundleInvalidException>(() => h.Activator.ImportBundle(h.Answer(request, options)));

        Assert.Contains("disagree", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void ABundleWithNoExpiryImports()
    {
        var h = NewHarness();

        h.Activate(new TestOfflineBundleOptions { NeverExpires = true });

        Assert.Null(h.Activator.Status().ExpiresAt);
        Assert.Null(h.Activator.VerifyInstalled().Bundle.ExpiresAt);
    }

    [Fact]
    public void ANewActivationIsRefusedWhileOneIsInstalled()
    {
        var h = NewHarness();
        h.Activate();

        var ex = Assert.Throws<OfflineAlreadyInstalledException>(() => h.Activator.CreateRequest(OfflineRequestKind.Activate));

        Assert.Equal("OFFLINE_ALREADY_INSTALLED", ex.Code);
    }

    [Fact]
    public void AnActivationBundleIsRefusedWhileOneIsInstalled()
    {
        var h = NewHarness();
        h.Activate();
        var request = new OfflineHarness().Activator.CreateRequest(OfflineRequestKind.Activate);
        h.Seed(h.Peek() with { Pending = PendingFor(request, OfflineHarness.Start) });

        Assert.Throws<OfflineAlreadyInstalledException>(() => h.Activator.ImportBundle(h.Answer(request)));
    }

    [Fact]
    public void ARenewalNeedsAnInstalledBundle()
    {
        var h = NewHarness();

        Assert.Equal("STATE_MISSING", Assert.Throws<StateMissingException>(() => h.Activator.CreateRequest(OfflineRequestKind.Renew)).Code);
    }

    [Fact]
    public void ARenewalContinuesTheInstalledBundle()
    {
        var h = NewHarness();
        h.Activate();
        h.Clock.Unix += 1800;

        var request = h.Activator.CreateRequest(OfflineRequestKind.Renew);
        var json = RequestJson(request);
        var renewed = h.Activator.ImportBundle(h.Answer(request));

        Assert.Contains(TestDefaults.LicenseId.ToString("D"), json, StringComparison.Ordinal);
        Assert.Contains(TestDefaults.MachineId.ToString("D"), json, StringComparison.Ordinal);
        Assert.Equal(OfflineRequestKind.Renew, renewed.Bundle.Kind);
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(OfflineHarness.Start + 1800 + 3600), h.Activator.Status().ExpiresAt);
        Assert.Equal(renewed.Bundle, h.Activator.VerifyInstalled().Bundle);
        Assert.Contains("renew", request.FileName, StringComparison.Ordinal);
    }

    [Fact]
    public void ARenewalNotNewerThanTheInstalledBundleIsOutdated()
    {
        var h = NewHarness();
        h.Activate();
        var request = h.Activator.CreateRequest(OfflineRequestKind.Renew);

        var same = h.Answer(request);

        Assert.Equal("OFFLINE_BUNDLE_OUTDATED", Assert.Throws<OfflineBundleOutdatedException>(() => h.Activator.ImportBundle(same)).Code);
        h.Clock.Unix += 1;
        h.Activator.ImportBundle(h.Answer(request));
    }

    [Theory]
    [InlineData("license")]
    [InlineData("machine")]
    public void ARenewalForAnotherLicenseOrMachineIsOutdated(string what)
    {
        var h = NewHarness();
        h.Activate();
        h.Clock.Unix += 100;
        var request = h.Activator.CreateRequest(OfflineRequestKind.Renew);
        var other = Guid.Parse("01936f3e-0000-7000-8000-00000000e888");
        var options = what == "license" ? new TestOfflineBundleOptions { LicenseId = other } : new TestOfflineBundleOptions { MachineId = other };

        Assert.Throws<OfflineBundleOutdatedException>(() => h.Activator.ImportBundle(h.Answer(request, options)));
    }

    [Fact]
    public void ARenewalAnswerWithNothingInstalledIsOutdated()
    {
        var h = NewHarness();
        h.Activate();
        h.Activator.CreateDeactivationReceipt();
        var elsewhere = new OfflineHarness();
        elsewhere.Activate();
        elsewhere.Clock.Unix += 100;
        var request = elsewhere.Activator.CreateRequest(OfflineRequestKind.Renew);
        h.Clock.Unix += 100;
        h.Seed(h.Peek() with { Pending = PendingFor(request, h.Clock.Unix) });

        Assert.Throws<OfflineBundleOutdatedException>(() => h.Activator.ImportBundle(h.Answer(request, new TestOfflineBundleOptions { Jti = "fresh" })));
    }

    [Fact]
    public void DetectedFingerprintsCarryTheirSchemeAndSource()
    {
        var detected = MachineFingerprint.Detect(TestDefaults.AccountId, new HardwareFingerprintOptions());
        var h = new OfflineHarness(configure: c => new OfflineConfig
        {
            AccountId = c.AccountId,
            ProductId = c.ProductId,
            LicenseKey = c.LicenseKey,
            DetectedFingerprint = detected,
            TrustedKeys = c.TrustedKeys,
            State = c.State,
            TimeProvider = c.TimeProvider,
        });

        var json = RequestJson(h.Activator.CreateRequest(OfflineRequestKind.Activate));

        Assert.Contains("\"scheme\":\"tamga-hw-v1\"", json, StringComparison.Ordinal);
        Assert.Contains($"\"source\":\"{detected.SourceLabel}\"", json, StringComparison.Ordinal);
        Assert.Contains($"\"fingerprint\":\"{detected.Value}\"", json, StringComparison.Ordinal);
    }

    [Fact]
    public void ACustomFingerprintIsRecordedWithTheCustomScheme()
    {
        var json = RequestJson(NewHarness().Activator.CreateRequest(OfflineRequestKind.Activate));

        Assert.Contains("\"fingerprint_meta\":{\"scheme\":\"custom\"}", json, StringComparison.Ordinal);
        Assert.Contains("\"sdk\":\"tamga-dotnet/", json, StringComparison.Ordinal);
    }

    [Fact]
    public void AWriteFailureLeavesTheStateAsItWas()
    {
        var h = NewHarness();
        var request = h.Activator.CreateRequest(OfflineRequestKind.Activate);
        var bundle = h.Answer(request);
        h.Backend.FailStores = true;

        Assert.Throws<IOException>(() => h.Activator.ImportBundle(bundle));
        h.Backend.FailStores = false;

        Assert.Equal(OfflineStatusState.Pending, h.Activator.Status().State);
        h.Activator.ImportBundle(bundle);
    }

    [Fact]
    public void ConcurrentCallsDoNotCorruptTheState()
    {
        var h = NewHarness();
        var texts = new System.Collections.Concurrent.ConcurrentBag<string>();

        Parallel.For(0, 16, _ => texts.Add(h.Activator.CreateRequest(OfflineRequestKind.Activate).Text));

        Assert.Single(texts.Distinct());
        Assert.Equal(OfflineStatusState.Pending, h.Activator.Status().State);
    }

    internal static PendingOfflineRequest PendingFor(OfflineRequest request, long created)
    {
        var nonce = (string)System.Text.Json.Nodes.JsonNode.Parse(RequestJson(request))!["nonce"]!;
        var digest = Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes(request.Text))).ToLowerInvariant();
        return new PendingOfflineRequest(request.Kind, nonce, digest, request.Text, created);
    }

    private static string RequestJson(OfflineRequest request)
    {
        Assert.True(OfflineBase64Url.TryDecode(request.Text["tor1.".Length..], out var bytes));
        return Encoding.UTF8.GetString(bytes);
    }
}

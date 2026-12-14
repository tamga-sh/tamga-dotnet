using Tamga.Sdk.Checkout;
using Tamga.Sdk.Offline;
using Tamga.Sdk.Testing;
using Tamga.Sdk.Tests.Support;
using Xunit;

namespace Tamga.Sdk.Tests.Offline;

/// <summary>Nothing installed, a damaged record and the recovery from it (A1, A25), plus secrecy of the licence key.</summary>
public sealed class OfflineActivatorStateTests
{
    private static OfflineHarness Tampered()
    {
        var h = new OfflineHarness();
        h.Activate();
        h.Activator.CreateDeactivationReceipt();
        h.Backend.Inner.Store([1, 2, 3, 4]);
        return h;
    }

    [Fact]
    public void WithNothingInstalledEachCallAnswersItsOwnCode()
    {
        var h = new OfflineHarness();
        var other = new OfflineHarness();
        var activate = other.Answer(other.Activator.CreateRequest(OfflineRequestKind.Activate));
        other.Activator.ImportBundle(activate);
        other.Clock.Unix += 100;
        var renew = other.Answer(other.Activator.CreateRequest(OfflineRequestKind.Renew));

        // No record at all: whatever the kind of the bundle, import step 4 answers first.
        Assert.Equal("OFFLINE_NO_PENDING_REQUEST", Assert.Throws<OfflineNoPendingRequestException>(() => h.Activator.ImportBundle(activate)).Code);
        Assert.Equal("OFFLINE_NO_PENDING_REQUEST", Assert.Throws<OfflineNoPendingRequestException>(() => h.Activator.ImportBundle(renew)).Code);
        Assert.Equal("STATE_MISSING", Assert.Throws<StateMissingException>(() => h.Activator.CreateRequest(OfflineRequestKind.Renew)).Code);
        Assert.Equal("STATE_MISSING", Assert.Throws<StateMissingException>(() => h.Activator.VerifyInstalled()).Code);
        Assert.Equal(0, h.Backend.Stores);

        // A record without a pending request, too.
        h.Activator.CreateRequest(OfflineRequestKind.Activate);
        h.Activator.DiscardPending();
        Assert.Throws<OfflineNoPendingRequestException>(() => h.Activator.ImportBundle(renew));
    }

    [Fact]
    public void ADamagedRecordIsReportedByEveryCallButAnActivationRequest()
    {
        var h = Tampered();

        Assert.Throws<StateTamperedException>(() => h.Activator.Status());
        Assert.Throws<StateTamperedException>(() => h.Activator.TrustedNow());
        Assert.Throws<StateTamperedException>(() => h.Activator.VerifyInstalled());
        Assert.Throws<StateTamperedException>(() => h.Activator.PendingRequest());
        Assert.Throws<StateTamperedException>(() => h.Activator.DiscardPending());
        Assert.Throws<StateTamperedException>(() => h.Activator.PendingReceipts());
        Assert.Throws<StateTamperedException>(() => h.Activator.CreateDeactivationReceipt());
        Assert.Throws<StateTamperedException>(() => h.Activator.ClearDeactivationReceipt("x"));
        Assert.Throws<StateTamperedException>(() => h.Activator.CreateRequest(OfflineRequestKind.Renew));
        Assert.Throws<StateTamperedException>(() => h.Activator.ImportBundle(h.Answer(new OfflineHarness().Activator.CreateRequest(OfflineRequestKind.Activate))));
    }

    [Fact]
    public void AnActivationRequestStartsAgainFromAnEmptyRecord()
    {
        var h = Tampered();

        var request = h.Activator.CreateRequest(OfflineRequestKind.Activate);

        var status = h.Activator.Status();
        Assert.Equal(OfflineStatusState.Pending, status.State);
        Assert.False(status.ReceiptOutstanding);
        Assert.Empty(h.Activator.PendingReceipts());
        h.Activator.ImportBundle(h.Answer(request));
        Assert.Equal(OfflineStatusState.Installed, h.Activator.Status().State);
    }

    [Fact]
    public void TheRecoveryAlsoResetsTheTrustedTimeMarkKeptInMemory()
    {
        var h = new OfflineHarness();
        h.Activate();
        h.Clock.Unix += 1000;
        h.Activator.VerifyInstalled();
        h.Backend.Inner.Store([9]);
        h.Clock.Unix -= 100000;

        h.Activator.CreateRequest(OfflineRequestKind.Activate);

        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(h.Clock.Unix), h.Activator.TrustedNow());
    }

    [Fact]
    public void AMisSetLicenseKeyReadsAsADamagedRecordAndRecoversTheSameWay()
    {
        var h = new OfflineHarness();
        h.Activate();
        var wrong = new OfflineActivator(new OfflineConfig
        {
            AccountId = h.Config.AccountId,
            ProductId = h.Config.ProductId,
            LicenseKey = "ANOTHER-KEY",
            Fingerprint = h.Config.Fingerprint,
            TrustedKeys = h.Config.TrustedKeys,
            State = h.Backend,
            TimeProvider = h.Clock,
        });

        Assert.Throws<StateTamperedException>(() => wrong.VerifyInstalled());
        wrong.CreateRequest(OfflineRequestKind.Activate);
    }

    [Fact]
    public void TheLicenseKeyAndTheFingerprintNeverAppearInAnyTextTheModuleProduces()
    {
        const string Secret = "SECRET-LICENSE-KEY-FOR-REDACTION";
        const string Print = "secret-fingerprint-for-redaction";
        var h = new OfflineHarness(licenseKey: Secret, fingerprint: Print);
        var texts = new List<string> { h.Config.ToString(), h.Activator.ToString() };

        void Collect(Action action)
        {
            try
            {
                action();
            }
            catch (Exception ex)
            {
                texts.Add(ex.ToString());
            }
        }

        var request = h.Activator.CreateRequest(OfflineRequestKind.Activate);
        Collect(() => h.Activator.ImportBundle("garbage"));
        Collect(() => h.Activator.ImportBundle(TestOfflineBundles.Bundle(TestSigningKey.Generate(), request.Text)));
        Collect(() => h.Activator.ImportBundle(h.Answer(request, new TestOfflineBundleOptions { RequestDigest = new string('0', 64) })));
        Collect(() => h.Activator.ImportBundle(new OfflineHarness(fingerprint: "another").Answer(new OfflineHarness(fingerprint: "another").Activator.CreateRequest(OfflineRequestKind.Activate))));
        h.Backend.Inner.Store([1, 2, 3]);
        Collect(() => h.Activator.VerifyInstalled());
        Collect(() => h.Activator.CreateRequest(OfflineRequestKind.Renew));
        Collect(() => new OfflineActivator(new OfflineConfig
        {
            AccountId = h.Config.AccountId,
            ProductId = h.Config.ProductId,
            LicenseKey = Secret,
            Fingerprint = Print + "\0",
            TrustedKeys = h.Config.TrustedKeys,
            State = h.Backend,
            TimeProvider = h.Clock,
        }));

        Assert.True(texts.Count >= 6);
        Assert.All(texts, t =>
        {
            Assert.DoesNotContain(Secret, t, StringComparison.Ordinal);
            Assert.DoesNotContain(Print, t, StringComparison.Ordinal);
        });
        Assert.DoesNotContain(Secret, request.Text, StringComparison.Ordinal);
    }

    [Fact]
    public void AMalformedButValidlySignedBundleCarriesADetail()
    {
        var h = new OfflineHarness();
        h.Activator.CreateRequest(OfflineRequestKind.Activate);

        var ex = Assert.Throws<OfflineBundleInvalidException>(() => h.Activator.ImportBundle(TestOfflineBundles.Sign(h.Key, """{"data":{},"meta":{}}""")));

        Assert.Equal("OFFLINE_BUNDLE_INVALID", ex.Code);
        Assert.NotEqual(new OfflineBundleInvalidException().Message, ex.Message);
    }

    [Theory]
    [InlineData("not a request")]
    [InlineData("tor1.!!!")]
    public void TheTestSignerRefusesATextThatIsNotARequest(string text)
    {
        Assert.Throws<ArgumentException>(() => TestOfflineBundles.Bundle(TestSigningKey.Generate(), text));
    }

    [Fact]
    public void TheTestSignerRefusesADeactivationReceipt()
    {
        var h = new OfflineHarness();
        h.Activate();
        var receipt = h.Activator.CreateDeactivationReceipt();

        Assert.Throws<ArgumentException>(() => TestOfflineBundles.Bundle(h.Key, receipt.Text));
    }

    [Fact]
    public void TheRequestNamesTheSdk()
    {
        var h = new OfflineHarness();
        Assert.True(OfflineBase64Url.TryDecode(h.Activator.CreateRequest(OfflineRequestKind.Activate).Text["tor1.".Length..], out var bytes));

        var sdk = (string)System.Text.Json.Nodes.JsonNode.Parse(bytes)!["sdk"]!;

        Assert.Matches(@"^tamga-dotnet/\S+$", sdk);
        Assert.True(sdk.Length <= 64);
    }
}

using Tamga.Sdk.Offline;
using Tamga.Sdk.Testing;
using Tamga.Sdk.Tests.Support;
using Xunit;

namespace Tamga.Sdk.Tests.Offline;

/// <summary>Deactivation receipts, tombstones, the freshness of a re-shown receipt (A21) and the liveness of a pending request (A23).</summary>
public sealed class OfflineActivatorReceiptTests
{
    private const long Day = 24 * 3600;

    [Fact]
    public void ADeactivationDisablesTheLicenseAndLeavesAReceipt()
    {
        var h = new OfflineHarness();
        h.Activate();

        var receipt = h.Activator.CreateDeactivationReceipt();

        Assert.Equal(OfflineRequestKind.Deactivate, receipt.Kind);
        Assert.Contains("deactivate", receipt.FileName, StringComparison.Ordinal);
        Assert.Equal("STATE_MISSING", Assert.Throws<StateMissingException>(() => h.Activator.VerifyInstalled()).Code);
        var status = h.Activator.Status();
        Assert.Equal(OfflineStatusState.Tombstoned, status.State);
        Assert.True(status.ReceiptOutstanding);
        var listed = Assert.Single(h.Activator.PendingReceipts());
        Assert.Equal(receipt.Text, listed.Request.Text);
        Assert.Equal(TestDefaults.LicenseId, listed.LicenseId);
        Assert.Equal(TestDefaults.MachineId, listed.MachineId);
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(OfflineHarness.Start), listed.CreatedAt);
    }

    [Fact]
    public void ADeactivatedBundleCanNeverBeImportedAgain()
    {
        var h = new OfflineHarness();
        var bundle = h.Activate();
        h.Activator.CreateDeactivationReceipt();

        Assert.Equal("OFFLINE_BUNDLE_REVOKED", Assert.Throws<OfflineBundleRevokedException>(() => h.Activator.ImportBundle(bundle)).Code);
        h.Activator.CreateRequest(OfflineRequestKind.Activate);
        Assert.Throws<OfflineBundleRevokedException>(() => h.Activator.ImportBundle(bundle));
    }

    [Fact]
    public void ClearingAReceiptEndsTheOutstandingFlag_AndStaysSilentForAnUnknownOne()
    {
        var h = new OfflineHarness();
        h.Activate();
        h.Activator.CreateDeactivationReceipt();
        var jti = h.Activator.PendingReceipts()[0].Jti;
        var writes = h.Backend.Stores;

        h.Activator.ClearDeactivationReceipt("unknown");
        Assert.Equal(writes, h.Backend.Stores);
        h.Activator.ClearDeactivationReceipt(jti);

        Assert.Empty(h.Activator.PendingReceipts());
        Assert.False(h.Activator.Status().ReceiptOutstanding);
        Assert.Equal(OfflineStatusState.Tombstoned, h.Activator.Status().State);
        Assert.Throws<ArgumentNullException>(() => h.Activator.ClearDeactivationReceipt(null!));
    }

    [Fact]
    public void DeactivateReactivateDeactivateKeepsBothReceipts()
    {
        var h = new OfflineHarness();
        h.Activate();
        var first = h.Activator.CreateDeactivationReceipt();
        h.Clock.Unix += 10;
        h.Activate(OfflineHarness.Machine(1));
        var second = h.Activator.CreateDeactivationReceipt();

        var receipts = h.Activator.PendingReceipts();

        Assert.Equal(2, receipts.Count);
        Assert.Equal([first.Text, second.Text], receipts.Select(r => r.Request.Text));
        Assert.NotEqual(receipts[0].Jti, receipts[1].Jti);
        Assert.Equal(second.Text, h.Activator.CreateDeactivationReceipt().Text);
        h.Activator.ClearDeactivationReceipt(receipts[0].Jti);
        Assert.Equal(second.Text, Assert.Single(h.Activator.PendingReceipts()).Request.Text);
    }

    [Fact]
    public void WithNothingInstalledAndNoReceiptThereIsNothingToDeactivate()
    {
        var h = new OfflineHarness();

        Assert.Throws<StateMissingException>(() => h.Activator.CreateDeactivationReceipt());
    }

    [Fact]
    public void ASeventeenthReceiptIsRefusedAndTheInstalledBundleSurvives()
    {
        var h = new OfflineHarness();
        for (var i = 0; i < 16; i++)
        {
            h.Clock.Unix += 10;
            h.Activate(OfflineHarness.Machine(i));
            h.Activator.CreateDeactivationReceipt();
        }

        h.Clock.Unix += 10;
        h.Activate(OfflineHarness.Machine(16));
        var ex = Assert.Throws<OfflineReceiptLimitException>(() => h.Activator.CreateDeactivationReceipt());

        Assert.Equal("OFFLINE_RECEIPT_LIMIT", ex.Code);
        Assert.Equal(OfflineStatusState.Installed, h.Activator.Status().State);
        h.Activator.VerifyInstalled();
        h.Activator.ClearDeactivationReceipt(h.Activator.PendingReceipts()[0].Jti);
        h.Activator.CreateDeactivationReceipt();
    }

    [Fact]
    public void ImportingAnActivationForTheSameMachineVoidsItsPendingReceipt()
    {
        var h = new OfflineHarness();
        h.Activate();
        h.Activator.CreateDeactivationReceipt();
        var r1 = Assert.Single(h.Activator.PendingReceipts());

        h.Clock.Unix += 10;
        h.Activate();

        Assert.DoesNotContain(h.Activator.PendingReceipts(), r => r.Jti == r1.Jti);
        Assert.Empty(h.Activator.PendingReceipts());
        Assert.False(h.Activator.Status().ReceiptOutstanding);
        Assert.Empty(h.Peek().Receipts);
        Assert.Equal(OfflineStatusState.Installed, h.Activator.Status().State);
    }

    [Fact]
    public void ImportingARenewalForTheSameMachineVoidsItsPendingReceipt()
    {
        var h = new OfflineHarness();
        h.Activate();
        h.Seed(h.Peek() with { Receipts = [new StoredOfflineReceipt("old-jti", "tor1.x", TestDefaults.LicenseId.ToString("D"), TestDefaults.MachineId.ToString("D"), OfflineHarness.Start)] });
        h.Clock.Unix += 10;

        h.Activator.ImportBundle(h.Answer(h.Activator.CreateRequest(OfflineRequestKind.Renew)));

        Assert.Empty(h.Peek().Receipts);
    }

    [Fact]
    public void ImportingABundleKeepsTheReceiptsOfOtherMachines()
    {
        var h = new OfflineHarness();
        var other = Guid.Parse("00000000-0000-7000-8000-0000000000aa");
        h.Activate(new TestOfflineBundleOptions { MachineId = other });
        var otherReceipt = h.Activator.CreateDeactivationReceipt();
        var otherJti = Assert.Single(h.Activator.PendingReceipts()).Jti;
        h.Clock.Unix += 10;

        h.Activate();

        var kept = Assert.Single(h.Activator.PendingReceipts());
        Assert.Equal(otherJti, kept.Jti);
        Assert.Equal(otherReceipt.Text, kept.Request.Text);
        Assert.Equal(other, kept.MachineId);
    }

    [Fact]
    public void AnOutstandingReceiptOfAnotherMachineIsNotTouchedByAnActivation()
    {
        var h = new OfflineHarness();
        h.Activate();
        h.Activator.CreateDeactivationReceipt();

        h.Activate(OfflineHarness.Machine(1));

        Assert.Single(h.Activator.PendingReceipts());
        Assert.True(h.Activator.Status().ReceiptOutstanding);
        Assert.Equal(OfflineStatusState.Installed, h.Activator.Status().State);
    }

    [Fact]
    public void DeactivatingDropsAPendingRenewalButKeepsAPendingActivation()
    {
        var h = new OfflineHarness();
        h.Activate();
        h.Activator.CreateRequest(OfflineRequestKind.Renew);

        h.Activator.CreateDeactivationReceipt();

        Assert.Equal(OfflineStatusState.Tombstoned, h.Activator.Status().State);
        Assert.Null(h.Activator.Status().PendingKind);
        h.Activator.CreateRequest(OfflineRequestKind.Activate);
        Assert.Equal(OfflineRequestKind.Activate, h.Activator.Status().PendingKind);
    }

    [Fact]
    public void AReceiptIsKeptUnchangedForSevenDays()
    {
        var h = new OfflineHarness();
        h.Activate();
        var receipt = h.Activator.CreateDeactivationReceipt();
        h.Clock.Unix += 7 * Day;

        Assert.Equal(receipt.Text, h.Activator.PendingReceipts()[0].Request.Text);
        Assert.Equal(receipt.Text, h.Activator.CreateDeactivationReceipt().Text);
    }

    [Fact]
    public void AReceiptOlderThanSevenDaysIsReMintedWhenShownAgain()
    {
        var h = new OfflineHarness();
        h.Activate();
        var original = h.Activator.CreateDeactivationReceipt();
        var jti = h.Activator.PendingReceipts()[0].Jti;
        h.Clock.Unix += 7 * Day + 1;

        var shown = h.Activator.PendingReceipts();

        var fresh = Assert.Single(shown);
        Assert.NotEqual(original.Text, fresh.Request.Text);
        Assert.Equal(jti, fresh.Jti);
        Assert.Equal(TestDefaults.LicenseId, fresh.LicenseId);
        Assert.Equal(TestDefaults.MachineId, fresh.MachineId);
        Assert.Equal(OfflineRequestKind.Deactivate, fresh.Request.Kind);
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(h.Clock.Unix), fresh.CreatedAt);
        Assert.Equal(fresh.Request.Text, h.Activator.PendingReceipts()[0].Request.Text);
        Assert.Equal(fresh.Request.Text, h.Activator.CreateDeactivationReceipt().Text);
        Assert.Contains(TestDefaults.LicenseId.ToString("D"), Decode(fresh.Request.Text), StringComparison.Ordinal);
        Assert.Contains($"\"iat\":{h.Clock.Unix}", Decode(fresh.Request.Text), StringComparison.Ordinal);
    }

    [Fact]
    public void ReShowingThroughCreateDeactivationReceiptAlsoReMintsAStaleOne()
    {
        var h = new OfflineHarness();
        h.Activate();
        var original = h.Activator.CreateDeactivationReceipt();
        h.Clock.Unix += 20 * Day;

        var shown = h.Activator.CreateDeactivationReceipt();

        Assert.NotEqual(original.Text, shown.Text);
        Assert.Equal(shown.Text, h.Activator.PendingReceipts()[0].Request.Text);
    }

    [Fact]
    public void OnlyTheStaleReceiptsAreReMinted()
    {
        var h = new OfflineHarness();
        h.Activate();
        var old = h.Activator.CreateDeactivationReceipt();
        h.Clock.Unix += 8 * Day;
        h.Activate(OfflineHarness.Machine(1));
        var young = h.Activator.CreateDeactivationReceipt();

        var shown = h.Activator.PendingReceipts();

        Assert.NotEqual(old.Text, shown[0].Request.Text);
        Assert.Equal(young.Text, shown[1].Request.Text);
    }

    [Fact]
    public void AStalePendingActivationIsNotReMinted_ButStillExpiresAfterThirtyDays()
    {
        var h = new OfflineHarness();
        var request = h.Activator.CreateRequest(OfflineRequestKind.Activate);
        h.Clock.Unix += 10 * Day;

        Assert.Equal(request.Text, h.Activator.PendingRequest().Text);
        Assert.Equal(request.Text, h.Activator.CreateRequest(OfflineRequestKind.Activate).Text);
        h.Clock.Unix += 20 * Day + 1;
        Assert.Throws<OfflineNoPendingRequestException>(() => h.Activator.PendingRequest());
    }

    [Theory]
    [InlineData(300, false)]
    [InlineData(301, true)]
    public void AReceiptDatedAheadOfTheClockIsReMintedPastTheSlack(int ahead, bool reMinted)
    {
        var h = new OfflineHarness();
        h.Activate();
        h.Clock.Unix += ahead;
        var original = h.Activator.CreateDeactivationReceipt();
        h.Clock.Unix -= ahead;

        var shown = h.Activator.PendingReceipts()[0];

        Assert.Equal(reMinted, shown.Request.Text != original.Text);
    }

    [Fact]
    public void APendingRequestMadeWhileTheClockRanAheadIsNotLive()
    {
        var h = new OfflineHarness();
        h.Clock.Unix += 1000;
        var early = h.Activator.CreateRequest(OfflineRequestKind.Activate);
        var bundle = h.Answer(early);
        h.Clock.Unix -= 1000;

        Assert.Throws<OfflineNoPendingRequestException>(() => h.Activator.PendingRequest());
        Assert.Equal(OfflineStatusState.None, h.Activator.Status().State);
        Assert.Throws<OfflineNoPendingRequestException>(() => h.Activator.ImportBundle(bundle));
        var replaced = h.Activator.CreateRequest(OfflineRequestKind.Activate);
        Assert.NotEqual(early.Text, replaced.Text);
        h.Activator.ImportBundle(h.Answer(replaced));
    }

    [Theory]
    [InlineData(300, true)]
    [InlineData(301, false)]
    public void ThePendingFutureBoundaryIsThreeHundredSeconds(int ahead, bool live)
    {
        var h = new OfflineHarness();
        h.Clock.Unix += ahead;
        h.Activator.CreateRequest(OfflineRequestKind.Activate);
        h.Clock.Unix -= ahead;

        Assert.Equal(live, h.Activator.Status().State == OfflineStatusState.Pending);
    }

    private static string Decode(string text)
    {
        Assert.True(OfflineBase64Url.TryDecode(text["tor1.".Length..], out var bytes));
        return System.Text.Encoding.UTF8.GetString(bytes);
    }
}

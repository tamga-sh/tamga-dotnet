using Tamga.Sdk.Offline;
using Tamga.Sdk.Tests.Support;
using Xunit;

namespace Tamga.Sdk.Tests.Offline;

/// <summary>A re-minted receipt is judged against trusted time, is never hidden by a failing store or lock, and is made at most once per window (A36); a read never takes the lock.</summary>
public sealed class OfflineReceiptResilienceTests
{
    private const long Week = 7 * 86_400;

    private static (OfflineHarness H, string Jti) WithAReceipt()
    {
        var h = new OfflineHarness();
        h.Activate();
        var jti = h.Peek().Installed!.Jti;
        h.Activator.CreateDeactivationReceipt();
        return (h, jti);
    }

    [Fact]
    public void ARemintUsesTrustedTimeEvenWhenTheClockRanBack()
    {
        var (h, _) = WithAReceipt();
        var created = h.Peek().Receipts[0].Created;
        h.Seed(h.Peek() with { HighWater = created + (10 * 86_400) });
        h.Clock.Unix = created + 86_400;

        var shown = h.Activator.PendingReceipts();

        Assert.Single(shown);
        Assert.Equal(created + (10 * 86_400), shown[0].CreatedAt.ToUnixTimeSeconds());
    }

    [Fact]
    public void AFailedStoreStillReturnsTheReceiptAndRemintsItOnlyOnce()
    {
        var (h, _) = WithAReceipt();
        var original = h.Activator.PendingReceipts()[0].Request.Text;
        h.Clock.Unix += Week + 1;
        h.Backend.FailStores = true;
        var storesBefore = h.Backend.Stores;

        var first = h.Activator.PendingReceipts();
        var second = h.Activator.PendingReceipts();

        Assert.NotEqual(original, first[0].Request.Text);
        Assert.Equal(first[0].Request.Text, second[0].Request.Text);
        Assert.Equal(storesBefore, h.Backend.Stores);
    }

    [Fact]
    public void AStuckLockStillReturnsTheReceipt()
    {
        var (h, _) = WithAReceipt();
        var original = h.Activator.PendingReceipts()[0].Request.Text;
        h.Clock.Unix += Week + 1;
        h.Backend.FailLock = true;

        var shown = h.Activator.PendingReceipts();

        Assert.Single(shown);
        Assert.NotEqual(original, shown[0].Request.Text);
    }

    [Fact]
    public void AReMintThatWasStoredIsNotMadeAgain()
    {
        var (h, _) = WithAReceipt();
        h.Clock.Unix += Week + 1;
        var first = h.Activator.PendingReceipts()[0].Request.Text;
        var stores = h.Backend.Stores;

        var second = h.Activator.PendingReceipts()[0].Request.Text;

        Assert.Equal(first, second);
        Assert.Equal(stores, h.Backend.Stores);
    }

    [Fact]
    public void CallsThatChangeNothingNeverTakeTheLock()
    {
        var h = new OfflineHarness();
        h.Activate();
        var locks = h.Backend.Locks;

        h.Activator.PendingReceipts();
        h.Activator.ClearDeactivationReceipt("unknown");
        h.Activator.DiscardPending();
        h.Activator.Status();
        h.Activator.VerifyInstalled();

        Assert.Equal(locks, h.Backend.Locks);
    }

    [Fact]
    public void ReadOnlyCallsNeverCreateTheStateDirectory()
    {
        var dir = Path.Combine(Path.GetTempPath(), "tamga-offline-readonly-" + Guid.NewGuid().ToString("N"));
        try
        {
            var h = new OfflineHarness(configure: c => new OfflineConfig
            {
                AccountId = c.AccountId,
                ProductId = c.ProductId,
                LicenseKey = c.LicenseKey,
                Fingerprint = c.Fingerprint,
                TrustedKeys = c.TrustedKeys,
                TimeProvider = c.TimeProvider,
                State = new FileOfflineStateBackend(dir),
            });

            h.Activator.Status();
            h.Activator.PendingReceipts();
            h.Activator.DiscardPending();
            h.Activator.ClearDeactivationReceipt("x");
            Assert.Throws<OfflineNoPendingRequestException>(() => h.Activator.PendingRequest());
            Assert.Throws<StateMissingException>(() => h.Activator.VerifyInstalled());

            Assert.False(Directory.Exists(dir));
        }
        finally
        {
            if (Directory.Exists(dir))
            {
                Directory.Delete(dir, recursive: true);
            }
        }
    }

    [Fact]
    public void AVerificationRefusesWhenTheBundleWasDeactivatedUnderIt()
    {
        var h = new OfflineHarness();
        h.Activate();
        h.Clock.Unix += 60;
        h.Backend.BeforeLock = () => new OfflineActivator(h.Config).CreateDeactivationReceipt();

        var ex = Assert.Throws<OfflineBundleRevokedException>(() => h.Activator.VerifyInstalled());

        Assert.Equal("OFFLINE_BUNDLE_REVOKED", ex.Code);
    }

    [Fact]
    public void AVerificationNeverCreatesARecordFromNothing()
    {
        var h = new OfflineHarness();
        h.Activate();
        h.Clock.Unix += 60;
        h.Backend.BeforeLock = () => h.Backend.HideRecord = true;
        var stores = h.Backend.Stores;

        Assert.Throws<StateMissingException>(() => h.Activator.VerifyInstalled());

        Assert.Equal(stores, h.Backend.Stores);
    }

    [Fact]
    public void ReShowingAReceiptNeedsNoLock()
    {
        var (h, _) = WithAReceipt();
        var stored = h.Peek().Receipts[0].Text;
        h.Backend.FailLock = true;

        var shown = h.Activator.CreateDeactivationReceipt();

        Assert.Equal(stored, shown.Text);
    }

    [Fact]
    public void ReShowingAStaleReceiptWithAStuckLockReturnsAFreshOneAndStoresNothing()
    {
        var (h, _) = WithAReceipt();
        var stored = h.Peek().Receipts[0].Text;
        h.Clock.Unix += Week + 1;
        h.Backend.FailLock = true;
        var stores = h.Backend.Stores;

        var shown = h.Activator.CreateDeactivationReceipt();

        Assert.NotEqual(stored, shown.Text);
        Assert.Equal(stores, h.Backend.Stores);
        Assert.Equal(shown.Text, h.Activator.CreateDeactivationReceipt().Text);
    }

    [Fact]
    public void RefusalsAndTheRequestThatAlreadyWaitsNeverTakeTheLock()
    {
        var h = new OfflineHarness();
        Assert.Throws<StateMissingException>(() => h.Activator.CreateRequest(OfflineRequestKind.Renew));
        Assert.Throws<StateMissingException>(() => h.Activator.CreateDeactivationReceipt());
        Assert.Equal(0, h.Backend.Locks);

        var first = h.Activator.CreateRequest(OfflineRequestKind.Activate);
        var locks = h.Backend.Locks;
        h.Backend.FailLock = true;

        Assert.Equal(first.Text, h.Activator.CreateRequest(OfflineRequestKind.Activate).Text);
        h.Backend.FailLock = false;
        h.Activator.ImportBundle(h.Answer(first));
        Assert.Throws<OfflineAlreadyInstalledException>(() => h.Activator.CreateRequest(OfflineRequestKind.Activate));
        h.Activator.CreateRequest(OfflineRequestKind.Renew);
        locks = h.Backend.Locks;
        h.Backend.FailLock = true;
        h.Activator.CreateRequest(OfflineRequestKind.Renew);
        Assert.Equal(locks, h.Backend.Locks);
    }

    [Fact]
    public void ARefusalOnAFreshDirectoryCreatesNeitherTheDirectoryNorTheLockFile()
    {
        var dir = Path.Combine(Path.GetTempPath(), "tamga-offline-refusal-" + Guid.NewGuid().ToString("N"));
        try
        {
            var h = new OfflineHarness(configure: c => new OfflineConfig
            {
                AccountId = c.AccountId,
                ProductId = c.ProductId,
                LicenseKey = c.LicenseKey,
                Fingerprint = c.Fingerprint,
                TrustedKeys = c.TrustedKeys,
                TimeProvider = c.TimeProvider,
                State = new FileOfflineStateBackend(dir),
            });

            Assert.Throws<StateMissingException>(() => h.Activator.CreateRequest(OfflineRequestKind.Renew));
            Assert.Throws<StateMissingException>(() => h.Activator.CreateDeactivationReceipt());

            Assert.False(Directory.Exists(dir));
        }
        finally
        {
            if (Directory.Exists(dir))
            {
                Directory.Delete(dir, recursive: true);
            }
        }
    }

    [Fact]
    public void ARequestMadeByAnotherActivatorWhileTheLockWasWaitedForIsReturnedNotReplaced()
    {
        var h = new OfflineHarness();
        var other = string.Empty;
        h.Backend.BeforeLock = () => other = new OfflineActivator(h.Config).CreateRequest(OfflineRequestKind.Activate).Text;

        var mine = h.Activator.CreateRequest(OfflineRequestKind.Activate);

        Assert.Equal(other, mine.Text);
        Assert.Equal(other, h.Peek().Pending!.Text);
    }

    [Fact]
    public void ADeactivationDoneByAnotherActivatorWhileTheLockWasWaitedForIsShownAgainNotRepeated()
    {
        var h = new OfflineHarness();
        h.Activate();
        var other = string.Empty;
        h.Backend.BeforeLock = () => other = new OfflineActivator(h.Config).CreateDeactivationReceipt().Text;

        var mine = h.Activator.CreateDeactivationReceipt();

        Assert.Equal(other, mine.Text);
        Assert.Single(h.Peek().Receipts);
    }

    [Fact]
    public void TheReceiptLimitIsCheckedAgainOnceTheLockIsHeld()
    {
        var h = new OfflineHarness();
        h.Activate();
        var jti = h.Peek().Installed!.Jti;
        h.Backend.BeforeLock = () => h.Seed(h.Peek() with
        {
            Receipts = [.. Enumerable.Range(0, OfflineStateRecord.MaxReceipts).Select(i => new StoredOfflineReceipt($"r{i}", "text", Guid.NewGuid().ToString("D"), Guid.NewGuid().ToString("D"), OfflineHarness.Start))],
        });

        Assert.Throws<OfflineReceiptLimitException>(() => h.Activator.CreateDeactivationReceipt());

        Assert.Equal(jti, h.Peek().Installed!.Jti);
    }
}

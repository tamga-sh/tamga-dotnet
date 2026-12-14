using Tamga.Sdk.Offline;
using Tamga.Sdk.Testing;
using Tamga.Sdk.Tests.Support;
using Xunit;

namespace Tamga.Sdk.Tests.Offline;

/// <summary>The store lock is never taken twice by one path (A36c), a read never waits behind a writer, and a lock that cannot be taken never hides a receipt (A36b).</summary>
public sealed class OfflineLockingTests
{
    private static readonly TimeSpan Bound = TimeSpan.FromSeconds(2);

    // Installed, then handed back (one receipt), then a week later installed again: the receipt is stale and a bundle is installed.
    private static OfflineHarness WithAStaleReceiptAndAnInstalledBundle()
    {
        var h = new OfflineHarness();
        h.Activate();
        h.Activator.CreateDeactivationReceipt();
        h.Clock.Unix += (8 * 24 * 3600) + 1;
        h.Activate(OfflineHarness.Machine(1));
        return h;
    }

    // Dedicated threads, so a busy thread pool (the whole suite runs in parallel) cannot eat into the bound.
    private static Task<T> OnOwnThread<T>(Func<T> call) => Task.Factory.StartNew(call, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);

    private static async Task<T> Within<T>(Func<T> call) => await OnOwnThread(call).WaitAsync(Bound);

    [Fact]
    public async Task CreateDeactivationReceiptReturnsWhenAnotherActivatorHandsTheSeatBackInsideItsLockHook()
    {
        var h = WithAStaleReceiptAndAnInstalledBundle();
        h.Backend.BeforeLock = () => new OfflineActivator(h.Config).CreateDeactivationReceipt();

        var receipt = await Within(() => h.Activator.CreateDeactivationReceipt());

        Assert.StartsWith("tor1.", receipt.Text, StringComparison.Ordinal);
        Assert.Equal(2, h.Peek().Receipts.Count);
        Assert.All(h.Peek().Receipts, r => Assert.True(h.Clock.Unix - r.Created < OfflineStateRecord.ReceiptMaxAgeSeconds));
    }

    [Fact]
    public async Task PendingReceiptsReturnsWhenAnotherActivatorHandsTheSeatBackInsideItsLockHook()
    {
        var h = WithAStaleReceiptAndAnInstalledBundle();
        h.Backend.BeforeLock = () => new OfflineActivator(h.Config).CreateDeactivationReceipt();

        var receipts = await Within(() => h.Activator.PendingReceipts());

        Assert.Equal(2, receipts.Count);
    }

    [Fact]
    public async Task AReadNeverWaitsBehindAWriterThatIsWaitingForTheStoreLock()
    {
        var h = new OfflineHarness();
        h.Activate();
        h.Clock.Unix += 60;
        var waiting = h.Activator.CreateRequest(OfflineRequestKind.Renew);
        OfflineStatus? seen = null;
        string? pending = null;
        DateTimeOffset? trusted = null;
        h.Backend.BeforeLock = () =>
        {
            // Runs inside the writer's call, on its thread, while it waits for the lock: the reads below come from other threads.
            seen = OnOwnThread(() => h.Activator.Status()).WaitAsync(Bound).GetAwaiter().GetResult();
            trusted = OnOwnThread(() => h.Activator.TrustedNow()).WaitAsync(Bound).GetAwaiter().GetResult();
            pending = OnOwnThread(() => h.Activator.PendingRequest().Text).WaitAsync(Bound).GetAwaiter().GetResult();
        };

        var receipt = await Within(() => h.Activator.CreateDeactivationReceipt());

        Assert.Equal(OfflineStatusState.Installed, seen!.State);
        Assert.NotNull(trusted);
        Assert.Equal(waiting.Text, pending);
        Assert.NotEmpty(receipt.Text);
    }

    [Theory]
    [InlineData(typeof(UnauthorizedAccessException))]
    [InlineData(typeof(IOException))]
    [InlineData(typeof(InvalidOperationException))]
    public void ALockThatCannotBeTakenNeverHidesAStaleReceipt(Type failure)
    {
        var h = new OfflineHarness();
        h.Activate();
        h.Activator.CreateDeactivationReceipt();
        h.Clock.Unix += (8 * 24 * 3600) + 1;
        h.Backend.LockFailure = (Exception)Activator.CreateInstance(failure, "no lock")!;
        h.Backend.FailLock = true;

        var listed = h.Activator.PendingReceipts();
        var shown = h.Activator.CreateDeactivationReceipt();

        Assert.Single(listed);
        Assert.Equal(listed[0].Request.Text, shown.Text);
    }

    [Fact]
    public void AnythingACustomBackendThrowsWhileSavingTheReplacementStillLeavesTheReceiptListed()
    {
        var h = new OfflineHarness();
        h.Activate();
        h.Activator.CreateDeactivationReceipt();
        h.Clock.Unix += (8 * 24 * 3600) + 1;
        h.Backend.StoreFailure = new InvalidOperationException("the keychain refused");
        h.Backend.FailStores = true;

        var listed = h.Activator.PendingReceipts();

        Assert.Single(listed);
    }

    [Fact]
    public void AFatalFailureOfTheLockIsNotSwallowedByAListing()
    {
        var h = new OfflineHarness();
        h.Activate();
        h.Activator.CreateDeactivationReceipt();
        h.Clock.Unix += (8 * 24 * 3600) + 1;
        h.Backend.LockFailure = new OutOfMemoryException();
        h.Backend.FailLock = true;

        Assert.Throws<OutOfMemoryException>(() => h.Activator.PendingReceipts());
    }

    [Fact]
    public async Task AMemoryLockMayBeLetGoOfFromAnotherThread()
    {
        var backend = new MemoryOfflineStateBackend();
        var held = backend.AcquireLock();

        await Task.Run(held.Dispose);

        using var again = backend.AcquireLock();
        Assert.NotNull(again);
    }

    [Fact]
    public void AFailingImportNeverTakesTheLock()
    {
        var h = new OfflineHarness();
        var other = h.Activator.CreateRequest(OfflineRequestKind.Activate);
        h.Activator.DiscardPending();
        var bundle = h.Answer(other);
        var locks = h.Backend.Locks;

        Assert.Throws<OfflineNoPendingRequestException>(() => h.Activator.ImportBundle(bundle));

        Assert.Equal(locks, h.Backend.Locks);
    }

    [Fact]
    public void AFailingImportOnAnEmptyStateNeverCreatesTheStateDirectory()
    {
        var dir = Path.Combine(Path.GetTempPath(), "tamga-offline-noimport-" + Guid.NewGuid().ToString("N"));
        try
        {
            var seed = new OfflineHarness();
            var request = seed.Activator.CreateRequest(OfflineRequestKind.Activate);
            var bundle = seed.Answer(request);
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

            Assert.Throws<OfflineNoPendingRequestException>(() => h.Activator.ImportBundle(bundle));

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
    public void AReceiptIsStampedWithTheTrustedTimeNotAClockThatWasSetBack()
    {
        var h = new OfflineHarness();
        h.Activate();
        h.Clock.Unix += 200;
        h.Activator.VerifyInstalled();
        var mark = h.Peek().HighWater;
        h.Clock.Unix -= 100;

        var receipt = h.Activator.CreateDeactivationReceipt();

        Assert.Equal(mark, h.Peek().Receipts[0].Created);
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(mark), h.Activator.PendingReceipts()[0].CreatedAt);
        Assert.NotEmpty(receipt.Text);
    }

    [Fact]
    public void ARetryOfAVerificationJudgesTheFreshRecordAtTheSameInstantAsTheFirstPass()
    {
        var h = new OfflineHarness();
        h.Activate();
        h.Clock.Unix = OfflineHarness.Start + 200;
        h.Backend.BeforeLock = () =>
        {
            var at = h.Clock.Unix;
            h.Clock.Unix = OfflineHarness.Start + 100;
            var other = new OfflineActivator(h.Config);
            other.ImportBundle(h.Answer(other.CreateRequest(OfflineRequestKind.Renew)));

            // Anything that read the clock again after this would see a later time than the first pass did.
            h.Clock.Unix = at + 50;
        };

        h.Activator.VerifyInstalled();

        Assert.Equal(OfflineHarness.Start + 200, h.Peek().HighWater);
    }
}

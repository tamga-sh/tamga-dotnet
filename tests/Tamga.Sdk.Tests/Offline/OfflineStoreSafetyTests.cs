using System.Diagnostics;
using System.Text;
using System.Text.Json.Nodes;
using Tamga.Sdk.Checkout;
using Tamga.Sdk.Models;
using Tamga.Sdk.Offline;
using Tamga.Sdk.Testing;
using Tamga.Sdk.Tests.Support;
using Xunit;

namespace Tamga.Sdk.Tests.Offline;

/// <summary>No lost updates (A27), revoked bundles on every read (A26), canonical storage (A29) and the state path (A30, A32).</summary>
public sealed class OfflineStoreSafetyTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "tamga-offline-safety-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_root))
        {
            Directory.Delete(_root, recursive: true);
        }
    }

    private static OfflineActivator Second(OfflineHarness h) => new(h.Config);

    [Fact]
    public void ARevokedBundleIsRefusedByVerifyAndStatusEvenIfItIsInstalledAgain()
    {
        var h = new OfflineHarness();
        h.Activate();
        var installed = h.Peek().Installed!;
        h.Seed(h.Peek() with { Tombstones = [installed.Jti] });

        Assert.Equal("OFFLINE_BUNDLE_REVOKED", Assert.Throws<OfflineBundleRevokedException>(() => h.Activator.VerifyInstalled()).Code);
        Assert.Throws<OfflineBundleRevokedException>(() => h.Activator.Status());
    }

    [Fact]
    public void AVerificationNeverWritesBackARecordItLoadedBeforeADeactivationInAnotherActivator()
    {
        var h = new OfflineHarness();
        h.Activate();
        h.Clock.Unix += 60;
        h.Backend.BeforeLock = () => Second(h).CreateDeactivationReceipt();

        Assert.ThrowsAny<OfflineActivationException>(() => h.Activator.VerifyInstalled());

        var state = h.Peek();
        Assert.Null(state.Installed);
        Assert.Single(state.Receipts);
        Assert.Single(state.Tombstones);
        Assert.Equal(OfflineStatusState.Tombstoned, h.Activator.Status().State);
    }

    [Fact]
    public void AVerificationRaisesTheMarkOnTheFreshRecordAndKeepsWhatAnotherWriterAdded()
    {
        var h = new OfflineHarness();
        h.Activate();
        h.Clock.Unix += 60;
        h.Backend.BeforeLock = () => Second(h).CreateRequest(OfflineRequestKind.Renew);

        h.Activator.VerifyInstalled();

        var state = h.Peek();
        Assert.NotNull(state.Pending);
        Assert.Equal(OfflineHarness.Start + 60, state.HighWater);
    }

    private static string Renew(OfflineHarness h)
    {
        var other = Second(h);
        var request = other.CreateRequest(OfflineRequestKind.Renew);
        h.Clock.Unix += 1;
        return other.ImportBundle(h.Answer(request)).Bundle.Jti;
    }

    [Fact]
    public void ABundleRenewedUnderAVerificationIsVerifiedOnceMoreAndItsResultReported()
    {
        var h = new OfflineHarness();
        h.Activate();
        h.Clock.Unix += 60;
        var renewed = string.Empty;
        h.Backend.BeforeLock = () => renewed = Renew(h);

        var verified = h.Activator.VerifyInstalled();

        Assert.NotEmpty(renewed);
        Assert.Equal(renewed, verified.Bundle.Jti);
    }

    [Fact]
    public void ASecondRenewalUnderTheRetryIsARetryableIoErrorNeverStateMissing()
    {
        var h = new OfflineHarness();
        h.Activate();
        h.Clock.Unix = OfflineHarness.Start + 200;

        // The verification reads the clock once (start + 200); each renewal lands while the lock is being taken, at an earlier
        // time of its own, so the record's mark stays far enough behind for the retry to write it again.
        void RenewAt(long unix)
        {
            var back = h.Clock.Unix;
            h.Clock.Unix = unix;
            Renew(h);
            h.Clock.Unix = back;
        }

        h.Backend.BeforeLock = () =>
        {
            RenewAt(OfflineHarness.Start + 100);
            h.Backend.BeforeLock = () => RenewAt(OfflineHarness.Start + 150);
        };

        var ex = Assert.Throws<IOException>(() => h.Activator.VerifyInstalled());

        Assert.Contains("call again", ex.Message, StringComparison.Ordinal);
        Assert.IsNotType<StateMissingException>(ex);
        Assert.NotEmpty(h.Activator.VerifyInstalled().Bundle.Jti);
    }

    [Fact]
    public async Task ConcurrentActivatorsOverOneFileNeverLoseAnUpdate()
    {
        var dir = Path.Combine(_root, "shared");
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
        var jtis = new List<string>();
        for (var i = 0; i < 8; i++)
        {
            h.Clock.Unix += 10;
            var bundle = h.Answer(h.Activator.CreateRequest(OfflineRequestKind.Activate), OfflineHarness.Machine(i));
            h.Activator.ImportBundle(bundle);
            jtis.Add(h.Activator.VerifyInstalled().Bundle.Jti);
            if (i < 7)
            {
                // Each round leaves one receipt behind, written by whichever activator got there.
                await Task.Run(() => new OfflineActivator(h.Config).CreateDeactivationReceipt());
            }
        }

        var tasks = Enumerable.Range(0, 8).Select(_ => Task.Run(() =>
        {
            var a = new OfflineActivator(h.Config);
            for (var i = 0; i < 5; i++)
            {
                a.PendingReceipts();
                a.Status();
            }
        }));
        await Task.WhenAll(tasks);

        Assert.Equal(7, h.Activator.PendingReceipts().Count);
        Assert.Equal(OfflineStatusState.Installed, h.Activator.Status().State);
    }

    [Fact]
    public async Task TheFileLockExcludesAnotherHolderUntilItIsReleased()
    {
        var first = new FileOfflineStateBackend(Path.Combine(_root, "lock"));
        var second = new FileOfflineStateBackend(Path.Combine(_root, "lock"));
        var held = first.AcquireLock();

        var waiting = Task.Run(() => second.AcquireLock());
        await Task.Delay(200);
        Assert.False(waiting.IsCompleted);
        held.Dispose();

        (await waiting.WaitAsync(TimeSpan.FromSeconds(10))).Dispose();
    }

    [Fact]
    public void ALockThatStaysTakenIsAnIoError()
    {
        var first = new FileOfflineStateBackend(Path.Combine(_root, "lock2"));
        var impatient = new FileOfflineStateBackend(Path.Combine(_root, "lock2")) { LockWait = TimeSpan.FromMilliseconds(100) };
        using var held = first.AcquireLock();

        var ex = Assert.Throws<IOException>(() => impatient.AcquireLock());

        Assert.Contains(FileOfflineStateBackend.LockFileName, ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void TheMemoryLockIsHeldByOneThreadAtATimeAndReleasesOnce()
    {
        var backend = new MemoryOfflineStateBackend();
        var first = backend.AcquireLock();
        var gotIt = false;
        var thread = new Thread(() =>
        {
            using (backend.AcquireLock())
            {
                gotIt = true;
            }
        });
        thread.Start();

        Assert.False(thread.Join(150));
        first.Dispose();
        first.Dispose();
        Assert.True(thread.Join(5000));
        Assert.True(gotIt);
    }

    [Fact]
    public void TheInstalledBundleIsStoredCanonicallyNotAsImported()
    {
        var h = new OfflineHarness();
        var request = h.Activator.CreateRequest(OfflineRequestKind.Activate);
        var bundle = h.Answer(request);
        var padded = Pad(bundle, new string('x', 100_000));

        h.Activator.ImportBundle(padded);
        var stored = h.Peek().Installed!.Bundle;

        Assert.True(stored.Length < bundle.Length + 16, $"{stored.Length} vs {bundle.Length}");
        Assert.StartsWith("-----BEGIN TAMGA OFFLINE BUNDLE-----\n", stored, StringComparison.Ordinal);
        Assert.EndsWith("-----END TAMGA OFFLINE BUNDLE-----\n", stored, StringComparison.Ordinal);
        Assert.DoesNotContain("xxxx", stored, StringComparison.Ordinal);
        Assert.Equal(h.Activator.VerifyInstalled().Bundle.Jti, OfflineBundleReader.Open(stored, h.Config.TrustedKeys, liveKeysOnly: true).Jti);
    }

    [Fact]
    public void ACanonicalBundleIsStableWhenItIsStoredAgain()
    {
        var h = new OfflineHarness();
        var bundle = h.Answer(h.Activator.CreateRequest(OfflineRequestKind.Activate));
        var first = OfflineBundleReader.Open(bundle, h.Config.TrustedKeys, liveKeysOnly: true).Canonical;

        var second = OfflineBundleReader.Open(first, h.Config.TrustedKeys, liveKeysOnly: true).Canonical;

        Assert.Equal(first, second);
    }

    private static string Pad(string bundle, string junk)
    {
        var body = string.Concat(bundle.Split('\n')[1..^2]);
        var envelope = JsonNode.Parse(Convert.FromBase64String(body))!.AsObject();
        envelope["padding"] = junk;
        return $"-----BEGIN TAMGA OFFLINE BUNDLE-----\n\n  {Convert.ToBase64String(Encoding.UTF8.GetBytes(envelope.ToJsonString()))}  \n\n-----END TAMGA OFFLINE BUNDLE-----\n\n";
    }

    [Fact]
    public void ARetiredKeyBuiltThroughThePublicApiIsRefusedAtImportAndAcceptedAtVerify()
    {
        var h = new OfflineHarness();
        h.Activate();
        var retiredSet = new SigningKeySet([SigningKey.FromMlDsa87PublicKey(h.Key.PublicKeyBase64, SigningKey.RetiredStatus)]);
        var later = new OfflineActivator(new OfflineConfig
        {
            AccountId = h.Config.AccountId,
            ProductId = h.Config.ProductId,
            LicenseKey = h.Config.LicenseKey,
            Fingerprint = h.Config.Fingerprint,
            TrustedKeys = retiredSet,
            State = h.Backend,
            TimeProvider = h.Clock,
        });

        Assert.Equal(TestDefaults.LicenseId, later.VerifyInstalled().License.License.Id);
        var request = later.CreateRequest(OfflineRequestKind.Renew);
        h.Clock.Unix += 1;
        Assert.Throws<OfflineBundleInvalidException>(() => later.ImportBundle(h.Answer(request)));
    }

    [Fact]
    public void ASymbolicLinkAtTheStatePathIsReplacedByTheNextStoreWithoutTouchingItsTarget()
    {
        var dir = Path.Combine(_root, "link");
        Directory.CreateDirectory(dir);
        var target = Path.Combine(_root, "target.bin");
        File.WriteAllBytes(target, [7]);
        var statePath = Path.Combine(dir, FileOfflineStateBackend.StateFileName);
        File.CreateSymbolicLink(statePath, target);
        var backend = new FileOfflineStateBackend(dir);

        Assert.Throws<StateTamperedException>(() => backend.Load());
        backend.Store([1, 2]);

        Assert.Null(new FileInfo(statePath).LinkTarget);
        Assert.Equal([1, 2], backend.Load());
        Assert.Equal([7], File.ReadAllBytes(target));
    }

    [Fact]
    public void ASymbolicLinkAtTheStatePathIsRecoveredByAnActivationRequest()
    {
        var dir = Path.Combine(_root, "recover");
        Directory.CreateDirectory(dir);
        File.CreateSymbolicLink(Path.Combine(dir, FileOfflineStateBackend.StateFileName), Path.Combine(_root, "nowhere"));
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

        Assert.Throws<StateTamperedException>(() => h.Activator.Status());
        var request = h.Activator.CreateRequest(OfflineRequestKind.Activate);
        h.Activator.ImportBundle(h.Answer(request));

        Assert.Equal(OfflineStatusState.Installed, h.Activator.Status().State);
    }

    [Fact]
    public void ADirectoryAtTheStatePathIsNeverRecoveredByDeletingIt()
    {
        var dir = Path.Combine(_root, "dir");
        var statePath = Path.Combine(dir, FileOfflineStateBackend.StateFileName);
        Directory.CreateDirectory(statePath);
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

        var ex = Assert.Throws<IOException>(() => h.Activator.CreateRequest(OfflineRequestKind.Activate));

        Assert.Contains(statePath, ex.Message, StringComparison.Ordinal);
        Assert.True(Directory.Exists(statePath));
    }

    [Fact]
    public async Task APipeAtTheStatePathIsRefusedWithoutBlockingAndNeverDeleted()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        var dir = Path.Combine(_root, "fifo");
        Directory.CreateDirectory(dir);
        var statePath = Path.Combine(dir, FileOfflineStateBackend.StateFileName);
        using (var mkfifo = System.Diagnostics.Process.Start(new ProcessStartInfo("mkfifo", statePath) { UseShellExecute = false }))
        {
            Assert.NotNull(mkfifo);
            await mkfifo.WaitForExitAsync();
            Assert.Equal(0, mkfifo.ExitCode);
        }

        var backend = new FileOfflineStateBackend(dir);
        var load = Task.Run(() => Assert.Throws<StateTamperedException>(() => backend.Load()));
        await load.WaitAsync(TimeSpan.FromSeconds(10));
        var store = Assert.Throws<IOException>(() => backend.Store([1]));

        Assert.Contains(statePath, store.Message, StringComparison.Ordinal);
        Assert.True(File.Exists(statePath));
    }

    [Fact]
    public void AnEmptyRegularFileIsReadAsEmpty()
    {
        var dir = Path.Combine(_root, "empty");
        Directory.CreateDirectory(dir);
        File.WriteAllBytes(Path.Combine(dir, FileOfflineStateBackend.StateFileName), []);

        Assert.Empty(new FileOfflineStateBackend(dir).Load()!);
    }

    [Fact]
    public void ARelativeDirectoryIsMadeAbsoluteWhenTheBackendIsBuilt()
    {
        var backend = new FileOfflineStateBackend(Path.Combine("relative", "state"));

        Assert.True(Path.IsPathRooted(backend.StatePath));
        Assert.Equal(Path.Combine(Directory.GetCurrentDirectory(), "relative", "state", FileOfflineStateBackend.StateFileName), backend.StatePath);
    }

    [Fact]
    public void TheLockWaitIsBoundedByTheClockEvenWhenSleepingDoesNothing()
    {
        var dir = Path.Combine(_root, "deadline");
        var sleeps = 0;
        var held = new FileOfflineStateBackend(dir).AcquireLock();
        var impatient = new FileOfflineStateBackend(dir, TimeProvider.System, _ => sleeps++, () => false) { LockWait = TimeSpan.FromMilliseconds(200) };
        var watch = Stopwatch.StartNew();

        using (held)
        {
            Assert.Throws<IOException>(() => impatient.AcquireLock());
        }

        Assert.InRange(watch.Elapsed, TimeSpan.FromMilliseconds(150), TimeSpan.FromSeconds(10));
        Assert.True(sleeps > 0, "every retry sleeps");
    }

    [Fact]
    public void ASymbolicLinkAtTheLockPathIsRefusedAtOnceAndItsTargetIsNotTouched()
    {
        var dir = Path.Combine(_root, "lock-link");
        Directory.CreateDirectory(dir);
        var target = Path.Combine(_root, "elsewhere.bin");
        File.WriteAllBytes(target, [5]);
        File.CreateSymbolicLink(Path.Combine(dir, FileOfflineStateBackend.LockFileName), target);
        var backend = new FileOfflineStateBackend(dir) { LockWait = TimeSpan.FromSeconds(30) };
        var watch = Stopwatch.StartNew();

        var ex = Assert.Throws<IOException>(() => backend.AcquireLock());

        Assert.Contains(FileOfflineStateBackend.LockFileName, ex.Message, StringComparison.Ordinal);
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(5));
        Assert.Equal([5], File.ReadAllBytes(target));
    }

    [Fact]
    public void ADirectoryAtTheLockPathIsRefusedAtOnceAndNeverDeleted()
    {
        var dir = Path.Combine(_root, "lock-dir");
        var lockPath = Path.Combine(dir, FileOfflineStateBackend.LockFileName);
        Directory.CreateDirectory(lockPath);
        var backend = new FileOfflineStateBackend(dir) { LockWait = TimeSpan.FromSeconds(30) };
        var watch = Stopwatch.StartNew();

        Assert.Throws<IOException>(() => backend.AcquireLock());

        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(5));
        Assert.True(Directory.Exists(lockPath));
    }

    [Fact]
    public async Task APipeAtTheLockPathIsRefusedWithoutBlocking()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        var dir = Path.Combine(_root, "lock-fifo");
        Directory.CreateDirectory(dir);
        var lockPath = Path.Combine(dir, FileOfflineStateBackend.LockFileName);
        using (var mkfifo = System.Diagnostics.Process.Start(new ProcessStartInfo("mkfifo", lockPath) { UseShellExecute = false }))
        {
            Assert.NotNull(mkfifo);
            await mkfifo.WaitForExitAsync();
            Assert.Equal(0, mkfifo.ExitCode);
        }

        var backend = new FileOfflineStateBackend(dir);

        await Task.Run(() => Assert.Throws<IOException>(() => backend.AcquireLock())).WaitAsync(TimeSpan.FromSeconds(10));

        Assert.True(File.Exists(lockPath));
    }

    [Fact]
    public void TheLockFileIsCreatedPrivateInANewStateDirectory()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        var dir = Path.Combine(_root, "lock-mode");

        new FileOfflineStateBackend(dir).AcquireLock().Dispose();

        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(Path.Combine(dir, FileOfflineStateBackend.LockFileName)));
    }

    [Fact]
    public void ALockIsFreeAgainOnceTheHolderLetsGo()
    {
        var dir = Path.Combine(_root, "relock");
        var backend = new FileOfflineStateBackend(dir);

        backend.AcquireLock().Dispose();

        backend.AcquireLock().Dispose();
    }
}

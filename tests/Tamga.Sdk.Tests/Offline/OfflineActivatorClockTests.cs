using Tamga.Sdk.Checkout;
using Tamga.Sdk.Models;
using Tamga.Sdk.Offline;
using Tamga.Sdk.Testing;
using Tamga.Sdk.Tests.Support;
using Xunit;

namespace Tamga.Sdk.Tests.Offline;

/// <summary>Trusted time, the rollback check, the high-water mark and everything the import decides from the clock.</summary>
public sealed class OfflineActivatorClockTests
{
    private const long Start = OfflineHarness.Start;
    private const long Day = 24 * 3600;

    private static OfflineHarness Installed(Func<OfflineConfig, OfflineConfig>? configure = null)
    {
        var h = new OfflineHarness(configure: configure);
        h.Activate();
        return h;
    }

    private static OfflineConfig WithTolerance(OfflineConfig c, TimeSpan tolerance) => new()
    {
        AccountId = c.AccountId,
        ProductId = c.ProductId,
        LicenseKey = c.LicenseKey,
        Fingerprint = c.Fingerprint,
        TrustedKeys = c.TrustedKeys,
        State = c.State,
        TimeProvider = c.TimeProvider,
        RollbackTolerance = tolerance,
    };

    [Fact]
    public void TrustedNowIsTheSystemClockWhenNothingWasSeen()
    {
        var h = new OfflineHarness();

        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(Start), h.Activator.TrustedNow());
    }

    [Fact]
    public void TheClockMayFallBehindByTheToleranceButNotMore()
    {
        var h = Installed();
        h.Clock.Unix = Start + 1000;
        h.Activator.VerifyInstalled();

        h.Clock.Unix = Start + 1000 - 300;
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(Start + 1000), h.Activator.TrustedNow());
        h.Activator.VerifyInstalled();

        h.Clock.Unix = Start + 1000 - 301;
        var ex = Assert.Throws<ClockRollbackException>(() => h.Activator.VerifyInstalled());
        Assert.Equal("CLOCK_ROLLBACK", ex.Code);
        Assert.Equal(Start + 699, ex.SystemNow);
        Assert.Equal(Start + 1000, ex.HighWater);
        Assert.Throws<ClockRollbackException>(() => h.Activator.TrustedNow());
    }

    [Fact]
    public void TheToleranceIsConfigurable()
    {
        var h = Installed(c => WithTolerance(c, TimeSpan.FromSeconds(60)));
        h.Clock.Unix = Start + 1000;
        h.Activator.VerifyInstalled();

        h.Clock.Unix = Start + 940;
        h.Activator.VerifyInstalled();
        h.Clock.Unix = Start + 939;

        Assert.Throws<ClockRollbackException>(() => h.Activator.VerifyInstalled());
    }

    [Fact]
    public void TheMarkIsPersistedAtMostOncePerMinute()
    {
        var h = Installed();
        var writes = h.Backend.Stores;

        h.Clock.Unix = Start + 59;
        h.Activator.VerifyInstalled();
        Assert.Equal(writes, h.Backend.Stores);

        h.Clock.Unix = Start + 60;
        h.Activator.VerifyInstalled();
        Assert.Equal(writes + 1, h.Backend.Stores);
        Assert.Equal(Start + 60, h.Peek().HighWater);

        h.Clock.Unix = Start + 119;
        h.Activator.VerifyInstalled();
        Assert.Equal(writes + 1, h.Backend.Stores);
        h.Clock.Unix = Start + 120;
        h.Activator.VerifyInstalled();
        Assert.Equal(writes + 2, h.Backend.Stores);
    }

    [Fact]
    public void AMarkThatWasNotPersistedStillCatchesARollbackInThisProcess()
    {
        var h = Installed();
        h.Clock.Unix = Start + 50;
        h.Activator.VerifyInstalled();
        Assert.Equal(Start, h.Peek().HighWater);

        h.Clock.Unix = Start + 50 - 301;

        Assert.Throws<ClockRollbackException>(() => h.Activator.VerifyInstalled());
        // A restart only knows what was persisted: that is the price of writing the mark at most once a minute.
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(Start), new OfflineActivator(h.Config).TrustedNow());
    }

    [Fact]
    public void AFailedWriteOfTheMarkFailsVerificationClosed()
    {
        var h = Installed();
        h.Clock.Unix = Start + 60;
        h.Backend.FailStores = true;

        Assert.Throws<IOException>(() => h.Activator.VerifyInstalled());
    }

    [Fact]
    public void VerifyInstalledNeedsAnInstalledBundle()
    {
        var h = new OfflineHarness();

        Assert.Equal("STATE_MISSING", Assert.Throws<StateMissingException>(() => h.Activator.VerifyInstalled()).Code);
        h.Activator.CreateRequest(OfflineRequestKind.Activate);
        Assert.Throws<StateMissingException>(() => h.Activator.VerifyInstalled());
    }

    [Fact]
    public void AnExpiredBundleFailsOnceTheGraceIsOver()
    {
        var h = Installed();

        h.Clock.Unix = Start + 3600 + 60;
        h.Activator.VerifyInstalled();
        h.Clock.Unix = Start + 3600 + 61;

        Assert.Throws<LicenseFileExpiredException>(() => h.Activator.VerifyInstalled());
    }

    [Fact]
    public void TheHighWaterMarkJudgesExpiryWhenTheClockIsBehindByLessThanTheTolerance()
    {
        var h = Installed();
        h.Seed(h.Peek() with { HighWater = Start + 3700 });
        h.Clock.Unix = Start + 3500;

        // The system clock alone would still accept the files; the mark says time has already passed their expiry.
        Assert.Throws<LicenseFileExpiredException>(() => h.Activator.VerifyInstalled());
    }

    [Fact]
    public void ABundleIssuedMoreThanAMinuteAheadOfTheClockIsNotYetValid()
    {
        var h = new OfflineHarness();
        var request = h.Activator.CreateRequest(OfflineRequestKind.Activate);

        var ex = Assert.Throws<FileNotYetValidException>(() => h.Activator.ImportBundle(h.Answer(request, new TestOfflineBundleOptions { IssuedAt = DateTimeOffset.FromUnixTimeSeconds(Start + 61) })));

        Assert.Equal(Start + 61, ex.IssuedAt);
        Assert.Equal(OfflineStatusState.Pending, h.Activator.Status().State);
    }

    [Fact]
    public void ABundleIssuedAMinuteAheadImportsAndRaisesTheMark()
    {
        var h = new OfflineHarness();
        var request = h.Activator.CreateRequest(OfflineRequestKind.Activate);

        h.Activator.ImportBundle(h.Answer(request, new TestOfflineBundleOptions { IssuedAt = DateTimeOffset.FromUnixTimeSeconds(Start + 60) }));

        Assert.Equal(Start + 60, h.Peek().HighWater);
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(Start + 60), h.Activator.TrustedNow());
    }

    [Fact]
    public void ImportingARenewalRecoversFromAStuckRollback()
    {
        var h = Installed();
        h.Seed(h.Peek() with { HighWater = Start + (10 * Day) });
        h.Clock.Unix = Start + 100;
        Assert.Throws<ClockRollbackException>(() => h.Activator.VerifyInstalled());

        var request = h.Activator.CreateRequest(OfflineRequestKind.Renew);
        h.Activator.ImportBundle(h.Answer(request));

        Assert.Equal(Start + 100, h.Peek().HighWater);
        h.Activator.VerifyInstalled();
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(Start + 100), h.Activator.TrustedNow());
    }

    [Fact]
    public void AnImportJudgesTheFilesAtTheLaterOfTheClockAndTheBundle()
    {
        var h = new OfflineHarness();
        var request = h.Activator.CreateRequest(OfflineRequestKind.Activate);

        // The files expire a minute and a bit before the clock: only the bundle's own iat keeps the import honest.
        var bundle = h.Answer(request, new TestOfflineBundleOptions { IssuedAt = DateTimeOffset.FromUnixTimeSeconds(Start - 100), Ttl = TimeSpan.FromSeconds(10) });

        Assert.Throws<LicenseFileExpiredException>(() => h.Activator.ImportBundle(bundle));
    }

    [Fact]
    public void AnInstalledBundleStillVerifiesWithAKeyThatIsNowRetired()
    {
        var h = Installed();
        var retired = new SigningKeySet([h.Key.ToSigningKey(retired: true)]);

        var later = new OfflineActivator(new OfflineConfig
        {
            AccountId = h.Config.AccountId,
            ProductId = h.Config.ProductId,
            LicenseKey = h.Config.LicenseKey,
            Fingerprint = h.Config.Fingerprint,
            TrustedKeys = retired,
            State = h.Backend,
            TimeProvider = h.Clock,
        });

        Assert.Equal(TestDefaults.LicenseId, later.VerifyInstalled().License.License.Id);
    }

    [Fact]
    public void AnInstalledBundleDoesNotVerifyWithoutItsSigningKey()
    {
        var h = Installed();
        var other = new SigningKeySet([TestSigningKey.Generate().ToSigningKey()]);

        var later = new OfflineActivator(new OfflineConfig
        {
            AccountId = h.Config.AccountId,
            ProductId = h.Config.ProductId,
            LicenseKey = h.Config.LicenseKey,
            Fingerprint = h.Config.Fingerprint,
            TrustedKeys = other,
            State = h.Backend,
            TimeProvider = h.Clock,
        });

        Assert.Throws<OfflineBundleInvalidException>(() => later.VerifyInstalled());
    }

    [Fact]
    public void ABundleInstalledByAnotherAccountConfigurationIsRefused()
    {
        var h = Installed();

        var other = new OfflineActivator(new OfflineConfig
        {
            AccountId = Guid.Parse("01936f3e-0000-7000-8000-00000000a777"),
            ProductId = h.Config.ProductId,
            LicenseKey = h.Config.LicenseKey,
            Fingerprint = h.Config.Fingerprint,
            TrustedKeys = h.Config.TrustedKeys,
            State = h.Backend,
            TimeProvider = h.Clock,
        });

        // The record was sealed for the other account, so it does not even open.
        Assert.Throws<StateTamperedException>(() => other.VerifyInstalled());
    }
}

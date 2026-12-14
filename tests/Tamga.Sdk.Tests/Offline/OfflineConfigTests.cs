using Tamga.Sdk.Checkout;
using Tamga.Sdk.Offline;
using Tamga.Sdk.Testing;
using Tamga.Sdk.Tests.Support;
using Xunit;

namespace Tamga.Sdk.Tests.Offline;

/// <summary>What <see cref="OfflineActivator"/> refuses to be built from.</summary>
public sealed class OfflineConfigTests
{
    private static OfflineConfig Base(Func<OfflineConfig, OfflineConfig>? change = null)
    {
        var key = TestSigningKey.FromSeed(new byte[32].Select((_, i) => (byte)(i + 3)).ToArray());
        var config = new OfflineConfig
        {
            AccountId = TestDefaults.AccountId,
            ProductId = TestDefaults.ProductId,
            LicenseKey = TestDefaults.LicenseKey,
            Fingerprint = TestDefaults.Fingerprint,
            TrustedKeys = TestSigningKey.CreateKeySet(key),
            State = new MemoryOfflineStateBackend(),
        };
        return change?.Invoke(config) ?? config;
    }

    private static OfflineConfig With(OfflineConfig c, Guid? account = null, Guid? product = null, string? licenseKey = null, string? fingerprint = null,
        bool noFingerprint = false, HardwareFingerprint? detected = null, SigningKeySet? keys = null, TimeSpan? tolerance = null, string? pageBaseUrl = null, Guid? licenseId = null) => new()
        {
            AccountId = account ?? c.AccountId,
            ProductId = product ?? c.ProductId,
            LicenseKey = licenseKey ?? c.LicenseKey,
            Fingerprint = noFingerprint ? null : fingerprint ?? c.Fingerprint,
            DetectedFingerprint = detected,
            TrustedKeys = keys ?? c.TrustedKeys,
            State = c.State,
            RollbackTolerance = tolerance ?? c.RollbackTolerance,
            PageBaseUrl = pageBaseUrl,
            LicenseId = licenseId,
        };

    [Fact]
    public void AGoodConfigurationBuilds() => Assert.NotNull(new OfflineActivator(Base()));

    [Fact]
    public void ANullConfigurationIsRefused() => Assert.Throws<ArgumentNullException>(() => new OfflineActivator(null!));

    [Theory]
    [InlineData(59, false)]
    [InlineData(60, true)]
    [InlineData(3600, true)]
    [InlineData(3601, false)]
    public void TheToleranceRangeIsSixtyToThirtySixHundredSeconds(int seconds, bool accepted)
    {
        var config = Base(c => With(c, tolerance: TimeSpan.FromSeconds(seconds)));

        if (accepted)
        {
            Assert.NotNull(new OfflineActivator(config));
        }
        else
        {
            Assert.Equal("OFFLINE_CONFIG_INVALID", Assert.Throws<OfflineConfigurationException>(() => new OfflineActivator(config)).Code);
        }
    }

    [Fact]
    public void EmptyIdsAreRefused()
    {
        Assert.Throws<OfflineConfigurationException>(() => new OfflineActivator(Base(c => With(c, account: Guid.Empty))));
        Assert.Throws<OfflineConfigurationException>(() => new OfflineActivator(Base(c => With(c, product: Guid.Empty))));
        Assert.Throws<OfflineConfigurationException>(() => new OfflineActivator(Base(c => With(c, licenseId: Guid.Empty))));
    }

    [Fact]
    public void ALicenseKeyIsRequired() =>
        Assert.Throws<OfflineConfigurationException>(() => new OfflineActivator(Base(c => With(c, licenseKey: string.Empty))));

    [Fact]
    public void AnEmptyKeySetIsRefused() =>
        Assert.Throws<OfflineConfigurationException>(() => new OfflineActivator(Base(c => With(c, keys: SigningKeySet.Empty))));

    [Fact]
    public void ExactlyOneKindOfFingerprintIsRequired()
    {
        var detected = MachineFingerprint.Detect(TestDefaults.AccountId, new HardwareFingerprintOptions());

        Assert.Throws<OfflineConfigurationException>(() => new OfflineActivator(Base(c => With(c, noFingerprint: true))));
        Assert.Throws<OfflineConfigurationException>(() => new OfflineActivator(Base(c => With(c, detected: detected))));
        Assert.NotNull(new OfflineActivator(Base(c => With(c, noFingerprint: true, detected: detected))));
    }

    [Theory]
    [InlineData("")]
    [InlineData("has\0nul")]
    public void AnUnusableFingerprintIsRefused(string fingerprint) =>
        Assert.Throws<OfflineConfigurationException>(() => new OfflineActivator(Base(c => With(c, fingerprint: fingerprint))));

    [Fact]
    public void AFingerprintOfTwoHundredFiftyFiveBytesIsTheLargestAccepted()
    {
        Assert.NotNull(new OfflineActivator(Base(c => With(c, fingerprint: new string('f', 255)))));
        Assert.Throws<OfflineConfigurationException>(() => new OfflineActivator(Base(c => With(c, fingerprint: new string('f', 256)))));
    }

    [Theory]
    [InlineData("https://console.example.com", true)]
    [InlineData("http://localhost:3000/", true)]
    [InlineData("https://console.example.com/base", true)]
    [InlineData("ftp://console.example.com", false)]
    [InlineData("console.example.com", false)]
    [InlineData("https://user:pass@console.example.com", false)]
    [InlineData("https://console.example.com?x=1", false)]
    [InlineData("https://console.example.com/#frag", false)]
    public void ThePageBaseUrlMustBeAPlainHttpUrl(string url, bool accepted)
    {
        var config = Base(c => With(c, pageBaseUrl: url));

        if (accepted)
        {
            Assert.NotNull(new OfflineActivator(config));
        }
        else
        {
            Assert.Throws<OfflineConfigurationException>(() => new OfflineActivator(config));
        }
    }

    [Fact]
    public void ThePageUrlHasNoDoubleSlash()
    {
        var activator = new OfflineActivator(Base(c => With(c, pageBaseUrl: "https://console.example.com/")));

        var url = activator.CreateRequest(OfflineRequestKind.Activate).Url!;

        Assert.StartsWith($"https://console.example.com/{TestDefaults.AccountId:D}/activate#r=tor1.", url, StringComparison.Ordinal);
    }

    [Fact]
    public void ToStringHidesTheSecrets()
    {
        var text = Base().ToString();

        Assert.DoesNotContain(TestDefaults.LicenseKey, text, StringComparison.Ordinal);
        Assert.DoesNotContain(TestDefaults.Fingerprint, text, StringComparison.Ordinal);
        Assert.Contains(TestDefaults.AccountId.ToString("D"), text, StringComparison.Ordinal);
    }

    [Fact]
    public void WithoutAStateBackendTheDefaultFileBackendIsUsedLazily()
    {
        // Building does not touch the disk, so this must not create anything or fail on a read-only home.
        var config = new OfflineConfig
        {
            AccountId = Guid.NewGuid(),
            ProductId = Guid.NewGuid(),
            LicenseKey = "k",
            Fingerprint = "f",
            TrustedKeys = TestSigningKey.CreateKeySet(TestSigningKey.Generate()),
        };

        var activator = new OfflineActivator(config);

        Assert.Equal(OfflineStatusState.None, activator.Status().State);
        Assert.False(Directory.Exists(FileOfflineStateBackend.DefaultDirectory(config.AccountId, config.ProductId)));
    }

    [Fact]
    public void TheClockDefaultsToTheSystemClock()
    {
        var activator = new OfflineActivator(Base());

        var now = DateTimeOffset.UtcNow;

        Assert.InRange(activator.TrustedNow(), now.AddSeconds(-5), now.AddSeconds(5));
    }

    [Fact]
    public void TheResultsOfAnImportDescribeTheBundle()
    {
        var h = new OfflineHarness();
        var request = h.Activator.CreateRequest(OfflineRequestKind.Activate);

        var verified = h.Activator.ImportBundle(h.Answer(request));

        Assert.Equal(h.Key.KeyId, verified.Bundle.KeyId);
        Assert.NotNull(verified.License.License);
        Assert.NotNull(verified.Machine.Machine);
    }
}

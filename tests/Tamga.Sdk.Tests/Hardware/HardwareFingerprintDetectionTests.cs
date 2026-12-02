using Xunit;

namespace Tamga.Sdk.Tests.Hardware;

public class HardwareFingerprintDetectionTests
{
    private static readonly Guid Account = Guid.Parse("3f2b8c1e-9d4a-4e6f-a1b2-c3d4e5f60718");

    [Fact]
    public void APlatformWithNoBinding_ReadsNothing_EverySourceIsNotOnThisPlatform()
    {
        foreach (var platform in new[] { HardwarePlatform.Other, HardwarePlatform.Ios, HardwarePlatform.Android })
        {
            var reader = HardwareFingerprintDetection.ReaderFor(platform);

            foreach (var source in Enum.GetValues<HardwareFingerprintSource>())
            {
                Assert.Equal("reason:not-on-this-platform", HardwareVectors.Describe(reader.Read(source)));
            }
        }
    }

    [Fact]
    public void TheCurrentPlatform_GetsItsOwnReader()
    {
        var reader = HardwareFingerprintDetection.ReaderFor(HardwareDetector.CurrentPlatform);

        Assert.Equal(
            HardwareDetector.CurrentPlatform switch
            {
                HardwarePlatform.Windows => typeof(WindowsHardwareReader),
                HardwarePlatform.MacOs => typeof(MacOsHardwareReader),
                HardwarePlatform.Linux => typeof(LinuxHardwareReader),
                _ => reader.GetType(),
            },
            reader.GetType());
    }

    [Fact]
    public void AMismatchedPlatformThisHostCannotRun_FallsBackToNothingReadable()
    {
        // Asking for the reader of an OS this host is not: it must not call into its native bindings.
        var foreign = OperatingSystem.IsWindows() ? HardwarePlatform.MacOs : HardwarePlatform.Windows;

        var reader = HardwareFingerprintDetection.ReaderFor(foreign);

        Assert.Equal("reason:not-on-this-platform", HardwareVectors.Describe(reader.Read(HardwareFingerprintSource.OsMachineId)));
    }

    [Fact]
    public void TheClient_DetectsWithItsConfiguredAccount_OrRefusesASlug()
    {
        using var slugged = new TamgaClient(new TamgaClientOptions { AccountId = "acme-corp", BaseUrl = "https://api.tamga.test" });
        Assert.Throws<InvalidFingerprintNamespaceException>(() => slugged.DetectFingerprint());

        using var client = new TamgaClient(new TamgaClientOptions { AccountId = Account.ToString("D"), BaseUrl = "https://api.tamga.test" });
        var fromConfig = Try(() => client.DetectFingerprint());
        var fromGuid = Try(() => client.DetectFingerprint(Account));
        var direct = Try(() => MachineFingerprint.Detect(Account));

        Assert.Equal(direct, fromConfig);
        Assert.Equal(direct, fromGuid);
    }

    [Fact]
    public void AnUppercaseAccountInTheClientConfig_IsRefused_NeverLowercased()
    {
        using var client = new TamgaClient(new TamgaClientOptions { AccountId = Account.ToString("D").ToUpperInvariant(), BaseUrl = "https://api.tamga.test" });

        Assert.Throws<InvalidFingerprintNamespaceException>(() => client.DetectFingerprint());
    }

    private static string Try(Func<HardwareFingerprint> detect)
    {
        try
        {
            return detect().Value;
        }
        catch (NoUsableFingerprintSourceException ex)
        {
            return string.Join(";", ex.Tried);
        }
    }
}

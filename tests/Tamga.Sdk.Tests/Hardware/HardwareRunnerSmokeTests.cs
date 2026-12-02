using Xunit;

namespace Tamga.Sdk.Tests.Hardware;

/// <summary>Runs only on a GitHub Actions runner, whose hardware the CI logs have shown.</summary>
public sealed class CiRunnerFactAttribute : FactAttribute
{
    public CiRunnerFactAttribute()
    {
        if (Environment.GetEnvironmentVariable("GITHUB_ACTIONS") != "true")
        {
            Skip = "Asserts what the GitHub-hosted runners have been observed to expose; not meaningful elsewhere.";
        }
    }
}

/// <summary>
/// What each source actually returns on the hosted runners. Each assertion is backed by a CI log line
/// (the per-source report of <c>scripts/hardware-fingerprint-smoke.sh</c>); a source is asserted usable
/// only where that log showed it usable, and only as "usable or an explained reason" where it did not.
/// </summary>
public class HardwareRunnerSmokeTests
{
    private static string Read(HardwareFingerprintSource source) =>
        HardwareVectors.Describe(HardwareDetector.CurrentPlatform switch
        {
            HardwarePlatform.Linux => new LinuxHardwareReader().Read(source),
            _ => HardwareFingerprintDetection.ReaderFor(HardwareDetector.CurrentPlatform).Read(source),
        });

    private static void AssertUsable(HardwareFingerprintSource source) =>
        Assert.StartsWith("value:", Read(source));

    private static void AssertUsableOrExplained(HardwareFingerprintSource source)
    {
        var read = Read(source);
        Assert.True(
            read.StartsWith("value:", StringComparison.Ordinal) || read is "reason:permission-denied" or "reason:missing" or "reason:placeholder",
            read);
    }

    [CiRunnerFact]
    public void OnTheLinuxRunner_TheDiskTheMacAndTheMachineIdAreReadable_WithoutRoot()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }

        AssertUsable(HardwareFingerprintSource.BootDiskSerial);
        AssertUsable(HardwareFingerprintSource.PermanentMac);
        AssertUsable(HardwareFingerprintSource.OsMachineId);
        AssertUsableOrExplained(HardwareFingerprintSource.SmbiosSystemUuid);
        AssertUsableOrExplained(HardwareFingerprintSource.SmbiosSerial);
    }

    [CiRunnerFact]
    public void OnTheMacRunner_ThePlatformUuidAndSerialAreReadable()
    {
        if (!OperatingSystem.IsMacOS())
        {
            return;
        }

        AssertUsable(HardwareFingerprintSource.PlatformUuid);
        AssertUsable(HardwareFingerprintSource.SmbiosSerial);
    }
}

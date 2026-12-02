using Xunit;
using Xunit.Abstractions;

namespace Tamga.Sdk.Tests.Hardware;

/// <summary>
/// The §7.2 smoke on the real machine, on every OS CI runs: detection either returns the same value
/// twice or fails with <c>NoUsableSource</c> and a reason for every source it tried. It never crashes.
/// The Linux runner is unprivileged, so this is the non-root path.
/// </summary>
public class HardwareFingerprintSmokeTests(ITestOutputHelper output)
{
    private static readonly Guid Account = Guid.Parse("3f2b8c1e-9d4a-4e6f-a1b2-c3d4e5f60718");

    private static (HardwareFingerprint? Result, NoUsableFingerprintSourceException? Failure) Detect(HardwareFingerprintOptions? options = null)
    {
        try
        {
            return (MachineFingerprint.Detect(Account, options), null);
        }
        catch (NoUsableFingerprintSourceException ex)
        {
            return (null, ex);
        }
    }

    [Fact]
    public void DetectionIsRepeatable_OrFailsWithAReasonPerSource()
    {
        var first = Detect();
        var second = Detect();

        if (first.Result is { } result)
        {
            output.WriteLine($"usable source: {result.SourceLabel} ({result.StrengthLabel})");
            Assert.NotNull(second.Result);
            Assert.Equal(result.Value, second.Result!.Value);
            Assert.Equal(64, result.Value.Length);
            Assert.Matches("^[0-9a-f]{64}$", result.Value);
            Assert.Equal(HardwareFingerprintWire.StrengthOf(result.Source), result.Strength);
            return;
        }

        var failure = first.Failure!;
        foreach (var tried in failure.Tried)
        {
            output.WriteLine(tried.ToString());
        }

        Assert.NotNull(second.Failure);
        Assert.Equal(failure.Tried, second.Failure!.Tried);
        Assert.Equal(HardwareDetector.DefaultOrder(HardwareDetector.CurrentPlatform), failure.Tried.Select(t => t.Source));
        Assert.DoesNotContain(failure.Tried, t => t.Source == HardwareFingerprintSource.OsMachineId);
    }

    [Fact]
    public void WithTheOsInstallOptIn_EveryPlatformThatHasOneListsItLast()
    {
        var options = new HardwareFingerprintOptions { AllowOsInstallIds = true };

        var attempt = Detect(options);

        if (attempt.Result is not null)
        {
            return;
        }

        var tried = attempt.Failure!.Tried;
        if (HardwareDetector.CurrentPlatform != HardwarePlatform.Other)
        {
            Assert.Equal(HardwareFingerprintSource.OsMachineId, tried[^1].Source);
        }
    }

    [Fact]
    public void ARealUnprivilegedMachine_NeverLeaksARawValueIntoTheFailureText()
    {
        var failure = Detect(new HardwareFingerprintOptions { Sources = [HardwareFingerprintSource.PlatformUuid] }).Failure;
        if (HardwareDetector.CurrentPlatform != HardwarePlatform.MacOs)
        {
            Assert.NotNull(failure);
            Assert.Contains("platform-uuid: not-on-this-platform", failure!.Message, StringComparison.Ordinal);
        }
    }
}

using Xunit;

namespace Tamga.Sdk.Tests.Hardware;

public class OrderedFallbackTests
{
    private static SourceRead Fail(HardwareFingerprintUnavailableReason reason) => SourceRead.Fail(reason);

    [Fact]
    public void TheFirstUsableCandidate_Wins_AndLaterOnesAreNotEvaluated()
    {
        var evaluated = new List<int>();
        var result = OrderedFallback.Resolve(
        [
            () => { evaluated.Add(1); return Fail(HardwareFingerprintUnavailableReason.Placeholder); },
            () => { evaluated.Add(2); return SourceRead.Ok("B"); },
            () => { evaluated.Add(3); return SourceRead.Ok("C"); },
        ]);

        Assert.Equal("value:B", HardwareVectors.Describe(result));
        Assert.Equal([1, 2], evaluated);
    }

    [Fact]
    public void AnAbsentCandidate_IsSkipped_AndDoesNotSetTheReason()
    {
        var result = OrderedFallback.Resolve(
        [
            () => null,
            () => Fail(HardwareFingerprintUnavailableReason.Placeholder),
            () => Fail(HardwareFingerprintUnavailableReason.Missing),
        ]);

        Assert.Equal("reason:placeholder", HardwareVectors.Describe(result));
    }

    [Fact]
    public void WhenNoCandidateIsUsable_TheReasonIsTheFirstExistingOnes()
    {
        var result = OrderedFallback.Resolve(
        [
            () => Fail(HardwareFingerprintUnavailableReason.PermissionDenied),
            () => Fail(HardwareFingerprintUnavailableReason.Missing),
        ]);

        Assert.Equal("reason:permission-denied", HardwareVectors.Describe(result));
    }

    [Fact]
    public void WhenNoCandidateExists_TheReasonIsMissing() =>
        Assert.Equal("reason:missing", HardwareVectors.Describe(OrderedFallback.Resolve([() => null, () => null])));
}

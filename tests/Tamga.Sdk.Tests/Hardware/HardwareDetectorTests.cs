using Xunit;

namespace Tamga.Sdk.Tests.Hardware;

public class HardwareDetectorTests
{
    private const string Namespace = "0e8b7f0a-2c41-4a0e-9d3b-5a1f6c2d7e90";

    /// <summary>Answers from a fixed table and records the order it was asked in.</summary>
    private sealed class FakeReader(Dictionary<HardwareFingerprintSource, SourceRead> answers) : IHardwareSourceReader
    {
        public List<HardwareFingerprintSource> Asked { get; } = [];

        public SourceRead Read(HardwareFingerprintSource source)
        {
            Asked.Add(source);
            return answers.TryGetValue(source, out var read)
                ? read
                : SourceRead.Fail(HardwareFingerprintUnavailableReason.NotOnThisPlatform);
        }
    }

    private static FakeReader Reader(params (HardwareFingerprintSource Source, SourceRead Read)[] answers) =>
        new(answers.ToDictionary(a => a.Source, a => a.Read));

    [Theory]
    [InlineData((int)HardwarePlatform.Windows, new[] { 0, 1, 3, 4 })]
    [InlineData((int)HardwarePlatform.MacOs, new[] { 2, 1 })]
    [InlineData((int)HardwarePlatform.Linux, new[] { 3, 4 })]
    [InlineData((int)HardwarePlatform.Other, new int[0])]
    public void TheDefaultOrder_FollowsThePlatformTable_WithoutTheOsInstallTier(int platform, int[] expected) =>
        Assert.Equal(expected.Select(e => (HardwareFingerprintSource)e), HardwareDetector.DefaultOrder((HardwarePlatform)platform));

    [Fact]
    public void TheFirstUsableSource_Wins_AndLaterSourcesAreNotRead()
    {
        var reader = Reader(
            (HardwareFingerprintSource.BootDiskSerial, SourceRead.Fail(HardwareFingerprintUnavailableReason.Missing)),
            (HardwareFingerprintSource.PermanentMac, SourceRead.Ok("aa:bb:cc:dd:ee:ff")));

        var result = HardwareDetector.Detect(Namespace, null, HardwarePlatform.Linux, reader);

        Assert.Equal(HardwareFingerprintSource.PermanentMac, result.Source);
        Assert.Equal(HardwareFingerprintStrength.HardwareWeak, result.Strength);
        Assert.Equal(
            HardwareFingerprintHash.Compute(Namespace, HardwareFingerprintSource.PermanentMac, "aa:bb:cc:dd:ee:ff"),
            result.Value);
        Assert.Equal([HardwareFingerprintSource.BootDiskSerial, HardwareFingerprintSource.PermanentMac], reader.Asked);
    }

    [Fact]
    public void WhenEverySourceFails_TheErrorListsEachOneWithItsReason_InOrder()
    {
        var reader = Reader(
            (HardwareFingerprintSource.BootDiskSerial, SourceRead.Fail(HardwareFingerprintUnavailableReason.Missing)),
            (HardwareFingerprintSource.PermanentMac, SourceRead.Fail(HardwareFingerprintUnavailableReason.IoError, 5)));

        var ex = Assert.Throws<NoUsableFingerprintSourceException>(() =>
            HardwareDetector.Detect(Namespace, null, HardwarePlatform.Linux, reader));

        Assert.Equal(
            [
                new HardwareFingerprintUnavailable(HardwareFingerprintSource.BootDiskSerial, HardwareFingerprintUnavailableReason.Missing),
                new HardwareFingerprintUnavailable(HardwareFingerprintSource.PermanentMac, HardwareFingerprintUnavailableReason.IoError, 5),
            ],
            ex.Tried);
        Assert.Contains("AllowOsInstallIds", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void OsInstallIds_AreNotTried_UnlessTheCallerOptsIn()
    {
        var reader = Reader((HardwareFingerprintSource.OsMachineId, SourceRead.Ok("0123abcd")));

        Assert.Throws<NoUsableFingerprintSourceException>(() =>
            HardwareDetector.Detect(Namespace, null, HardwarePlatform.Linux, reader));
        Assert.DoesNotContain(HardwareFingerprintSource.OsMachineId, reader.Asked);
    }

    [Fact]
    public void WithTheOptIn_TheOsInstallTier_IsAppendedLast_AndReportedAsOsInstall()
    {
        var reader = Reader((HardwareFingerprintSource.OsMachineId, SourceRead.Ok("0123abcd")));

        var result = HardwareDetector.Detect(
            Namespace, new HardwareFingerprintOptions { AllowOsInstallIds = true }, HardwarePlatform.Linux, reader);

        Assert.Equal(HardwareFingerprintSource.OsMachineId, result.Source);
        Assert.Equal(HardwareFingerprintStrength.OsInstall, result.Strength);
        Assert.Equal(
            [HardwareFingerprintSource.BootDiskSerial, HardwareFingerprintSource.PermanentMac, HardwareFingerprintSource.OsMachineId],
            reader.Asked);
    }

    [Fact]
    public void PinningReplacesTheDefaultOrder_AndOnlyListedSourcesAreTried()
    {
        var reader = Reader((HardwareFingerprintSource.SmbiosSystemUuid, SourceRead.Ok("3f1c0c0a-0000-4000-8000-000000000001")));

        var result = HardwareDetector.Detect(
            Namespace,
            new HardwareFingerprintOptions { Sources = [HardwareFingerprintSource.SmbiosSystemUuid] },
            HardwarePlatform.Linux,
            reader);

        Assert.Equal(HardwareFingerprintSource.SmbiosSystemUuid, result.Source);
        Assert.Equal([HardwareFingerprintSource.SmbiosSystemUuid], reader.Asked);
    }

    [Fact]
    public void PinnedSources_AreTriedInTheGivenOrder()
    {
        var reader = Reader();

        Assert.Throws<NoUsableFingerprintSourceException>(() => HardwareDetector.Detect(
            Namespace,
            new HardwareFingerprintOptions { Sources = [HardwareFingerprintSource.PermanentMac, HardwareFingerprintSource.BootDiskSerial] },
            HardwarePlatform.Linux,
            reader));

        Assert.Equal([HardwareFingerprintSource.PermanentMac, HardwareFingerprintSource.BootDiskSerial], reader.Asked);
    }

    [Fact]
    public void PinningAnOsInstallId_WithoutTheOptIn_IsAUsageError_NotASilentSkip()
    {
        var reader = Reader((HardwareFingerprintSource.OsMachineId, SourceRead.Ok("0123abcd")));

        var ex = Assert.Throws<InvalidFingerprintOptionsException>(() => HardwareDetector.Detect(
            Namespace,
            new HardwareFingerprintOptions { Sources = [HardwareFingerprintSource.OsMachineId] },
            HardwarePlatform.Linux,
            reader));

        Assert.Equal("invalid-options", ex.Code);
        Assert.Contains("AllowOsInstallIds", ex.Message, StringComparison.Ordinal);
        Assert.Empty(reader.Asked);
    }

    [Fact]
    public void AnEmptyOrRepeatedOrUndefinedPin_IsInvalidOptions_BeforeAnyRead()
    {
        var reader = Reader((HardwareFingerprintSource.BootDiskSerial, SourceRead.Ok("S1")));

        foreach (var pin in new HardwareFingerprintSource[][]
        {
            [],
            [HardwareFingerprintSource.PermanentMac, HardwareFingerprintSource.PermanentMac],
            [HardwareFingerprintSource.BootDiskSerial, (HardwareFingerprintSource)99],
        })
        {
            var ex = Assert.Throws<InvalidFingerprintOptionsException>(() => HardwareDetector.Detect(
                Namespace, new HardwareFingerprintOptions { Sources = pin }, HardwarePlatform.Linux, reader));
            Assert.Equal("invalid-options", ex.Code);
        }

        Assert.Empty(reader.Asked);
    }

    [Fact]
    public void ABadNamespace_IsReportedBeforeABadPin()
    {
        Assert.Throws<InvalidFingerprintNamespaceException>(() => HardwareDetector.Detect(
            "slug", new HardwareFingerprintOptions { Sources = [] }, HardwarePlatform.Linux, Reader()));
    }

    [Fact]
    public void AValidLabelThatDoesNotExistOnThisPlatform_IsTried_NotAnOptionsError()
    {
        var reader = Reader();

        var ex = Assert.Throws<NoUsableFingerprintSourceException>(() => HardwareDetector.Detect(
            Namespace,
            new HardwareFingerprintOptions { Sources = [HardwareFingerprintSource.PlatformUuid] },
            HardwarePlatform.Linux,
            reader));

        Assert.Equal([HardwareFingerprintSource.PlatformUuid], reader.Asked);
        Assert.Equal(HardwareFingerprintUnavailableReason.NotOnThisPlatform, ex.Tried.Single().Reason);
        Assert.Null(ex.Reason);
    }

    [Fact]
    public void AnUnsupportedPlatform_HasNoSources_AndFailsWithNoUsableSource()
    {
        var reader = Reader();

        var ex = Assert.Throws<NoUsableFingerprintSourceException>(() =>
            HardwareDetector.Detect(Namespace, new HardwareFingerprintOptions { AllowOsInstallIds = true }, HardwarePlatform.Other, reader));

        Assert.Empty(ex.Tried);
        Assert.Empty(reader.Asked);
        Assert.Equal(HardwareFingerprintUnavailableReason.NotOnThisPlatform, ex.Reason);
        Assert.Contains("not-on-this-platform", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void ANonUuidNamespace_IsRefusedBeforeAnySourceIsRead()
    {
        var reader = Reader((HardwareFingerprintSource.BootDiskSerial, SourceRead.Ok("S1")));

        Assert.Throws<InvalidFingerprintNamespaceException>(() =>
            HardwareDetector.Detect("my-account-slug", null, HardwarePlatform.Linux, reader));
        Assert.Empty(reader.Asked);
    }

    [Fact]
    public void ARawValue_NeverAppearsInTheErrorOrTheResultFormatting()
    {
        const string raw = "SECRET-SERIAL-12345";
        var ok = HardwareDetector.Detect(
            Namespace, null, HardwarePlatform.Linux, Reader((HardwareFingerprintSource.BootDiskSerial, SourceRead.Ok(raw))));
        Assert.DoesNotContain(raw, ok.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(raw, ok.Value, StringComparison.Ordinal);
        Assert.DoesNotContain(raw, SourceRead.Ok(raw).ToString(), StringComparison.Ordinal);

        var ex = Assert.Throws<NoUsableFingerprintSourceException>(() => HardwareDetector.Detect(
            Namespace,
            null,
            HardwarePlatform.Linux,
            Reader((HardwareFingerprintSource.BootDiskSerial, SourceRead.Fail(HardwareFingerprintUnavailableReason.Placeholder)))));
        Assert.DoesNotContain(raw, ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void ADetectionIsRepeatable_TheSameReadsGiveTheSameValue()
    {
        FakeReader Make() => Reader((HardwareFingerprintSource.BootDiskSerial, SourceRead.Ok("S1")));

        Assert.Equal(
            HardwareDetector.Detect(Namespace, null, HardwarePlatform.Linux, Make()).Value,
            HardwareDetector.Detect(Namespace, null, HardwarePlatform.Linux, Make()).Value);
    }

    [Fact]
    public void TheNamespace_SeparatesVendors_SoOneMachineHasADifferentValueForEach()
    {
        var reader = () => Reader((HardwareFingerprintSource.BootDiskSerial, SourceRead.Ok("S1")));

        var a = HardwareDetector.Detect(Namespace, null, HardwarePlatform.Linux, reader());
        var b = HardwareDetector.Detect("11111111-2222-4333-8444-555555555555", null, HardwarePlatform.Linux, reader());

        Assert.NotEqual(a.Value, b.Value);
    }
}

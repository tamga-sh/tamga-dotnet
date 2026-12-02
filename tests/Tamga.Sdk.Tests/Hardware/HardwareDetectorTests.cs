using System.Text.Json;
using Xunit;
using Xunit.Abstractions;

namespace Tamga.Sdk.Tests.Hardware;

public class HardwareDetectorTests(ITestOutputHelper output)
{
    private const string Namespace = "0e8b7f0a-2c41-4a0e-9d3b-5a1f6c2d7e90";

    private static bool Expressible(JsonElement vector) => HardwareVectors.TryReadPin(vector.GetProperty("sources"), out _);

    public static TheoryData<string> VectorCases { get; } = HardwareVectors.Names("detector.json", where: Expressible);

    /// <summary>
    /// The vector's mock reader: a result per reader key, and a failure for any key that is not listed
    /// ("a key that is not listed must never be read"). On Windows <c>smbios-serial</c> has no reader of
    /// its own: it is the ordered fallback of <c>smbios-system-serial</c> then <c>smbios-board-serial</c>.
    /// </summary>
    private sealed class VectorReader(HardwarePlatform platform, JsonElement readers) : IHardwareSourceReader
    {
        public int Reads { get; private set; }

        /// <summary>Reader keys read although the vector does not list them. Recorded, not asserted inline: the detector turns an exception from a reader into an io-error attempt, which would hide an inline assertion.</summary>
        public List<string> Unlisted { get; } = [];

        public SourceRead Read(HardwareFingerprintSource source)
        {
            if (platform == HardwarePlatform.Windows && source == HardwareFingerprintSource.SmbiosSerial)
            {
                return OrderedFallback.Resolve([() => ReadKey("smbios-system-serial"), () => ReadKey("smbios-board-serial")]);
            }

            return ReadKey(HardwareFingerprintWire.Label(source))!.Value;
        }

        private SourceRead? ReadKey(string key)
        {
            Reads++;
            if (!readers.TryGetProperty(key, out var result))
            {
                Unlisted.Add(key);
                return SourceRead.Fail(HardwareFingerprintUnavailableReason.IoError);
            }

            return HardwareVectors.ToRead(result);
        }
    }

    [Theory]
    [MemberData(nameof(VectorCases))]
    public void TheDetector_MatchesTheVectors(string name)
    {
        var vector = HardwareVectors.Case("detector.json", name);
        var platform = HardwareVectors.ParsePlatform(vector.GetProperty("platform").GetString()!);
        HardwareVectors.TryReadPin(vector.GetProperty("sources"), out var pin);
        var options = new HardwareFingerprintOptions { Sources = pin, AllowOsInstallIds = vector.GetProperty("allow_os_install_ids").GetBoolean() };
        var reader = new VectorReader(platform, vector.GetProperty("readers"));
        var ns = vector.GetProperty("namespace").GetString()!;
        var expect = vector.GetProperty("expect");

        if (expect.TryGetProperty("fingerprint", out var fingerprint))
        {
            var result = HardwareDetector.Detect(ns, options, platform, reader);
            Assert.Equal(fingerprint.GetString(), result.Value);
            Assert.Equal(expect.GetProperty("source").GetString(), result.SourceLabel);
            Assert.Equal(expect.GetProperty("strength").GetString(), result.StrengthLabel);
            Assert.Empty(reader.Unlisted);
            return;
        }

        switch (expect.GetProperty("error").GetString())
        {
            case "no-usable-source":
                var ex = Assert.Throws<NoUsableFingerprintSourceException>(() => HardwareDetector.Detect(ns, options, platform, reader));
                Assert.Equal(
                    expect.GetProperty("reasons").EnumerateArray().Select(r => $"{r.GetProperty("source").GetString()}={r.GetProperty("reason").GetString()}"),
                    ex.Tried.Select(t => $"{HardwareFingerprintWire.Label(t.Source)}={HardwareFingerprintWire.Label(t.Reason)}"));
                if (expect.TryGetProperty("reason", out var reason))
                {
                    Assert.Equal("not-on-this-platform", reason.GetString());
                    Assert.Empty(ex.Tried);
                    Assert.Equal(HardwareFingerprintUnavailableReason.NotOnThisPlatform, ex.Reason);
                }

                break;
            case "invalid-namespace":
                Assert.Throws<InvalidFingerprintNamespaceException>(() => HardwareDetector.Detect(ns, options, platform, reader));
                Assert.Equal(expect.GetProperty("reads").GetInt32(), reader.Reads);
                break;
            case "invalid-options":
                Assert.Throws<InvalidFingerprintOptionsException>(() => HardwareDetector.Detect(ns, options, platform, reader));
                Assert.Equal(expect.GetProperty("reads").GetInt32(), reader.Reads);
                break;
            case var other:
                Assert.Fail($"Unknown expected error '{other}'.");
                break;
        }

        Assert.Empty(reader.Unlisted);
    }

    private sealed class ThrowingReader(Exception exception) : IHardwareSourceReader
    {
        public SourceRead Read(HardwareFingerprintSource source) => throw exception;
    }

    [Theory]
    [InlineData(typeof(DllNotFoundException))]
    [InlineData(typeof(EntryPointNotFoundException))]
    [InlineData(typeof(InvalidOperationException))]
    [InlineData(typeof(UnauthorizedAccessException))]
    public void AReaderThatThrows_IsAnIoErrorAttempt_NeverItsMessage(Type exceptionType)
    {
        var thrown = (Exception)Activator.CreateInstance(exceptionType, "RAWSECRET-7Q3Z native detail")!;

        var ex = Assert.Throws<NoUsableFingerprintSourceException>(() => HardwareDetector.Detect(
            Namespace, null, HardwarePlatform.Linux, new ThrowingReader(thrown)));

        Assert.Equal(
            [
                new HardwareFingerprintUnavailable(HardwareFingerprintSource.BootDiskSerial, HardwareFingerprintUnavailableReason.IoError),
                new HardwareFingerprintUnavailable(HardwareFingerprintSource.PermanentMac, HardwareFingerprintUnavailableReason.IoError),
            ],
            ex.Tried);
        Assert.DoesNotContain("RAWSECRET", ex.ToString(), StringComparison.Ordinal);
        Assert.Null(ex.InnerException);
    }

    [Fact]
    public void ARealSourceStillWins_AfterAnEarlierReaderThrew()
    {
        var reader = new FakeReader(new Dictionary<HardwareFingerprintSource, SourceRead>
        {
            [HardwareFingerprintSource.PermanentMac] = SourceRead.Ok("aa:bb:cc:dd:ee:ff"),
        });
        var throwing = new SwitchingReader(HardwareFingerprintSource.BootDiskSerial, new DllNotFoundException("nope"), reader);

        var result = HardwareDetector.Detect(Namespace, null, HardwarePlatform.Linux, throwing);

        Assert.Equal(HardwareFingerprintSource.PermanentMac, result.Source);
    }

    private sealed class SwitchingReader(HardwareFingerprintSource throwOn, Exception exception, IHardwareSourceReader inner) : IHardwareSourceReader
    {
        public SourceRead Read(HardwareFingerprintSource source) =>
            source == throwOn ? throw exception : inner.Read(source);
    }

    [Fact]
    public void CasesWhosePinAnEnumCannotExpress_AreSkipped_AndCounted()
    {
        var skipped = HardwareVectors.Cases("detector.json").Where(c => !Expressible(c)).Select(HardwareVectors.Name).ToList();
        foreach (var name in skipped)
        {
            output.WriteLine($"SKIPPED (the pin names a label outside the six-member HardwareFingerprintSource enum): {name}");
        }

        output.WriteLine($"{skipped.Count} of {HardwareVectors.Cases("detector.json").Count()} detector vectors are not expressible through the typed API.");
        Assert.All(skipped, name =>
        {
            var labels = HardwareVectors.Case("detector.json", name).GetProperty("sources").EnumerateArray().Select(l => l.GetString()!);
            Assert.Contains(labels, label => !HardwareVectors.TryParseSource(label, out _));
        });
    }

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

        Assert.Empty(reader.Asked); // a source the platform does not implement is never read
        Assert.Equal(HardwareFingerprintSource.PlatformUuid, ex.Tried.Single().Source);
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

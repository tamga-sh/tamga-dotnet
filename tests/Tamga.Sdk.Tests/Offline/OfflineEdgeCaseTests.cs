using System.Text;
using System.Text.Json.Nodes;
using Tamga.Sdk.Offline;
using Tamga.Sdk.Testing;
using Tamga.Sdk.Tests.Support;
using Xunit;

namespace Tamga.Sdk.Tests.Offline;

/// <summary>The refusals and fallbacks of the offline module that the flow tests do not reach.</summary>
public sealed class OfflineEdgeCaseTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "tamga-offline-edge-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_root))
        {
            Directory.Delete(_root, recursive: true);
        }
    }

    private static OfflineRequestFields Fields(Func<OfflineRequestFields, OfflineRequestFields>? change = null)
    {
        var fields = new OfflineRequestFields
        {
            Kind = OfflineRequestKind.Activate,
            AccountId = TestDefaults.AccountId.ToString("D"),
            ProductId = TestDefaults.ProductId.ToString("D"),
            Fingerprint = "fp",
            Scheme = "custom",
            Nonce = OfflineRequestBuilder.NewNonce(),
            Iat = 1_900_000_000,
            Sdk = "tamga-dotnet/1.0.0",
        };
        return change?.Invoke(fields) ?? fields;
    }

    // ---- the request

    [Theory]
    [InlineData("a\nb", "a\\nb")]
    [InlineData("a\rb", "a\\rb")]
    [InlineData("a\tb", "a\\tb")]
    [InlineData("a\bb", "a\\bb")]
    [InlineData("a\fb", "a\\fb")]
    [InlineData("a\u0001b", "a\\u0001b")]
    [InlineData("a\"b", "a\\\"b")]
    [InlineData("a\\b", "a\\\\b")]
    [InlineData("aé€ b", "aé€ b")]
    public void AFingerprintIsEscapedTheWaySerdeJsonDoes(string fingerprint, string escaped)
    {
        var built = OfflineRequestBuilder.Build(Fields(f => f with { Fingerprint = fingerprint }));

        Assert.True(OfflineBase64Url.TryDecode(built.Text["tor1.".Length..], out var bytes));
        Assert.Contains($"\"fingerprint\":\"{escaped}\"", Encoding.UTF8.GetString(bytes), StringComparison.Ordinal);
    }

    [Fact]
    public void AnUnknownRequestKindHasNoName() =>
        Assert.Throws<OfflineConfigurationException>(() => OfflineRequestBuilder.KindName((OfflineRequestKind)99));

    [Fact]
    public void AnUnknownRequestKindIsRefusedAtBuild() =>
        Assert.Throws<OfflineConfigurationException>(() => OfflineRequestBuilder.Build(Fields(f => f with { Kind = (OfflineRequestKind)99 })));

    [Theory]
    [InlineData(null, false)]
    [InlineData("", false)]
    [InlineData("01936f2b-0000-7000-8000-00000000000", false)]
    [InlineData("01936F2B-0000-7000-8000-000000000001", false)]
    [InlineData("01936f2b_0000-7000-8000-000000000001", false)]
    [InlineData("01936f2b-0000-7000-8000-00000000000g", false)]
    [InlineData("01936f2b-0000-7000-8000-000000000001", true)]
    public void OnlyTheLowerCaseCanonicalUuidIsAnId(string? value, bool canonical) =>
        Assert.Equal(canonical, OfflineRequestBuilder.IsCanonicalUuid(value));

    [Fact]
    public void ANegativeMachineSizeIsRefused()
    {
        Assert.Throws<OfflineConfigurationException>(() => OfflineRequestBuilder.Build(Fields(f => f with { Machine = new OfflineMachineInfo { Cores = -1 } })));
        Assert.Throws<OfflineConfigurationException>(() => OfflineRequestBuilder.Build(Fields(f => f with { Machine = new OfflineMachineInfo { Memory = -1 } })));
        Assert.Throws<OfflineConfigurationException>(() => OfflineRequestBuilder.Build(Fields(f => f with { Machine = new OfflineMachineInfo { Disk = -1 } })));
    }

    [Fact]
    public void AFieldFailureInARequestBeingBuiltIsNeverTheServersWireCode()
    {
        var field = Assert.Throws<OfflineConfigurationException>(() => OfflineRequestBuilder.Build(Fields(f => f with { Machine = new OfflineMachineInfo { Cores = -1 } })));
        var unicode = Assert.Throws<OfflineConfigurationException>(() => OfflineRequestBuilder.Build(Fields(f => f with { Machine = new OfflineMachineInfo { Hostname = "a\ud800b" } })));

        Assert.Equal("OFFLINE_CONFIG_INVALID", field.Code);
        Assert.Equal("OFFLINE_CONFIG_INVALID", unicode.Code);
        Assert.All([field.Code, unicode.Code], code => Assert.NotEqual("OFFLINE_REQUEST_INVALID", code));
    }

    [Fact]
    public void ARequiredLabelCannotBeMissingAndAnOptionalOneCan()
    {
        Assert.Throws<OfflineConfigurationException>(() => OfflineRequestBuilder.Build(Fields(f => f with { Scheme = null! })));
        Assert.NotEmpty(OfflineRequestBuilder.Build(Fields(f => f with { Machine = new OfflineMachineInfo { Name = null } })).Text);
    }

    [Fact]
    public void ATextThatIsNotValidUnicodeIsRefused() =>
        Assert.Throws<OfflineConfigurationException>(() => OfflineRequestBuilder.Build(Fields(f => f with { Machine = new OfflineMachineInfo { Hostname = "a\ud800b" } })));

    [Fact]
    public void ARequestShowsItsKindAndSizeButNotItsText()
    {
        var h = new OfflineHarness();
        var request = h.Activator.CreateRequest(OfflineRequestKind.Activate);

        var text = request.ToString();

        Assert.Contains("Activate", text, StringComparison.Ordinal);
        Assert.DoesNotContain(request.Text, text, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(null, "tamga-dotnet/0.0.0")]
    [InlineData("", "tamga-dotnet/0.0.0")]
    [InlineData("+abc", "tamga-dotnet/0.0.0")]
    [InlineData("2.7.0", "tamga-dotnet/2.7.0")]
    [InlineData("2.7.0-alpha.1+9f8e7d", "tamga-dotnet/2.7.0-alpha.1")]
    public void TheSdkIdentityDropsTheBuildMetadata(string? informational, string expected) =>
        Assert.Equal(expected, SdkIdentity.Compose(informational));

    [Theory]
    [InlineData("a", false)]
    [InlineData("!!!!", false)]
    [InlineData("AB", false)]
    [InlineData("AAA=", false)]
    [InlineData("AA+/", false)]
    [InlineData("", false)]
    [InlineData("AAAA", true)]
    [InlineData("-_-_", true)]
    public void TheBase64UrlDecoderRefusesWhatIsNotCanonical(string text, bool decodes) =>
        Assert.Equal(decodes, OfflineBase64Url.TryDecode(text, out _));

    // ---- the bundle

    private static void AssertInvalid(Action open, bool detail)
    {
        var ex = Assert.Throws<OfflineBundleInvalidException>(open);
        Assert.Equal(detail, ex.Message != new OfflineBundleInvalidException().Message);
    }

    [Fact]
    public void ANullOrOverlappingOrHalfArmouredBundleIsOpaque()
    {
        var h = new OfflineHarness();
        var keys = h.Config.TrustedKeys;

        AssertInvalid(() => OfflineBundleReader.Open(null!, keys, true), detail: false);
        AssertInvalid(() => OfflineBundleReader.Open("-----BEGIN TAMGA OFFLINE BUNDLE-----END TAMGA OFFLINE BUNDLE-----", keys, true), detail: false);
        AssertInvalid(() => OfflineBundleReader.Open("-----BEGIN TAMGA OFFLINE BUNDLE-----\nAAAA\n", keys, true), detail: false);
        AssertInvalid(() => OfflineBundleReader.Open("AAAA\n-----END TAMGA OFFLINE BUNDLE-----\n", keys, true), detail: false);
    }

    [Theory]
    [InlineData("!!!!")]
    [InlineData("AAAA")]
    [InlineData("e30=")]
    public void AnArmourThatDoesNotHoldAnEnvelopeIsOpaque(string body)
    {
        var h = new OfflineHarness();

        AssertInvalid(() => OfflineBundleReader.Open($"-----BEGIN TAMGA OFFLINE BUNDLE-----\n{body}\n-----END TAMGA OFFLINE BUNDLE-----\n", h.Config.TrustedKeys, true), detail: false);
    }

    [Fact]
    public void ASignedPayloadThatIsNotJsonCarriesADetail()
    {
        var h = new OfflineHarness();

        AssertInvalid(() => OfflineBundleReader.Open(TestOfflineBundles.Sign(h.Key, "not json"), h.Config.TrustedKeys, true), detail: true);
    }

    [Theory]
    [InlineData("iat-missing")]
    [InlineData("iat-string")]
    [InlineData("exp-string")]
    [InlineData("exp-float")]
    [InlineData("iat-float")]
    [InlineData("attribute-missing")]
    [InlineData("attribute-number")]
    [InlineData("attribute-empty")]
    public void ASignedPayloadWithAMisshapenMemberCarriesADetail(string mutation)
    {
        var h = new OfflineHarness();
        var request = h.Activator.CreateRequest(OfflineRequestKind.Activate);
        var bundle = h.Answer(request, new TestOfflineBundleOptions
        {
            Customize = root =>
            {
                var meta = root["meta"]!.AsObject();
                var attributes = root["data"]!["attributes"]!.AsObject();
                switch (mutation)
                {
                    case "iat-missing": meta.Remove("iat"); break;
                    case "iat-string": meta["iat"] = "1900000000"; break;
                    case "exp-string": meta["exp"] = "1900003600"; break;
                    case "iat-float": meta["iat"] = 1900000000.5; break;
                    case "exp-float": meta["exp"] = 1900003600.5; break;
                    case "attribute-missing": attributes.Remove("machine_id"); break;
                    case "attribute-number": attributes["machine_id"] = 7; break;
                    default: attributes["machine_id"] = string.Empty; break;
                }
            },
        });

        AssertInvalid(() => OfflineBundleReader.Open(bundle, h.Config.TrustedKeys, true), detail: true);
    }

    [Fact]
    public void AnInstalledBundleDatedAheadOfTrustedTimeIsNotYetValid()
    {
        var h = new OfflineHarness();
        var request = h.Activator.CreateRequest(OfflineRequestKind.Activate);
        var bundle = h.Answer(request, new TestOfflineBundleOptions { IssuedAt = DateTimeOffset.FromUnixTimeSeconds(OfflineHarness.Start + 1000) });
        var payload = OfflineBundleReader.Open(bundle, h.Config.TrustedKeys, liveKeysOnly: true);
        h.Seed(h.Peek() with
        {
            Pending = null,
            Installed = new InstalledOfflineBundle(payload.Canonical, payload.Jti, payload.LicenseId, payload.MachineId, payload.IssuedAt, payload.ExpiresAt ?? 0),
        });

        var ex = Assert.Throws<FileNotYetValidException>(() => h.Activator.VerifyInstalled());

        Assert.Equal(OfflineHarness.Start + 1000, ex.IssuedAt);
    }

    // ---- the test signer

    [Fact]
    public void TheTestSignerTakesAReadyMachineFileAndAKeyId()
    {
        var h = new OfflineHarness();
        var request = h.Activator.CreateRequest(OfflineRequestKind.Activate);
        var machine = TestOfflineFiles.EncryptedMachineFile(h.Key, new TestMachineOptions { Fingerprint = TestDefaults.Fingerprint });

        var bundle = TestOfflineBundles.Bundle(h.Key, request.Text, new TestOfflineBundleOptions { MachineFile = machine, KeyId = "custom-kid", IssuedAt = DateTimeOffset.FromUnixTimeSeconds(OfflineHarness.Start) });

        var payload = OfflineBundleReader.Open(bundle, h.Config.TrustedKeys, liveKeysOnly: true);
        Assert.Equal("custom-kid", payload.KeyId);
        Assert.Equal(machine, payload.MachineFile);
    }

    [Fact]
    public void TheTestSignerRefusesARequestWhoseJsonIsNotAnObject()
    {
        var text = "tor1." + OfflineBase64Url.Encode(Encoding.UTF8.GetBytes("null"));

        Assert.Throws<ArgumentException>(() => TestOfflineBundles.Bundle(TestSigningKey.Generate(), text));
    }

    // ---- the state record

    [Theory]
    [InlineData("""{"v":1,"pending":null,"installed":null,"receipts":[],"tombstones":[],"high_water":5,"writes":1}""")]
    public void AnExplicitNullPendingAndInstalledReadAsNothing(string json)
    {
        var record = OfflineStateJson.Read(Encoding.UTF8.GetBytes(json));

        Assert.Null(record.Pending);
        Assert.Null(record.Installed);
        Assert.Equal(5, record.HighWater);
    }

    [Theory]
    [InlineData("""{"v":2}""")]
    [InlineData("""{"v":"1"}""")]
    [InlineData("""{"pending":null}""")]
    [InlineData("""{"v":1,"surprise":1}""")]
    [InlineData("""[1]""")]
    public void ARecordThatIsNotExactlyTheVersionOneShapeIsTampering(string json) =>
        Assert.Throws<StateTamperedException>(() => OfflineStateJson.Read(Encoding.UTF8.GetBytes(json)));

    [Fact]
    public void ConstantTimeEqualityNeverMatchesANull()
    {
        Assert.False(OfflineText.ConstantTimeEquals(null, "a"));
        Assert.False(OfflineText.ConstantTimeEquals("a", null));
        Assert.True(OfflineText.ConstantTimeEquals("a", "a"));
    }

    // ---- the activator

    [Fact]
    public void ANullKeySetIsAConfigurationError()
    {
        var h = new OfflineHarness();
        var config = new OfflineConfig
        {
            AccountId = h.Config.AccountId,
            ProductId = h.Config.ProductId,
            LicenseKey = h.Config.LicenseKey,
            Fingerprint = h.Config.Fingerprint,
            TrustedKeys = null!,
            State = h.Backend,
        };

        Assert.Throws<OfflineConfigurationException>(() => new OfflineActivator(config));
    }

    [Theory]
    [InlineData("mailto:ops@example.com")]
    [InlineData("https://")]
    [InlineData("")]
    public void APageBaseUrlThatIsNotAWebAddressIsRefused(string url)
    {
        var h = new OfflineHarness();
        var config = new OfflineConfig
        {
            AccountId = h.Config.AccountId,
            ProductId = h.Config.ProductId,
            LicenseKey = h.Config.LicenseKey,
            Fingerprint = h.Config.Fingerprint,
            TrustedKeys = h.Config.TrustedKeys,
            State = h.Backend,
            PageBaseUrl = url,
        };

        Assert.Throws<OfflineConfigurationException>(() => new OfflineActivator(config));
    }

    [Fact]
    public void ABundleWithoutAnExpiryIsInstalledWithNoExpiryInTheStatus()
    {
        var h = new OfflineHarness();
        var request = h.Activator.CreateRequest(OfflineRequestKind.Activate);

        h.Activator.ImportBundle(h.Answer(request, new TestOfflineBundleOptions { NeverExpires = true }));

        var status = h.Activator.Status();
        Assert.Equal(OfflineStatusState.Installed, status.State);
        Assert.Null(status.ExpiresAt);
    }

    [Fact]
    public void ARenewalPendingOnAnInstalledBundleShowsInTheStatus()
    {
        var h = new OfflineHarness();
        h.Activate();
        h.Activator.CreateRequest(OfflineRequestKind.Renew);

        var status = h.Activator.Status();

        Assert.Equal(OfflineStatusState.Installed, status.State);
        Assert.Equal(OfflineRequestKind.Renew, status.PendingKind);
        Assert.NotNull(status.ExpiresAt);
    }

    // ---- the file backend

    private FileOfflineStateBackend Faulty(string name, Action<string, string>? move = null, Action<FileStream>? lockByte = null) =>
        new(Path.Combine(_root, name), TimeProvider.System, _ => { }, () => false, move, lockByte);

    [Fact]
    public void AStoreThatFailsLeavesNoTempFileAndKeepsTheOldRecord()
    {
        var good = Faulty("store-fail");
        good.Store([1, 2, 3]);
        var failing = Faulty("store-fail", move: (_, _) => throw new IOException("the rename failed"));

        var ex = Assert.Throws<IOException>(() => failing.Store([9, 9, 9]));

        Assert.Equal("the rename failed", ex.Message);
        Assert.Equal([1, 2, 3], good.Load());
        Assert.Empty(Directory.GetFiles(Path.Combine(_root, "store-fail"), ".state-*.tmp"));
    }

    [Fact]
    public void AFileSystemThatCannotLockFailsAtOnceAndLeavesTheLockFree()
    {
        var sleeps = 0;
        var dir = Path.Combine(_root, "no-lock");
        var unsupported = new FileOfflineStateBackend(dir, TimeProvider.System, _ => sleeps++, () => false, null, _ => throw new PlatformNotSupportedException("no locks here"));

        var ex = Assert.ThrowsAny<IOException>(() => unsupported.AcquireLock());

        Assert.Contains("cannot lock", ex.Message, StringComparison.Ordinal);
        Assert.Equal(0, sleeps);
        new FileOfflineStateBackend(dir).AcquireLock().Dispose();
    }

    [Fact]
    public void ARecordLargerThanTheFileReadChunkIsReadWhole()
    {
        var backend = Faulty("big");
        var data = new byte[100_000];
        new Random(7).NextBytes(data);
        backend.Store(data);

        Assert.Equal(data, backend.Load());
    }

    [Fact]
    public void TheDefaultDirectoryFollowsTheConventionOfEachPlatform()
    {
        string? Env(string name) => name switch { "LOCALAPPDATA" => "/appdata", "XDG_DATA_HOME" => "/xdg", _ => null };

        Assert.Equal(Path.Combine("/appdata", "tamga", "a", "p"), FileOfflineStateBackend.DefaultDirectory("windows", Env, () => "/home/u", "a", "p"));
        Assert.Equal(Path.Combine("/xdg", "tamga", "a", "p"), FileOfflineStateBackend.DefaultDirectory("linux", Env, () => "/home/u", "a", "p"));
        Assert.Equal(Path.Combine("/home/u", "Library", "Application Support", "tamga", "a", "p"), FileOfflineStateBackend.DefaultDirectory("macos", Env, () => "/home/u", "a", "p"));
        Assert.Equal(Path.Combine("/home/u", ".local", "share", "tamga", "a", "p"), FileOfflineStateBackend.DefaultDirectory("linux", _ => "relative", () => "/home/u", "a", "p"));
        Assert.Throws<OfflineConfigurationException>(() => FileOfflineStateBackend.DefaultDirectory("windows", _ => null, () => "/home/u", "a", "p"));
        Assert.Throws<OfflineConfigurationException>(() => FileOfflineStateBackend.DefaultDirectory("windows", _ => string.Empty, () => "/home/u", "a", "p"));
        Assert.Throws<OfflineConfigurationException>(() => FileOfflineStateBackend.DefaultDirectory("linux", _ => null, () => string.Empty, "a", "p"));
        Assert.Throws<OfflineConfigurationException>(() => FileOfflineStateBackend.DefaultDirectory("ios", Env, () => "/home/u", "a", "p"));
        Assert.Throws<OfflineConfigurationException>(() => FileOfflineStateBackend.DefaultDirectory("android", Env, () => "/home/u", "a", "p"));
    }
}

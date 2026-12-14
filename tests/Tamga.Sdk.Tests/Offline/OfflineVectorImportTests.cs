using System.Text.Json.Nodes;
using Tamga.Sdk.Checkout;
using Tamga.Sdk.Offline;
using Tamga.Sdk.Tests.Support;
using Xunit;

namespace Tamga.Sdk.Tests.Offline;

/// <summary>
/// Every valid vector of <c>offline-bundle-v1.json</c> through the full import. Its inner files are real: encrypted for the
/// vector's licence key and fingerprint and signed by the vector key, so this proves the SDK's decryption, pair verification
/// and envelope cross-checks against files an independent implementation produced.
/// </summary>
public sealed class OfflineVectorImportTests
{
    /// <summary>
    /// Vectors that are known defective at the pinned fixture commit, with the refusal they currently produce. This test FAILS as
    /// soon as the vector is fixed (re-copy the fixtures, then delete the entry): a pin must not outlive its defect.
    /// </summary>
    private static readonly Dictionary<string, string> KnownDefects = new()
    {
        // Its machine file still carries exp 1796083200 while meta.exp is absent, so the envelope and the files disagree.
        ["valid_renew_without_exp"] = "OFFLINE_BUNDLE_INVALID",
    };

    public static TheoryData<string> ValidCases()
    {
        var data = new TheoryData<string>();
        foreach (var c in OfflineVectors.Bundles["cases"]!.AsArray().Where(c => (string?)c!["expect"] == "ok"))
        {
            data.Add((string)c!["name"]!);
        }

        return data;
    }

    private static (OfflineHarness Harness, JsonNode Vector, JsonNode Attributes, long Iat) Arrange(string name)
    {
        var root = OfflineVectors.Bundles;
        var vector = root["cases"]!.AsArray().Single(c => (string?)c!["name"] == name)!;
        var attributes = vector["payload"]!["data"]!["attributes"]!;
        var iat = (long)vector["payload"]!["meta"]!["iat"]!;
        var keys = SigningKeySet.FromPublicKeys(vector["trusted_keys"]!.AsArray().Select(k => (string)k!).ToArray());
        var harness = new OfflineHarness(
            now: iat + 60,
            keys: keys,
            licenseKey: (string)root["licence_key"]!,
            fingerprint: (string)root["fingerprint"]!,
            configure: c => new OfflineConfig
            {
                AccountId = Guid.Parse((string)attributes["account_id"]!),
                ProductId = Guid.Parse((string)attributes["product_id"]!),
                LicenseKey = c.LicenseKey,
                Fingerprint = c.Fingerprint,
                TrustedKeys = c.TrustedKeys,
                State = c.State,
                TimeProvider = c.TimeProvider,
            });
        var pending = new PendingOfflineRequest(
            (string)attributes["kind"]! == "renew" ? OfflineRequestKind.Renew : OfflineRequestKind.Activate,
            (string)attributes["request_nonce"]!,
            (string)attributes["request_digest"]!,
            "tor1.placeholder",
            iat);
        var installed = (string)attributes["kind"]! == "renew"
            ? new InstalledOfflineBundle("earlier", "earlier-jti", (string)attributes["license_id"]!, (string)attributes["machine_id"]!, iat - 1000, iat + 1000)
            : null;
        harness.Seed(new OfflineStateRecord { Pending = pending, Installed = installed });
        return (harness, vector, attributes, iat);
    }

    [Theory]
    [MemberData(nameof(ValidCases))]
    public void AValidVectorImportsAndVerifiesAgain(string name)
    {
        var (harness, vector, attributes, iat) = Arrange(name);
        var bundle = (string)vector["bundle"]!;

        if (KnownDefects.TryGetValue(name, out var refusal))
        {
            var ex = Assert.ThrowsAny<OfflineActivationException>(() => harness.Activator.ImportBundle(bundle));
            Assert.Equal(refusal, ex.Code);
            Assert.Contains("disagree", ex.Message, StringComparison.Ordinal);
            return;
        }

        var verified = harness.Activator.ImportBundle(bundle);
        var again = harness.Activator.VerifyInstalled();

        Assert.Equal((string)attributes["license_id"]!, verified.Bundle.LicenseId.ToString("D"));
        Assert.Equal((string)attributes["machine_id"]!, verified.Bundle.MachineId.ToString("D"));
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(iat), verified.Bundle.IssuedAt);
        Assert.Equal(verified.Bundle, again.Bundle);
        Assert.Equal(OfflineStatusState.Installed, harness.Activator.Status().State);
    }

    [Fact]
    public void EveryKnownDefectIsStillADefect()
    {
        // A pin is only valid while its vector is broken: this goes red the moment a fixed vector is copied in.
        foreach (var name in KnownDefects.Keys)
        {
            var (harness, vector, _, _) = Arrange(name);
            Assert.ThrowsAny<OfflineActivationException>(() => harness.Activator.ImportBundle((string)vector["bundle"]!));
        }
    }

    [Fact]
    public void AnEmptyTrustedSetIsAConfigurationError_NotAnOpaqueBundleError()
    {
        var vector = OfflineVectors.Bundles["cases"]!.AsArray().Single(c => (string?)c!["name"] == "empty_trusted_set")!;
        Assert.Empty(vector["trusted_keys"]!.AsArray());

        var ex = Assert.Throws<OfflineConfigurationException>(() => new OfflineHarness(keys: SigningKeySet.FromPublicKeys()));

        Assert.Equal("OFFLINE_CONFIG", ex.Code);
    }
}

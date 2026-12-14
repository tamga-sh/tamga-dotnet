using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Tamga.Sdk.Checkout;
using Tamga.Sdk.Offline;
using Tamga.Sdk.Tests.Support;
using Xunit;

namespace Tamga.Sdk.Tests.Offline;

/// <summary>
/// The bundles the server's own encoders minted (<c>gen_offline_bundle_fixtures</c>), imported by this SDK against the
/// requests they answer. Nothing here was produced by this SDK, so agreeing with itself is not a way to pass.
/// </summary>
public sealed class OfflineServerMintedTests
{
    private static JsonNode Manifest => OfflineVectors.ServerManifest;

    private static JsonNode Case(string name) => Manifest["cases"]![name]!;

    private static OfflineHarness HarnessFor(string fingerprint) => new(
        now: (long)Case("activate_valid")["valid_at"]!,
        keys: SigningKeySet.FromPublicKeys((string)Manifest["public_key_b64"]!),
        licenseKey: (string)Manifest["license_key"]!,
        fingerprint: fingerprint,
        configure: c => new OfflineConfig
        {
            AccountId = Guid.Parse((string)Manifest["account_id"]!),
            ProductId = Guid.Parse((string)Manifest["product_id"]!),
            LicenseKey = c.LicenseKey,
            Fingerprint = c.Fingerprint,
            TrustedKeys = c.TrustedKeys,
            State = c.State,
            TimeProvider = c.TimeProvider,
        });

    // The pending request is the one the case answers: its text, nonce and digest come from the manifest and the request's own iat.
    private static PendingOfflineRequest PendingOf(JsonNode c)
    {
        var text = (string)c["request_text"]!;
        Assert.True(OfflineBase64Url.TryDecode(text["tor1.".Length..], out var bytes));
        var created = (long)JsonNode.Parse(bytes)!["iat"]!;
        var digest = Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes(text))).ToLowerInvariant();
        Assert.Equal((string)c["request_digest"]!, digest);
        return new PendingOfflineRequest(
            (string)c["kind"]! == "renew" ? OfflineRequestKind.Renew : OfflineRequestKind.Activate,
            (string)c["request_nonce"]!,
            digest,
            text,
            created);
    }

    private static VerifiedOffline Import(OfflineHarness h, string caseName)
    {
        var c = Case(caseName);
        h.Clock.Unix = (long)c["valid_at"]!;
        h.Seed(h.Peek0() with { Pending = PendingOf(c) });
        return h.Activator.ImportBundle(OfflineVectors.ServerBundle((string)c["bundle_file"]!));
    }

    [Fact]
    public void TheServersActivationImportsAndVerifiesAgain()
    {
        var h = HarnessFor((string)Manifest["fingerprint"]!);

        var verified = Import(h, "activate_valid");
        var again = h.Activator.VerifyInstalled();

        Assert.Equal(Guid.Parse((string)Manifest["license_id"]!), verified.License.License.Id);
        Assert.Equal(Guid.Parse((string)Manifest["machine_id"]!), verified.Machine.Machine.Id);
        Assert.Equal(Guid.Parse((string)Manifest["policy_id"]!), verified.License.License.PolicyId);
        Assert.Equal((string)Manifest["kid"]!, verified.Bundle.KeyId);
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds((long)Case("activate_valid")["exp"]!), verified.Bundle.ExpiresAt);
        Assert.Equal(verified.Bundle, again.Bundle);
    }

    [Fact]
    public void TheServersActivationIsRefusedOnAnotherMachine()
    {
        var h = HarnessFor((string)Manifest["other_fingerprint"]!);

        Assert.Equal((string)Case("activate_wrong_fingerprint")["device_fingerprint"]!, (string)Manifest["other_fingerprint"]!);
        Assert.Throws<FingerprintMismatchException>(() => Import(h, "activate_valid"));
        Assert.Equal(OfflineStatusState.Pending, h.Activator.Status().State);
    }

    [Fact]
    public void TheServersRenewalReplacesTheActivation()
    {
        var h = HarnessFor((string)Manifest["fingerprint"]!);
        Import(h, "activate_valid");

        var renewed = Import(h, "renew_valid");

        Assert.Equal(OfflineRequestKind.Renew, renewed.Bundle.Kind);
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds((long)Case("renew_valid")["exp"]!), h.Activator.Status().ExpiresAt);
        Assert.Equal(renewed.Bundle, h.Activator.VerifyInstalled().Bundle);
    }

    [Fact]
    public void ARenewalOlderThanTheActivationIsOutdated()
    {
        var h = HarnessFor((string)Manifest["fingerprint"]!);
        var activated = Import(h, "activate_valid");

        var ex = Assert.Throws<OfflineBundleOutdatedException>(() => Import(h, "renew_older_than_activation"));

        Assert.Equal((string)Case("renew_older_than_activation")["expect"]!, ex.Code);
        h.Clock.Unix = (long)Case("activate_valid")["valid_at"]!;
        Assert.Equal(activated.Bundle, h.Activator.VerifyInstalled().Bundle);
    }

    [Fact]
    public void EveryManifestCaseIsCovered()
    {
        var covered = new[] { "activate_valid", "activate_wrong_fingerprint", "renew_valid", "renew_older_than_activation" };

        Assert.Equal(covered.Order(), ((JsonObject)Manifest["cases"]!).Select(p => p.Key).Order());
    }
}

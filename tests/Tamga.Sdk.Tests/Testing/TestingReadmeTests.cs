using Tamga.Sdk.Checkout;
using Tamga.Sdk.Testing;
using Xunit;

namespace Tamga.Sdk.Tests.Testing;

/// <summary>
/// The README's "Testing your integration" example, compiled and run, and the guidance that must
/// not drift out of the README or the XML docs: the test-only warning.
/// </summary>
public sealed class TestingReadmeTests : IDisposable
{
    private readonly TestSigningKey _vendorKey = TestSigningKey.Generate();

    public void Dispose() => _vendorKey.Dispose();

    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(respond(request));
    }

    [Fact]
    public void AnEncryptedLicenseFile_UnlocksTheFeature_WhenItCarriesTheEntitlement()
    {
        SigningKeySet trusted = SigningKeySet.FromPublicKeys(_vendorKey.PublicKeyBase64);
        string pem = TestOfflineFiles.EncryptedLicenseFile(
            _vendorKey,
            new TestLicenseOptions { LicenseKey = "ACME-1234", Entitlements = ["export"] });

        var license = LicenseFile.Parse(pem).VerifyAndDecrypt(
            trusted,
            "ACME-1234",
            new LicenseVerifyOptions { RequiredEntitlements = ["export"], RequireEncrypted = true });

        Assert.Contains("export", license.Entitlements!);
    }

    [Fact]
    public void AFileSignedByAnotherKey_IsRefused()
    {
        using var attacker = TestSigningKey.Generate();
        SigningKeySet trusted = SigningKeySet.FromPublicKeys(_vendorKey.PublicKeyBase64);

        string forged = TestOfflineFiles.LicenseFile(attacker);

        Assert.Throws<SignatureVerificationException>(
            () => LicenseFile.Parse(forged).VerifyAndDecrypt(trusted, TestDefaults.LicenseKey));
    }

    [Fact]
    public async Task TheSignedResponseExample_ValidatesThroughTheClient()
    {
        var handler = new StubHandler(request => TestSignedResponses.CreateResponse(
            _vendorKey, request, TestSignedResponses.ValidationBody()));
        using var client = new TamgaClient(
            new TamgaClientOptions
            {
                AccountId = "acct-1",
                BaseUrl = "https://api.tamga.test",
                ResponseSigning = new ResponseSigningOptions(SigningKeySet.FromPublicKeys(_vendorKey.PublicKeyBase64), Require: true),
            },
            new HttpClient(handler));

        var result = await client.ValidateByKeyAsync("ACME-1234");

        Assert.True(result.Valid);
    }

    [Fact]
    public void TheReadme_HasTheTestingSection_WithTheTestOnlyWarning()
    {
        var readme = File.ReadAllText(Path.Combine(RepoRoot(), "README.md"));
        var start = readme.IndexOf("## Testing your integration", StringComparison.Ordinal);
        Assert.True(start >= 0, "README is missing the 'Testing your integration' section.");
        var section = readme[start..readme.IndexOf("## Security notes", start, StringComparison.Ordinal)];

        Assert.Contains("**Test only.**", section);
        Assert.Contains("never pin a", section);
        Assert.Contains("test public key in a shipped build", section);
        Assert.Contains("never use it with real licence keys", section);
        Assert.Contains("SignWithRawContext", section);
    }

    [Fact]
    public void EveryPublicTestingType_StatesItIsTestOnly_InItsXmlDocs()
    {
        var xml = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Tamga.Sdk.xml"));

        foreach (var type in typeof(TestSigningKey).Assembly.GetExportedTypes().Where(t => t.Namespace == "Tamga.Sdk.Testing"))
        {
            var start = xml.IndexOf($"<member name=\"T:{type.FullName}\"", StringComparison.Ordinal);
            Assert.True(start >= 0, $"{type.Name} has no XML documentation.");
            var doc = xml[start..xml.IndexOf("</member>", start, StringComparison.Ordinal)];
            Assert.True(
                doc.Contains("TEST ONLY", StringComparison.OrdinalIgnoreCase) || doc.Contains("Test only", StringComparison.OrdinalIgnoreCase) || doc.Contains("Test-only", StringComparison.OrdinalIgnoreCase),
                $"{type.Name} does not say it is test-only.");
        }
    }

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Tamga.sln")))
        {
            dir = dir.Parent;
        }

        return dir?.FullName ?? throw new InvalidOperationException("Tamga.sln not found above the test output directory.");
    }
}

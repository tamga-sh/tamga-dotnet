using Xunit;

namespace Tamga.Sdk.Tests;

/// <summary>
/// The security guidance is part of the contract: these fail if the trust-anchor rule or the
/// secure-integration checklist drifts out of the README or the signing-key doc comments, or if
/// advice that treats a runtime-fetched key set as equivalent to a compiled-in one comes back.
/// </summary>
public class DocsTests
{
    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Tamga.sln")))
        {
            dir = dir.Parent;
        }

        return dir?.FullName ?? throw new InvalidOperationException("Tamga.sln not found above the test output directory.");
    }

    private static string Readme() => File.ReadAllText(Path.Combine(RepoRoot(), "README.md"));

    private static string XmlDoc() => File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Tamga.Sdk.xml"));

    [Fact]
    public void TheReadme_HasTheSecureIntegrationChecklist_AndTheTrustAnchorRule()
    {
        var readme = Readme();

        Assert.Contains("## Secure integration checklist", readme);
        Assert.Contains("Trust anchor rule", readme);
        Assert.Contains("compiled into its build", readme);
        Assert.Contains("never merge fetched keys into that set", readme);
        Assert.Contains("shipping the new public key in a release *before*", readme);
        Assert.Contains("OfflineFiles.VerifyLicenseAndMachine", readme);
    }

    [Fact]
    public void TheFetchMethods_CarryTheTrustAnchorRule_InTheirDocComments()
    {
        var xml = XmlDoc();

        foreach (var member in new[] { "M:Tamga.Sdk.TamgaClient.GetSigningKeySetAsync", "M:Tamga.Sdk.TamgaClient.ListSigningKeysAsync" })
        {
            var start = xml.IndexOf($"<member name=\"{member}", StringComparison.Ordinal);
            Assert.True(start >= 0, $"{member} has no doc comment.");
            var doc = xml[start..xml.IndexOf("</member>", start, StringComparison.Ordinal)];
            Assert.Contains("Trust anchor rule", doc);
            Assert.Contains("never merge fetched keys into", doc);
        }
    }

    [Fact]
    public void NoDocPresentsFetchedAndPinnedKeysAsEquivalent_OrAdvisesClientAppsToRefetch()
    {
        var all = Readme() + XmlDoc();

        Assert.DoesNotContain("or fetched by a build step", all);
        Assert.DoesNotContain("Refresh the key set or ship an application update", all);
        Assert.DoesNotContain("refresh the key set before treating", all);
    }

    [Fact]
    public void TheReadme_NoLongerClaimsTheServerSendsNoIds_OrThatAPlainMachineFileIsMachineBound()
    {
        var readme = Readme();

        Assert.DoesNotContain("Track the ids you activated with yourself", readme);
        Assert.DoesNotContain("nothing on\n  a licence or machine read links it", readme);
        Assert.DoesNotContain("which is why a\n  machine file cannot be decrypted anywhere but", readme);
    }
}

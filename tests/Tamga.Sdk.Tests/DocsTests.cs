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
    public void TheReadme_HasTheMachineFingerprintsSection_WithAllNineTopics()
    {
        var readme = Readme();
        var start = readme.IndexOf("### Machine fingerprints", StringComparison.Ordinal);
        Assert.True(start >= 0, "README is missing the 'Machine fingerprints' section.");
        var section = readme[start..readme.IndexOf("### Reads", start, StringComparison.Ordinal)];

        foreach (var topic in new[]
        {
            "**1. Hardware or custom.**",
            "**2. Sources.**",
            "**3. Root Linux services.**",
            "**4. Pin what you first detected.**",
            "**5. OS-install ids are refused by default.**",
            "**6. Offline caveat.**",
            "**7. Detection blocks.**",
            "**8. Privacy.**",
            "**9. Adopting detection on an installed base.**",
        })
        {
            Assert.Contains(topic, section);
        }

        // Every wire label of the source table, and the reserved-key rule.
        foreach (var source in Enum.GetValues<HardwareFingerprintSource>())
        {
            Assert.Contains($"`{HardwareFingerprintWire.Label(source)}`", section);
        }

        Assert.Contains("metadata.fingerprint", section);
        Assert.Contains("reserved", section);
        Assert.Contains("Task.Run", section);

        // Installed-base rules (contract 9a).
        Assert.Contains("Existing installs keep their stored fingerprint", section);
        Assert.Contains("Use `Detect` for new activations only", section);
        Assert.Contains("activate the new fingerprint first and delete the old machine", section);
        Assert.Contains("never rewrites or silently upgrades a fingerprint", section);
        Assert.Contains("may be selected", section);
        Assert.Contains("(CreateMachineRequest)null!", Readme());
    }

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

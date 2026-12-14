using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Tamga.Sdk.Tests.Support;
using Xunit;

namespace Tamga.Sdk.Tests.Offline;

/// <summary>The embedded vectors are byte-for-byte what PROVENANCE.md says they are (A13): a hand edit cannot go unnoticed.</summary>
public sealed partial class OfflineVectorProvenanceTests
{
    public static TheoryData<string> Files()
    {
        var data = new TheoryData<string>();
        foreach (var file in new[] { "offline-request-v1.json", "offline-bundle-v1.json", "Bundles/manifest.json", "Bundles/activate_valid.req", "Bundles/activate_valid.tamga", "Bundles/renew_valid.req", "Bundles/renew_valid.tamga", "Bundles/renew_older_than_activation.req", "Bundles/renew_older_than_activation.tamga" })
        {
            data.Add(file);
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(Files))]
    public void AnEmbeddedFileMatchesTheHashInProvenance(string file)
    {
        var table = Regex.Matches(ProvenanceText(), @"`(?<file>[^`]+)`\s*\|(?:[^|]*\|)?\s*`(?<hash>[0-9a-f]{64})`")
            .ToDictionary(m => m.Groups["file"].Value, m => m.Groups["hash"].Value);

        var actual = Convert.ToHexString(SHA256.HashData(OfflineVectors.Bytes(file))).ToLowerInvariant();

        Assert.Equal(table[file], actual);
    }

    [Fact]
    public void ProvenanceNamesTheMergedSourceCommit()
    {
        var text = ProvenanceText();

        Assert.Contains("`main`", text, StringComparison.Ordinal);
        Assert.Contains("`75d878416fa127e7bcaafadb7d57d39adb5365db`", text, StringComparison.Ordinal);
        Assert.DoesNotContain("Pending", text, StringComparison.Ordinal);
    }

    private static string ProvenanceText()
    {
        var dir = AppContext.BaseDirectory;
        while (dir is not null && !File.Exists(Path.Combine(dir, "Fixtures", "Offline", "PROVENANCE.md")))
        {
            dir = Path.GetDirectoryName(dir);
        }

        return File.ReadAllText(Path.Combine(dir ?? throw new FileNotFoundException("PROVENANCE.md"), "Fixtures", "Offline", "PROVENANCE.md"));
    }
}

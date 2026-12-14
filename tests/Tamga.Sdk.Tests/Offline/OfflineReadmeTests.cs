using System.Text.RegularExpressions;
using Tamga.Sdk.Offline;
using Xunit;

namespace Tamga.Sdk.Tests.Offline;

/// <summary>The README's offline section names only codes the SDK really throws, and names all of them.</summary>
public sealed partial class OfflineReadmeTests
{
    // One instance of every exception that carries a stable code, built the way the SDK builds it.
    private static readonly Dictionary<string, string> Codes = new[]
    {
        new OfflineBundleInvalidException().Code,
        new OfflineNoPendingRequestException().Code,
        new OfflineNonceMismatchException().Code,
        new OfflineBundleOutdatedException().Code,
        new OfflineBundleRevokedException().Code,
        new OfflineAlreadyInstalledException().Code,
        new OfflineReceiptLimitException().Code,
        new OfflineRequestTooLargeException(2000).Code,
        new ClockRollbackException(1, 2).Code,
        new StateTamperedException("x").Code,
        new StateMissingException("x").Code,
        new OfflineConfigurationException("x").Code,
    }.ToDictionary(code => code);

    private static string Section()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Tamga.sln")))
        {
            dir = dir.Parent;
        }

        var readme = File.ReadAllText(Path.Combine(dir!.FullName, "README.md"));
        var start = readme.IndexOf("## Offline activation", StringComparison.Ordinal);
        var end = readme.IndexOf("## Testing your integration", start, StringComparison.Ordinal);
        Assert.True(start >= 0 && end > start, "README lost its 'Offline activation' section.");
        return readme[start..end];
    }

    [GeneratedRegex("`([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)`")]
    private static partial Regex CodeToken();

    [Fact]
    public void EveryCodeTheReadmeNamesIsARealCode()
    {
        var named = CodeToken().Matches(Section()).Select(m => m.Groups[1].Value).Distinct().ToList();

        Assert.NotEmpty(named);
        Assert.All(named, code => Assert.True(Codes.ContainsKey(code) || KnownElsewhere.Contains(code), $"README names {code}, which no exception carries."));
    }

    [Fact]
    public void EveryOfflineCodeIsNamedInTheReadme()
    {
        var section = Section();

        Assert.All(Codes.Keys, code => Assert.Contains($"`{code}`", section, StringComparison.Ordinal));
    }

    // Codes of the licence-file layer and environment names the section mentions in passing.
    // Server answers and wire codes the recovery table and the naming note refer to, and the licence-file layer's own names.
    private static readonly HashSet<string> KnownElsewhere =
    [
        "DOTNET_SYSTEM_IO_DISABLEFILELOCKING",
        "OFFLINE_REQUEST_EXPIRED",
        "OFFLINE_REPLAY_EXPIRED",
        "OFFLINE_REQUEST_INVALID",
        "FILE_NOT_YET_VALID",
        "FINGERPRINT_MISMATCH",
    ];

    [Fact]
    public void EveryPublicOfflineExceptionIsCoveredByTheTable()
    {
        var types = typeof(OfflineActivator).Assembly.GetExportedTypes()
            .Where(t => t.Namespace == "Tamga.Sdk.Offline" && t.IsSubclassOf(typeof(Exception)) && !t.IsAbstract)
            .Select(t => t.Name)
            .Order()
            .ToList();

        Assert.Equal(
            [
                nameof(ClockRollbackException),
                nameof(OfflineAlreadyInstalledException),
                nameof(OfflineBundleInvalidException),
                nameof(OfflineBundleOutdatedException),
                nameof(OfflineBundleRevokedException),
                nameof(OfflineConfigurationException),
                nameof(OfflineNonceMismatchException),
                nameof(OfflineNoPendingRequestException),
                nameof(OfflineReceiptLimitException),
                nameof(OfflineRequestTooLargeException),
                nameof(StateMissingException),
                nameof(StateTamperedException),
            ],
            types);
    }

    [Fact]
    public void AConfigurationErrorIsNotAVerdictAnApplicationCatchesWithTheLicenceOnes()
    {
        Exception ex = new OfflineConfigurationException("bad");

        Assert.IsAssignableFrom<ArgumentException>(ex);
        Assert.False(ex is OfflineVerificationException);
        Assert.Equal("OFFLINE_CONFIG_INVALID", ((OfflineConfigurationException)ex).Code);
    }

    [Fact]
    public void TheTestBundleOptionsNeverPrintTheLicenceKey()
    {
        var options = new Tamga.Sdk.Testing.TestOfflineBundleOptions { LicenseKey = "SECRET-LICENCE-KEY" };

        Assert.DoesNotContain("SECRET-LICENCE-KEY", options.ToString(), StringComparison.Ordinal);
    }
}

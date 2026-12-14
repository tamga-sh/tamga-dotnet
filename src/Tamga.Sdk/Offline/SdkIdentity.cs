using System.Reflection;

namespace Tamga.Sdk.Offline;

/// <summary>The <c>sdk</c> member of an offline request: <c>tamga-dotnet/&lt;version&gt;</c>.</summary>
internal static class SdkIdentity
{
    public static string Value { get; } = Compose(typeof(SdkIdentity).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion);

    // The build metadata after '+' (a commit hash) is not part of the identity, and an assembly without a version reads 0.0.0.
    internal static string Compose(string? informationalVersion)
    {
        var version = informationalVersion?.Split('+')[0].Trim();
        return "tamga-dotnet/" + (string.IsNullOrEmpty(version) ? "0.0.0" : version);
    }
}

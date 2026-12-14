using System.Reflection;

namespace Tamga.Sdk.Offline;

/// <summary>The <c>sdk</c> member of an offline request: <c>tamga-dotnet/&lt;version&gt;</c>.</summary>
internal static class SdkIdentity
{
    public static string Value { get; } = "tamga-dotnet/" + Version();

    private static string Version()
    {
        var informational = typeof(SdkIdentity).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        var version = informational is null ? null : informational.Split('+')[0].Trim();
        return string.IsNullOrEmpty(version) ? "0.0.0" : version;
    }
}

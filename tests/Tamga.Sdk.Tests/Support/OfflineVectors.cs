using System.Text;
using System.Text.Json.Nodes;

namespace Tamga.Sdk.Tests.Support;

/// <summary>
/// The shared offline activation vectors and the server-minted bundles, embedded from Fixtures/Offline
/// (see its PROVENANCE.md). Verify-only: never compare a regenerated signature with a committed one.
/// </summary>
internal static class OfflineVectors
{
    public static JsonNode Requests => Load("offline-request-v1.json");

    public static JsonNode Bundles => Load("offline-bundle-v1.json");

    public static JsonNode ServerManifest => Load("Bundles/manifest.json");

    public static string ServerBundle(string file) => ReadText($"Bundles/{file}");

    public static byte[] Bytes(string name)
    {
        using var stream = typeof(OfflineVectors).Assembly.GetManifestResourceStream($"OfflineFixtures/{name}")
            ?? throw new InvalidOperationException($"missing embedded offline fixture {name}");
        using var buffer = new MemoryStream();
        stream.CopyTo(buffer);
        return buffer.ToArray();
    }

    public static JsonNode Load(string name) => JsonNode.Parse(ReadText(name))!;

    private static string ReadText(string name) => new UTF8Encoding(false, true).GetString(Bytes(name));
}

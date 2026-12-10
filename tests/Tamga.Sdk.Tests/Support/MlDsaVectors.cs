using System.Text;
using System.Text.Json.Nodes;

namespace Tamga.Sdk.Tests.Support;

/// <summary>
/// The shared ML-DSA-87 conformance vectors, embedded from Fixtures/MlDsa (see its PROVENANCE.md).
/// They are verify-only: ML-DSA signing is hedged (randomised), so a test must verify them and never
/// compare a re-generated signature to a committed one.
/// </summary>
internal static class MlDsaVectors
{
    /// <summary>The <c>ml_dsa_vectors.json</c> document.</summary>
    public static JsonNode Main => Load("ml_dsa_vectors.json");

    /// <summary>The vector account key, as the server publishes it: base64 of the 2614-byte SPKI DER.</summary>
    public static string PublicKeyB64 => Main["key"]!["public_key_spki_b64"]!.GetValue<string>();

    public static byte[] PublicKey => Convert.FromBase64String(PublicKeyB64);

    /// <summary>The expected <c>kid</c> of <see cref="PublicKey"/>.</summary>
    public static string Kid => Main["key"]!["kid"]!.GetValue<string>();

    /// <summary>A second, unrelated ML-DSA-87 public key (SPKI, base64) for wrong-key cases.</summary>
    public static string OtherPublicKeyB64 => Main["other_public_key_spki_b64"]!.GetValue<string>();

    /// <summary>The <c>certificate</c> PEM of the given vector node, newlines intact.</summary>
    public static string Certificate(JsonNode node) => node["certificate"]!.GetValue<string>();

    public static JsonNode Load(string name)
    {
        using var stream = typeof(MlDsaVectors).Assembly.GetManifestResourceStream($"MlDsaVectors/{name}")
            ?? throw new InvalidOperationException($"missing embedded vector file {name}");
        using var reader = new StreamReader(stream, Encoding.UTF8);
        return JsonNode.Parse(reader.ReadToEnd())!;
    }
}

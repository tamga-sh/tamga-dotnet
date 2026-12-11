using System.Text;
using System.Text.Json.Nodes;
using Tamga.Sdk.Crypto;

namespace Tamga.Sdk.Testing;

/// <summary>
/// Builds <c>v3.&lt;payload&gt;.&lt;signature&gt;</c> offline proofs in the server's format, signed by a
/// <see cref="TestSigningKey"/>, for <see cref="ProofV3Verifier"/> in an application's tests.
/// </summary>
/// <remarks><b>TEST ONLY.</b> See <see cref="TestSigningKey"/>: never ship a test public key or use it with real data.</remarks>
public static class TestOfflineProofs
{
    /// <summary>The JSON payload of a v3 proof: <c>v</c>, <c>iat</c>, <c>kid</c>, <c>account</c>, <c>license</c>, <c>machine</c> and <c>dataset</c>.</summary>
    /// <param name="key">The signing key; its id is the default <c>kid</c>.</param>
    /// <param name="options">What to put in the payload; all defaults when <see langword="null"/>.</param>
    /// <returns>The payload JSON.</returns>
    public static string Payload(TestSigningKey key, TestProofOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(key);
        options ??= new TestProofOptions();

        var root = new JsonObject
        {
            ["v"] = 3,
            ["iat"] = (options.IssuedAt ?? DateTimeOffset.UtcNow).ToUnixTimeSeconds(),
            ["kid"] = options.KeyId ?? key.KeyId,
            ["account"] = new JsonObject { ["id"] = options.AccountId.ToString() },
            ["license"] = new JsonObject
            {
                ["id"] = options.LicenseId.ToString(),
                ["policy_id"] = options.PolicyId.ToString(),
                ["product_id"] = options.ProductId.ToString(),
                ["status"] = options.Status,
                ["expiry"] = options.Expiry is { } expiry ? TestJson.Rfc3339(expiry) : null,
                ["suspended"] = options.Suspended,
            },
            ["machine"] = new JsonObject { ["id"] = options.MachineId.ToString(), ["fingerprint"] = options.Fingerprint },
            ["dataset"] = options.Dataset?.DeepClone() ?? new JsonObject(),
        };
        options.Customize?.Invoke(root);
        return root.ToJsonString();
    }

    /// <summary>A signed <c>v3.</c> proof with a payload built from <paramref name="options"/>.</summary>
    /// <param name="key">The signing key.</param>
    /// <param name="options">The payload contents; all defaults when <see langword="null"/>.</param>
    /// <returns>The proof string, as <c>meta.proof</c> carries it.</returns>
    public static string Create(TestSigningKey key, TestProofOptions? options = null) =>
        Create(key, Payload(key, options));

    /// <summary>A signed <c>v3.</c> proof whose payload is exactly <paramref name="payloadJson"/>.</summary>
    /// <param name="key">The signing key.</param>
    /// <param name="payloadJson">The payload JSON, taken as is: use it for shapes the typed options cannot express.</param>
    /// <returns>The proof string.</returns>
    public static string Create(TestSigningKey key, string payloadJson)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(payloadJson);

        var middle = TestJson.Base64Url(Encoding.UTF8.GetBytes(payloadJson));
        var signature = key.Sign(Encoding.ASCII.GetBytes(middle), SigningContext.OfflineProof);
        return $"{ProofV3Verifier.Prefix}{middle}.{TestJson.Base64Url(signature)}";
    }
}

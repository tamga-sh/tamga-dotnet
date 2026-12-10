using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

namespace Tamga.Sdk;

/// <summary>
/// <c>POST /machines/{id}/actions/generate-offline-proof</c> request body: <c>{ "meta": { "dataset": {...} } }</c>.
/// </summary>
public sealed record GenerateOfflineProofRequestMeta
{
    /// <summary>The caller-supplied dataset to embed in the offline proof's signed payload.</summary>
    [JsonPropertyName("dataset")]
    public JsonObject Dataset { get; init; } = new();
}

/// <summary>Request body for <c>POST /machines/{id}/actions/generate-offline-proof</c>.</summary>
public sealed record GenerateOfflineProofRequest
{
    /// <summary>The request's <c>meta</c> object, containing the dataset to sign.</summary>
    [JsonPropertyName("meta")]
    public required GenerateOfflineProofRequestMeta Meta { get; init; }
}

/// <summary>
/// The <c>meta.proof</c> string returned by <c>POST /machines/{id}/actions/generate-offline-proof</c>:
/// <c>v3.&lt;base64url payload&gt;.&lt;base64url signature&gt;</c>, signed with ML-DSA-87 by the account's
/// active key under the FIPS 204 context string <c>tamga/offline-proof/v3</c>.
/// </summary>
/// <remarks>
/// <para>
/// There is exactly one proof format. The permanent <c>v1x0.</c> RSA proof and the <c>v2.</c> Ed25519
/// proof (returned as <c>meta.proof_v2</c>) were removed by the server's ML-DSA-87 migration; <see cref="Parse"/> refuses
/// them with <see cref="UnsupportedAlgorithmException"/>, and nothing falls back to them.
/// </para>
/// <para>
/// The signature covers the ASCII bytes of the base64url payload segment, so it is checked
/// <em>before</em> anything is decoded. The payload is parsed JSON, never rebuilt, so unlike the
/// removed v1x0 proof there is no canonical-serialisation step to get byte-for-byte right.
/// Verification needs an embedded <see cref="Checkout.SigningKeySet"/> and the caller's
/// expectations, and requires a <see cref="ProofMaxAge"/> — see <see cref="ProofV3Verifier"/>.
/// </para>
/// </remarks>
public sealed class MachineProof
{
    /// <summary>The only version prefix this SDK recognizes.</summary>
    public const string VersionPrefix = ProofV3Verifier.Prefix;

    private MachineProof(string value) => Value = value;

    /// <summary>The whole proof string, <c>v3.&lt;payload&gt;.&lt;signature&gt;</c>.</summary>
    public string Value { get; }

    /// <summary>
    /// Wraps a <c>meta.proof</c> string, enforcing only its version prefix and that it is not empty
    /// after it. The structure and signature are checked by <see cref="Verify"/>.
    /// </summary>
    /// <exception cref="UnsupportedAlgorithmException">The string does not start with <c>v3.</c> — including every <c>v1x0.</c> and <c>v2.</c> proof.</exception>
    /// <exception cref="OfflineFileFormatException">The prefix is present but nothing follows it.</exception>
    public static MachineProof Parse(string proof)
    {
        ArgumentNullException.ThrowIfNull(proof);

        if (!proof.StartsWith(VersionPrefix, StringComparison.Ordinal))
        {
            throw new UnsupportedAlgorithmException(
                $"Unrecognized offline proof format: expected the '{VersionPrefix}' prefix. The v1x0 (RSA) and v2 (Ed25519) proofs were removed by the server's ML-DSA-87 migration and no longer verify.");
        }

        if (proof.Length == VersionPrefix.Length)
        {
            throw new OfflineFileFormatException("Offline proof was empty after the version prefix.");
        }

        return new MachineProof(proof);
    }

    /// <summary>
    /// Verifies the proof against an embedded <see cref="Checkout.SigningKeySet"/> and the caller's
    /// expectations. See <see cref="ProofV3Verifier.Verify"/> for the steps and errors.
    /// </summary>
    public VerifiedProofV3 Verify(Checkout.SigningKeySet keySet, ProofV3Expectations expected, ProofMaxAge maxAge, TimeProvider? clock = null) =>
        ProofV3Verifier.Verify(Value, keySet, expected, maxAge, clock);

    /// <inheritdoc />
    public override string ToString() => Value;
}

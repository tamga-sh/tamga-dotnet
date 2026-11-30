using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Tamga.Sdk.Checkout;
using Tamga.Sdk.Crypto;

namespace Tamga.Sdk;

/// <summary>
/// How old an offline proof may be. A required argument on purpose: a proof is a signed
/// "this machine was valid at <c>iat</c>" statement, and with no age limit a copy of last year's
/// proof is as good as today's. Pass <see cref="Unlimited"/> to say "I know".
/// </summary>
public readonly record struct ProofMaxAge
{
    private ProofMaxAge(TimeSpan? value) => Value = value;

    /// <summary>The age limit, or <see langword="null"/> for <see cref="Unlimited"/>.</summary>
    public TimeSpan? Value { get; }

    /// <summary>No age limit — an explicit decision, not a default.</summary>
    public static ProofMaxAge Unlimited => new(null);

    /// <summary>A proof older than <paramref name="age"/> is refused with <see cref="ProofTooOldException"/>.</summary>
    public static ProofMaxAge Of(TimeSpan age) =>
        age < TimeSpan.Zero ? throw new ArgumentOutOfRangeException(nameof(age), "max age must not be negative.") : new(age);
}

/// <summary>What the verifier expects a v2 proof to say. Everything but the optional members is mandatory.</summary>
public sealed record ProofV2Expectations
{
    /// <summary>The account the proof must have been issued for.</summary>
    public required Guid AccountId { get; init; }

    /// <summary>The machine the proof must have been issued for.</summary>
    public required Guid MachineId { get; init; }

    /// <summary>The fingerprint the proof must name.</summary>
    public required string Fingerprint { get; init; }

    /// <summary>When set, the proof's license must be this one.</summary>
    public Guid? LicenseId { get; init; }

    /// <summary>When set, the proof's license must belong to this product.</summary>
    public Guid? ProductId { get; init; }

    /// <summary>
    /// When set, the proof's <c>dataset</c> must deep-equal this. Put a verifier-chosen nonce in
    /// the dataset when generating the proof and require it here, and a proof cannot be replayed.
    /// </summary>
    public JsonNode? Dataset { get; init; }
}

/// <summary>A v2 proof that passed every check.</summary>
/// <param name="IssuedAt">The signed <c>iat</c>, seconds since the Unix epoch.</param>
/// <param name="LicenseId">The proof's license.</param>
/// <param name="PolicyId">The proof's policy, when signed.</param>
/// <param name="ProductId">The proof's product, when signed.</param>
/// <param name="Payload">The verified payload JSON, so a future signed field is never lost.</param>
public sealed record VerifiedProofV2(long IssuedAt, Guid? LicenseId, Guid? PolicyId, Guid? ProductId, JsonElement Payload);

/// <summary><c>PROOF_MISMATCH</c> — a verified v2 proof names a different account, machine or dataset than expected.</summary>
public sealed class ProofMismatchException : OfflineVerificationException
{
    /// <summary>Constructs the exception.</summary>
    public ProofMismatchException(string what)
        : base("PROOF_MISMATCH", $"The offline proof does not match the expected {what}.") { }
}

/// <summary>Verifies <c>proof_v2</c> strings: <c>v2.&lt;b64url payload&gt;.&lt;b64url Ed25519 signature&gt;</c>.</summary>
public static class ProofV2Verifier
{
    private const string Prefix = "v2.";
    private const long ClockSkewSeconds = 60;

    /// <summary>
    /// Verifies <paramref name="proof"/> in this order: format; signature over the ASCII bytes of the
    /// middle segment against the key set (BEFORE anything is decoded); decode; <c>v == 2</c>;
    /// account/machine/fingerprint; optional license and product; <c>suspended</c>; <c>iat</c> in the
    /// future; <paramref name="maxAge"/>; optional dataset.
    /// </summary>
    /// <param name="proof">The <c>meta.proof_v2</c> string.</param>
    /// <param name="keySet">Keys compiled into the application — never merged with keys fetched at runtime.</param>
    /// <param name="expected">What the proof must say.</param>
    /// <param name="maxAge">The oldest acceptable proof; <see cref="ProofMaxAge.Unlimited"/> to accept any age.</param>
    /// <param name="clock">The clock; defaults to the system clock. Inject a trusted one.</param>
    /// <exception cref="OfflineFileFormatException">The proof or its payload is malformed.</exception>
    /// <exception cref="SignatureVerificationException">No key in the set verifies the signature.</exception>
    /// <exception cref="LicenseSuspendedException">The signed license state is suspended.</exception>
    /// <exception cref="ProofNotYetValidException"><c>iat</c> is more than 60 s in the future.</exception>
    /// <exception cref="ProofTooOldException">The proof is older than <paramref name="maxAge"/>.</exception>
    public static VerifiedProofV2 Verify(string proof, SigningKeySet keySet, ProofV2Expectations expected, ProofMaxAge maxAge, TimeProvider? clock = null)
    {
        ArgumentNullException.ThrowIfNull(proof);
        ArgumentNullException.ThrowIfNull(keySet);
        ArgumentNullException.ThrowIfNull(expected);

        var segments = proof.Split('.');
        if (segments.Length != 3 || segments[0] + "." != Prefix || segments[1].Length == 0 || segments[2].Length == 0)
        {
            throw new OfflineFileFormatException("Offline proof is not 'v2.<payload>.<signature>'.");
        }

        var signature = DecodeBase64Url(segments[2]);
        if (signature is null || signature.Length != 64)
        {
            throw new SignatureVerificationException("Offline proof signature is not a 64-byte base64url value.");
        }

        var signedBytes = Encoding.ASCII.GetBytes(segments[1]);
        if (keySet.FindVerifyingKey(publicKey => Ed25519.Verify(publicKey, signedBytes, signature)) is null)
        {
            throw new SignatureVerificationException("Offline proof signature did not verify against any key in the supplied key set.");
        }

        var payloadBytes = DecodeBase64Url(segments[1]) ?? throw new OfflineFileFormatException("Offline proof payload is not base64url.");
        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(payloadBytes);
        }
        catch (JsonException ex)
        {
            throw new OfflineFileFormatException($"Offline proof payload is not JSON: {ex.Message}");
        }

        using (document)
        {
            var root = document.RootElement.Clone();
            return Check(root, expected, maxAge, (clock ?? TimeProvider.System).GetUtcNow().ToUnixTimeSeconds());
        }
    }

    private static VerifiedProofV2 Check(JsonElement root, ProofV2Expectations expected, ProofMaxAge maxAge, long now)
    {
        if (root.ValueKind != JsonValueKind.Object || Long(root, "v") != 2)
        {
            throw new OfflineFileFormatException("Offline proof payload is not version 2.");
        }

        var iat = Long(root, "iat") ?? throw new OfflineFileFormatException("Offline proof payload has no iat.");

        if (Id(Obj(root, "account"), "id") != expected.AccountId)
        {
            throw new ProofMismatchException("account");
        }

        var machine = Obj(root, "machine");
        if (Id(machine, "id") != expected.MachineId)
        {
            throw new ProofMismatchException("machine");
        }

        if (!string.Equals(Str(machine, "fingerprint"), expected.Fingerprint, StringComparison.Ordinal))
        {
            throw new FingerprintMismatchException();
        }

        var license = Obj(root, "license");
        var licenseId = Id(license, "id");
        var productId = Id(license, "product_id");
        if (expected.LicenseId is { } wantLicense && licenseId != wantLicense)
        {
            throw new LicenseMismatchException("The offline proof was issued for a different license than the expected one.");
        }

        if (expected.ProductId is { } wantProduct && productId != wantProduct)
        {
            throw new ProductMismatchException(wantProduct, productId);
        }

        if (license.ValueKind == JsonValueKind.Object && license.TryGetProperty("suspended", out var suspended) && suspended.ValueKind == JsonValueKind.True)
        {
            throw new LicenseSuspendedException(new TamgaApiError { Status = 0, Code = "LICENSE_SUSPENDED", Detail = "The license named by the offline proof is suspended." });
        }

        if (iat > now + ClockSkewSeconds)
        {
            throw new ProofNotYetValidException(iat);
        }

        if (maxAge.Value is { } age && now - iat > (long)age.TotalSeconds)
        {
            throw new ProofTooOldException(iat, (long)age.TotalSeconds);
        }

        if (expected.Dataset is { } dataset)
        {
            var actual = root.TryGetProperty("dataset", out var d) ? JsonNode.Parse(d.GetRawText()) : null;
            if (!JsonNode.DeepEquals(actual, dataset))
            {
                throw new ProofMismatchException("dataset");
            }
        }

        return new VerifiedProofV2(iat, licenseId, Id(license, "policy_id"), productId, root);
    }

    private static JsonElement Obj(JsonElement parent, string name) =>
        parent.ValueKind == JsonValueKind.Object && parent.TryGetProperty(name, out var child) ? child : default;

    private static string? Str(JsonElement parent, string name) =>
        parent.ValueKind == JsonValueKind.Object && parent.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static Guid? Id(JsonElement parent, string name) => Guid.TryParse(Str(parent, name), out var g) ? g : null;

    private static long? Long(JsonElement parent, string name) =>
        parent.ValueKind == JsonValueKind.Object && parent.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt64(out var n) ? n : null;

    private static byte[]? DecodeBase64Url(string value)
    {
        // Strictly the base64url alphabet, unpadded: '+', '/', '=' and whitespace would make the
        // (unsigned-by-itself) signature segment malleable.
        if (value.Length == 0 || value.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '-' or '_')))
        {
            return null;
        }

        var padded = value.Replace('-', '+').Replace('_', '/');
        padded = padded.PadRight(padded.Length + ((4 - (padded.Length % 4)) % 4), '=');
        try
        {
            return Convert.FromBase64String(padded);
        }
        catch (FormatException)
        {
            return null;
        }
    }
}

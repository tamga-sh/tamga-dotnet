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
/// <remarks>
/// <c>default(ProofMaxAge)</c> is neither a limit nor <see cref="Unlimited"/>: verification refuses
/// it with <see cref="ArgumentException"/>, so only the explicit sentinel disables the age check.
/// </remarks>
public readonly record struct ProofMaxAge
{
    private ProofMaxAge(TimeSpan? value, bool isUnlimited)
    {
        Value = value;
        IsUnlimited = isUnlimited;
    }

    /// <summary>The age limit, or <see langword="null"/> for <see cref="Unlimited"/> (and for <c>default</c>, which is refused).</summary>
    public TimeSpan? Value { get; }

    /// <summary>Whether this is <see cref="Unlimited"/>, the only value that disables the age check.</summary>
    public bool IsUnlimited { get; }

    /// <summary>No age limit — an explicit decision, not a default.</summary>
    public static ProofMaxAge Unlimited => new(null, isUnlimited: true);

    /// <summary>A proof older than <paramref name="age"/> is refused with <see cref="ProofTooOldException"/>.</summary>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="age"/> is negative.</exception>
    public static ProofMaxAge Of(TimeSpan age) =>
        age < TimeSpan.Zero ? throw new ArgumentOutOfRangeException(nameof(age), "max age must not be negative.") : new(age, isUnlimited: false);
}

/// <summary>What the verifier expects a v3 proof to say. Everything but the optional members is mandatory.</summary>
public sealed record ProofV3Expectations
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

/// <summary>A v3 proof that passed every check.</summary>
/// <param name="IssuedAt">The signed <c>iat</c>, seconds since the Unix epoch.</param>
/// <param name="LicenseId">The proof's license.</param>
/// <param name="PolicyId">The proof's policy, when signed.</param>
/// <param name="ProductId">The proof's product, when signed.</param>
/// <param name="Payload">The verified payload JSON, so a future signed field is never lost.</param>
public sealed record VerifiedProofV3(long IssuedAt, Guid? LicenseId, Guid? PolicyId, Guid? ProductId, JsonElement Payload);

/// <summary><c>PROOF_MISMATCH</c> — a verified v3 proof names a different account, machine or dataset than expected.</summary>
public sealed class ProofMismatchException : OfflineVerificationException
{
    /// <summary>Constructs the exception.</summary>
    public ProofMismatchException(string what)
        : base("PROOF_MISMATCH", $"The offline proof does not match the expected {what}.") { }
}

/// <summary>
/// Verifies offline proofs (<c>meta.proof</c>): <c>v3.&lt;b64url payload&gt;.&lt;b64url signature&gt;</c>, where the
/// signature is the 4627-byte ML-DSA-87 signature (FIPS 204 context string
/// <c>tamga/offline-proof/v3</c>) over the ASCII bytes of the middle segment. The earlier <c>v1x0.</c> (RSA) and <c>v2.</c> (Ed25519) proofs were removed
/// server-side by the ML-DSA-87 migration and are refused here.
/// </summary>
public static class ProofV3Verifier
{
    internal const string Prefix = "v3.";
    private const long ClockSkewSeconds = 60;

    /// <summary>
    /// Verifies <paramref name="proof"/> in this order: format; signature over the ASCII bytes of the
    /// middle segment against the key set (BEFORE anything is decoded); decode; <c>v == 3</c>;
    /// account/machine/fingerprint; optional license and product; <c>suspended</c>; <c>iat</c> in the
    /// future; <paramref name="maxAge"/>; optional dataset.
    /// </summary>
    /// <param name="proof">The <c>meta.proof</c> string.</param>
    /// <param name="keySet">Keys compiled into the application — never merged with keys fetched at runtime.</param>
    /// <param name="expected">What the proof must say.</param>
    /// <param name="maxAge">The oldest acceptable proof; <see cref="ProofMaxAge.Unlimited"/> to accept any age.</param>
    /// <param name="clock">The clock; defaults to the system clock. Inject a trusted one.</param>
    /// <exception cref="UnsupportedAlgorithmException">The proof does not start with <c>v3.</c> — including every <c>v1x0.</c> and <c>v2.</c> proof.</exception>
    /// <exception cref="OfflineFileFormatException">The proof or its payload is malformed.</exception>
    /// <exception cref="SignatureVerificationException">The signature segment is malformed or no key in the set verifies it.</exception>
    /// <exception cref="LicenseSuspendedException">The signed license state is suspended.</exception>
    /// <exception cref="ProofNotYetValidException"><c>iat</c> is more than 60 s in the future.</exception>
    /// <exception cref="ProofTooOldException">The proof is older than <paramref name="maxAge"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="maxAge"/> is <c>default(ProofMaxAge)</c> rather than a limit or <see cref="ProofMaxAge.Unlimited"/>.</exception>
    /// <exception cref="ArgumentOutOfRangeException">The clock reads before the Unix epoch.</exception>
    public static VerifiedProofV3 Verify(string proof, SigningKeySet keySet, ProofV3Expectations expected, ProofMaxAge maxAge, TimeProvider? clock = null)
    {
        ArgumentNullException.ThrowIfNull(proof);
        ArgumentNullException.ThrowIfNull(keySet);
        ArgumentNullException.ThrowIfNull(expected);
        if (!maxAge.IsUnlimited && maxAge.Value is null)
        {
            throw new ArgumentException("maxAge must be ProofMaxAge.Of(...) or ProofMaxAge.Unlimited; default(ProofMaxAge) is refused.", nameof(maxAge));
        }

        var now = (clock ?? TimeProvider.System).GetUtcNow().ToUnixTimeSeconds();
        if (now < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(clock), now, "The clock is before the Unix epoch; refusing to verify against it.");
        }

        if (!proof.StartsWith(Prefix, StringComparison.Ordinal))
        {
            throw new UnsupportedAlgorithmException(
                $"Unrecognized offline proof format: expected the '{Prefix}' prefix. The v1x0 (RSA) and v2 (Ed25519) proofs were removed by the server's ML-DSA-87 migration and no longer verify.");
        }

        var segments = proof.Split('.');
        if (segments.Length != 3 || segments[1].Length == 0 || segments[2].Length == 0)
        {
            throw new OfflineFileFormatException("Offline proof is not 'v3.<payload>.<signature>'.");
        }

        // A malformed signature segment gets the same verdict as a signature no key verifies, so the
        // error never depends on which of the two a forger produced.
        var signature = DecodeBase64Url(segments[2]);
        if (signature is null || signature.Length != MlDsa87.SignatureLength)
        {
            throw keySet.NoKeyVerified("Offline proof");
        }

        var signedBytes = Encoding.ASCII.GetBytes(segments[1]);
        if (keySet.FindVerifyingKey(publicKey => MlDsa87.Verify(publicKey, SigningContext.OfflineProof, signedBytes, signature)) is null)
        {
            throw keySet.NoKeyVerified("Offline proof");
        }

        var payloadBytes = DecodeBase64Url(segments[1]) ?? throw new OfflineFileFormatException("Offline proof payload is not base64url.");
        JsonDocument document;
        try
        {
            StrictJson.Validate(payloadBytes);
            document = JsonDocument.Parse(payloadBytes);
        }
        catch (Exception ex) when (StrictJson.IsInputFailure(ex))
        {
            throw new OfflineFileFormatException($"Offline proof payload is not strict JSON: {ex.Message}");
        }

        using (document)
        {
            var root = document.RootElement.Clone();
            return Check(root, expected, maxAge, now);
        }
    }

    private static VerifiedProofV3 Check(JsonElement root, ProofV3Expectations expected, ProofMaxAge maxAge, long now)
    {
        if (root.ValueKind != JsonValueKind.Object || Long(root, "v") != 3)
        {
            throw new OfflineFileFormatException("Offline proof payload is not version 3.");
        }

        var iat = Long(root, "iat") ?? throw new OfflineFileFormatException("Offline proof payload has no iat.");
        if (iat < 0)
        {
            // Also keeps `now - iat` below from overflowing into a passing age.
            throw new OfflineFileFormatException("Offline proof iat is negative.");
        }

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

        return new VerifiedProofV3(iat, licenseId, Id(license, "policy_id"), productId, root);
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

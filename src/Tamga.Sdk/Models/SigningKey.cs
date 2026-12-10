using System.Text.Json.Serialization;
using Tamga.Sdk.Crypto;

namespace Tamga.Sdk.Models;

/// <summary>
/// The JSON:API <c>attributes</c> bag of a <c>signing-keys</c> resource:
/// <c>{ algorithm, publicKey, status, created, retired }</c>.
/// </summary>
/// <remarks>
/// GOTCHA: <c>publicKey</c> is camelCase — an explicit <c>#[serde(rename)]</c> server-side
/// (<c>accounts/serializer.rs:111-112</c>) in an otherwise lowercase bag. Do not generalise the
/// casing to its neighbours; <c>algorithm</c>/<c>status</c>/<c>created</c>/<c>retired</c> are
/// plain.
///
/// <c>retired</c> is <em>absent</em> rather than null while a key is active — the server marks it
/// <c>skip_serializing_if = "Option::is_none"</c> (<c>serializer.rs:115-116</c>).
///
/// Every property is nullable even though the server declares each non-optional, so one unexpected
/// omission degrades to <see langword="null"/> on one key rather than failing the whole list
/// decode and stranding an account's entire key history.
/// </remarks>
public sealed record SigningKeyAttributes
{
    /// <summary>The signing algorithm — <c>ml_dsa_87</c> on every row the server publishes.</summary>
    [JsonPropertyName("algorithm")]
    public string? Algorithm { get; init; }

    /// <summary>The public key, standard base64 of the 2614-byte ML-DSA-87 SubjectPublicKeyInfo DER. Note the camelCase wire name.</summary>
    [JsonPropertyName("publicKey")]
    public string? PublicKey { get; init; }

    /// <summary><c>active</c> or <c>retired</c>.</summary>
    [JsonPropertyName("status")]
    public string? Status { get; init; }

    /// <summary>When the key was created.</summary>
    [JsonPropertyName("created")]
    public DateTimeOffset? Created { get; init; }

    /// <summary>When the key was retired, or <see langword="null"/> while it is active.</summary>
    [JsonPropertyName("retired")]
    public DateTimeOffset? Retired { get; init; }
}

/// <summary>
/// A JSON:API <c>signing-keys</c> resource: <c>{ type, id, attributes }</c>, where <c>id</c> is the
/// <c>kid</c> itself.
/// </summary>
/// <remarks>
/// CRITICAL — this cannot reuse <see cref="JsonApiResource{TAttributes}"/>, and the reason is a
/// hard type mismatch rather than a style preference: that type declares <c>id</c> as a
/// <see cref="Guid"/>, and a <c>kid</c> is sixteen hex characters
/// (<c>"51643eac9777b63a"</c>). <see cref="Guid"/> cannot parse sixteen hex characters, so decoding
/// a key set through the shared envelope throws <see cref="System.Text.Json.JsonException"/> on
/// every response the server can produce.
///
/// Note also that <c>id</c> is a sibling of <c>attributes</c>, not a member of it. Decoding
/// straight into a flat model — skipping the envelope — is a defect this repo has actually shipped
/// (the component/process routes), and it is silent: with no
/// <c>UnmappedMemberHandling</c> configured, the unknown <c>data</c> key is ignored and the caller
/// gets a well-formed object full of empty strings.
/// </remarks>
public sealed record SigningKeyResource
{
    /// <summary>The resource type discriminator — always <c>"signing-keys"</c>.</summary>
    [JsonPropertyName("type")]
    public string Type { get; init; } = "";

    /// <summary>
    /// The resource id, which <b>is</b> the <c>kid</c> an offline file's claim names — the server
    /// sets <c>id: k.kid</c> from the same value it writes into the file
    /// (<c>accounts/serializer.rs:122-123</c>).
    /// </summary>
    [JsonPropertyName("id")]
    public string Id { get; init; } = "";

    /// <summary>The resource's attributes payload.</summary>
    [JsonPropertyName("attributes")]
    public SigningKeyAttributes? Attributes { get; init; }
}

/// <summary>
/// The JSON:API envelope for <c>GET /accounts/{account_id}/signing-keys</c>:
/// <c>{ "data": [ { type, id, attributes }, ... ] }</c>.
/// </summary>
/// <remarks>
/// A separate envelope from <see cref="JsonApiListDocument{TAttributes}"/> for the same reason
/// <see cref="SigningKeyResource"/> is separate from <see cref="JsonApiResource{TAttributes}"/> —
/// the string <c>id</c>. See that type's remarks.
/// </remarks>
public sealed record SigningKeyListDocument
{
    /// <summary>The account's published keys, newest first.</summary>
    [JsonPropertyName("data")]
    public IReadOnlyList<SigningKeyResource> Data { get; init; } = Array.Empty<SigningKeyResource>();

    /// <summary>The errors returned instead of <see cref="Data"/> when the request failed.</summary>
    [JsonPropertyName("errors")]
    public IReadOnlyList<TamgaApiError>? Errors { get; init; }
}

/// <summary>
/// One public signing key an account has held — current or retired — as published by
/// <c>GET /accounts/{account_id}/signing-keys</c>.
/// </summary>
/// <remarks>
/// <para>
/// The point of this type is key rotation. An offline <c>.lic</c> or <c>.machine</c> file carries a
/// <c>kid</c> claim inside its signed bytes naming the key that signed it, and the account keeps
/// every key it has ever used (<c>account_signing_keys</c>). Without the key set, a file signed
/// before a rotation fails against the current key and reports the <em>same</em>
/// <see cref="SignatureVerificationException"/> a forged file does — so a paying customer holding a
/// perfectly authentic file is indistinguishable from an attacker. With it, the two are separate
/// conditions. See <see cref="Checkout.SigningKeySet"/>.
/// </para>
/// <para>
/// <b>A key set does not have to come from the network</b>, and for most embedded clients it
/// cannot: see the permission note on <c>TamgaClient.ListSigningKeysAsync</c>. Build keys with
/// <see cref="FromMlDsa87PublicKey"/> to pin them at build time, and verification works with no
/// network at all.
/// </para>
/// </remarks>
public sealed record SigningKey
{
    /// <summary>The <c>algorithm</c> value the server publishes for every key: ML-DSA-87 (FIPS 204).</summary>
    public const string MlDsa87Algorithm = "ml_dsa_87";

    /// <summary>Wire <c>status</c> for the key currently signing new files. At most one per algorithm.</summary>
    public const string ActiveStatus = "active";

    /// <summary>Wire <c>status</c> for a key kept for verification only.</summary>
    public const string RetiredStatus = "retired";

    /// <summary>The length of an ML-DSA-87 public key's SubjectPublicKeyInfo DER, in bytes.</summary>
    public const int MlDsa87PublicKeyLength = MlDsa87.SpkiLength;

    /// <summary>
    /// The key's id — the JSON:API resource <c>id</c>, and the value an offline file's <c>kid</c>
    /// claim names.
    /// </summary>
    /// <remarks>
    /// Taken from the served <c>id</c>, not computed, on anything that came off the wire. The
    /// server derives it from <see cref="PublicKey"/> by the rule
    /// <see cref="MlDsa87.KeyId(string)"/> implements, so it is checkable rather than merely
    /// trusted — see <see cref="KeyIdIsSelfConsistent"/>.
    /// </remarks>
    public required string KeyId { get; init; }

    /// <summary>The signing algorithm — <see cref="MlDsa87Algorithm"/>.</summary>
    public string Algorithm { get; init; } = MlDsa87Algorithm;

    /// <summary>
    /// The public key <b>exactly as the server publishes it</b>: standard base64 of the 2614-byte
    /// ML-DSA-87 SubjectPublicKeyInfo DER.
    /// </summary>
    /// <remarks>
    /// Kept as the published string so what an application pins is what the server serves. The
    /// <c>kid</c> hashes the <em>decoded</em> DER bytes, not this string — see
    /// <see cref="MlDsa87.KeyId(string)"/>. Use <see cref="TryGetPublicKeyBytes"/> for the decoded form.
    /// </remarks>
    public required string PublicKey { get; init; }

    /// <summary>
    /// <see cref="ActiveStatus"/> or <see cref="RetiredStatus"/> as served; empty when a fetched row
    /// carried no status.
    /// </summary>
    /// <remarks>
    /// Deliberately a <see cref="string"/> and not an enum, so an unknown future status does not fail
    /// a whole decode. Only the exact value <see cref="ActiveStatus"/> makes a key
    /// <see cref="IsLive">live</see>.
    /// </remarks>
    public string Status { get; init; } = ActiveStatus;

    /// <summary>When the key was created.</summary>
    public DateTimeOffset? Created { get; init; }

    /// <summary>When the key was retired, or <see langword="null"/> while it is active.</summary>
    public DateTimeOffset? Retired { get; init; }

    /// <summary>
    /// This key's id as computed locally from <see cref="PublicKey"/>, independently of what the
    /// server served; empty when <see cref="PublicKey"/> is not valid base64.
    /// </summary>
    public string ComputedKeyId
    {
        get
        {
            try
            {
                return MlDsa87.KeyId(PublicKey);
            }
            catch (FormatException)
            {
                return string.Empty;
            }
        }
    }

    /// <summary>
    /// Whether the server-published <see cref="KeyId"/> matches the one derived from
    /// <see cref="PublicKey"/>.
    /// </summary>
    /// <remarks>
    /// A <see cref="Checkout.SigningKeySet"/> never uses a key for which this is <see langword="false"/>;
    /// <see cref="Checkout.SigningKeySet.InconsistentKeys"/> lists such keys. A mismatch from the
    /// server is worth reporting upstream.
    /// </remarks>
    public bool KeyIdIsSelfConsistent =>
        string.Equals(ComputedKeyId, KeyId, StringComparison.Ordinal);

    /// <summary>Whether this key is retired — kept for verification, no longer signing.</summary>
    public bool IsRetired => string.Equals(Status, RetiredStatus, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Whether this key may verify a signed validation response: <see cref="Status"/> is exactly
    /// <see cref="ActiveStatus"/> and <see cref="Retired"/> is unset.
    /// </summary>
    /// <remarks>
    /// An allowlist: any other status — retired, unknown, missing or differently cased — or any
    /// <see cref="Retired"/> value makes the key non-live. A validation response is signed by the
    /// active key at the moment it is served, so a retired key has no business vouching for one.
    /// Files and proofs are long-lived and keep accepting every usable key in the set. A key
    /// pinned with <see cref="FromMlDsa87PublicKey"/> is live unless the application passes
    /// <see cref="RetiredStatus"/>.
    /// </remarks>
    public bool IsLive => string.Equals(Status, ActiveStatus, StringComparison.Ordinal) && Retired is null;

    /// <summary>Whether this key's <see cref="Algorithm"/> is ML-DSA-87.</summary>
    public bool IsMlDsa87 => string.Equals(Algorithm, MlDsa87Algorithm, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Decodes <see cref="PublicKey"/> into the SubjectPublicKeyInfo DER ML-DSA-87 verification needs,
    /// returning <see langword="false"/> rather than throwing when it is not valid base64 of a
    /// ML-DSA-87 SPKI (exactly <see cref="MlDsa87PublicKeyLength"/> bytes with the <c>id-ml-dsa-87</c> prefix).
    /// </summary>
    /// <remarks>
    /// The shape check pins the algorithm and parameter set: an SPKI for ML-DSA-44/65, an elliptic
    /// curve or RSA is refused here, so such a row is never <em>usable</em>.
    /// </remarks>
    public bool TryGetPublicKeyBytes(out byte[] bytes)
    {
        try
        {
            var decoded = Convert.FromBase64String(PublicKey);
            if (!MlDsa87.HasSpkiShape(decoded))
            {
                bytes = Array.Empty<byte>();
                return false;
            }

            bytes = decoded;
            return true;
        }
        catch (FormatException)
        {
            bytes = Array.Empty<byte>();
            return false;
        }
    }

    /// <summary>
    /// Builds an ML-DSA-87 key record from the published public key alone, deriving
    /// <see cref="KeyId"/> locally.
    /// </summary>
    /// <remarks>
    /// The intended way to pin a key into an application binary: a caller who has the public key
    /// does not also need to be told its id, because the id is a function of the key. This is the
    /// path that makes offline verification work with no network access — which matters here more
    /// than usual, since a license-key credential cannot call the key-set endpoint at all.
    /// </remarks>
    /// <param name="publicKey">The public key, standard base64 of the 2614-byte SubjectPublicKeyInfo DER (<c>mlDsa87PublicKey</c> on the account, <c>publicKey</c> in the key set).</param>
    /// <param name="status">The key's status; defaults to <see cref="ActiveStatus"/>.</param>
    /// <exception cref="FormatException"><paramref name="publicKey"/> is not valid base64, so no <c>kid</c> can be derived.</exception>
    public static SigningKey FromMlDsa87PublicKey(string publicKey, string status = ActiveStatus)
    {
        ArgumentNullException.ThrowIfNull(publicKey);

        return new SigningKey
        {
            KeyId = MlDsa87.KeyId(publicKey),
            Algorithm = MlDsa87Algorithm,
            PublicKey = publicKey,
            Status = status,
        };
    }

    /// <summary>
    /// Maps a JSON:API <c>signing-keys</c> resource onto this model, taking <see cref="KeyId"/>
    /// from the resource <c>id</c>. A <see cref="Checkout.SigningKeySet"/> uses the key only when that
    /// id equals the <c>kid</c> computed from the public key (<see cref="KeyIdIsSelfConsistent"/>).
    /// A missing <c>status</c> stays empty, so the key is not <see cref="IsLive">live</see>.
    /// </summary>
    public static SigningKey FromResource(SigningKeyResource resource)
    {
        ArgumentNullException.ThrowIfNull(resource);

        var attributes = resource.Attributes;
        return new SigningKey
        {
            KeyId = resource.Id,
            Algorithm = attributes?.Algorithm ?? MlDsa87Algorithm,
            PublicKey = attributes?.PublicKey ?? "",
            Status = attributes?.Status ?? string.Empty,
            Created = attributes?.Created,
            Retired = attributes?.Retired,
        };
    }
}

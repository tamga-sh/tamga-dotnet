using System.Text.Json;
using System.Text.Json.Serialization;

namespace Tamga.Sdk.Models;

/// <summary>
/// <c>meta.scope</c> on the validate-by-ID endpoint. All 8 fields are optional; unset fields are
/// omitted on serialize (see <see cref="TamgaJsonOptions"/>).
/// </summary>
/// <remarks>
/// SIX of the eight fields are enforced server-side and are sent on the wire:
/// <see cref="Product"/>, <see cref="Policy"/>, <see cref="User"/>, <see cref="Environment"/>,
/// <see cref="Entitlements"/> and <see cref="Fingerprint"/>.
///
/// The remaining two — <see cref="Version"/> and <see cref="Checksum"/> — are NOT ignored by the
/// server any more; they are rejected. Sending either one makes the server answer
/// <c>422 SCOPE_NOT_SUPPORTED</c> before any validation runs, so the caller gets no
/// <c>meta.valid</c> at all: the whole validate call fails. Because "silently ignored" and "fails
/// the entire request" are wildly different failure modes for existing callers, this SDK now
/// refuses to put them on the wire — see their per-member remarks. They remain on the type so
/// existing code still compiles; they simply no longer reach the server.
/// </remarks>
public sealed record Scope
{
    /// <summary>Restricts validation to this product ID. Enforced server-side.</summary>
    [JsonPropertyName("product")]
    public Guid? Product { get; init; }

    /// <summary>Restricts validation to this policy ID. Enforced server-side.</summary>
    [JsonPropertyName("policy")]
    public Guid? Policy { get; init; }

    /// <summary>Restricts validation to this user ID. Enforced server-side.</summary>
    [JsonPropertyName("user")]
    public Guid? User { get; init; }

    /// <summary>Restricts validation to this environment ID. Enforced server-side.</summary>
    [JsonPropertyName("environment")]
    public Guid? Environment { get; init; }

    /// <summary>
    /// Entitlement <b>codes</b> the license must hold. ENFORCED — a shortfall answers
    /// <see cref="ValidationCode.EntitlementsMissing"/>.
    /// </summary>
    /// <remarks>
    /// These are <see cref="Entitlement.Code"/> values, NOT the entitlement UUIDs that attach and
    /// detach request bodies take. Comparison is case-insensitive and de-duplicated server-side.
    /// An empty array asserts nothing and always passes. The check is satisfied by the union of
    /// directly-attached and policy-inherited entitlements, so a license can pass on codes it
    /// never had attached to it individually.
    /// </remarks>
    [JsonPropertyName("entitlements")]
    public string[]? Entitlements { get; init; }

    /// <summary>
    /// A machine fingerprint the license must already have activated. ENFORCED — a mismatch
    /// answers <see cref="ValidationCode.FingerprintScopeMismatch"/>.
    /// </summary>
    /// <remarks>
    /// This is the anti-key-sharing control: it matches against ANY machine row on the license,
    /// regardless of that machine's heartbeat status. Pass the same fingerprint the machine was
    /// activated with.
    /// </remarks>
    [JsonPropertyName("fingerprint")]
    public string? Fingerprint { get; init; }

    /// <summary>
    /// Never sent. Setting this used to be a no-op; on the current server it would fail the entire
    /// validate call with <c>422 SCOPE_NOT_SUPPORTED</c>, so this SDK drops it rather than
    /// degrading a working call into a hard error.
    /// </summary>
    /// <remarks>
    /// Deliberately NOT removed alongside the relationship ids that went in 2.1.0. Those carried a
    /// removal notice through a shipped release; this one did not, and a deprecation a consumer was
    /// never told about is not a deprecation cycle. The announcement starts here, so the removal
    /// belongs to the next MAJOR. Keeping it costs nothing in the meantime: <c>[JsonIgnore]</c>
    /// means a caller who sets it still gets exactly the documented no-op rather than the server's
    /// <c>422</c>.
    /// </remarks>
    [JsonIgnore]
    [Obsolete("The server rejects scope.version with 422 SCOPE_NOT_SUPPORTED, failing the whole validate call. This SDK no longer sends it; setting it has no effect. Scheduled for removal in the next major release — first announced in 2.1.0.")]
    public string? Version { get; init; }

    /// <summary>
    /// Never sent. Setting this used to be a no-op; on the current server it would fail the entire
    /// validate call with <c>422 SCOPE_NOT_SUPPORTED</c>, so this SDK drops it rather than
    /// degrading a working call into a hard error.
    /// </summary>
    /// <remarks>
    /// Deliberately NOT removed alongside the relationship ids that went in 2.1.0. Those carried a
    /// removal notice through a shipped release; this one did not, and a deprecation a consumer was
    /// never told about is not a deprecation cycle. The announcement starts here, so the removal
    /// belongs to the next MAJOR. Keeping it costs nothing in the meantime: <c>[JsonIgnore]</c>
    /// means a caller who sets it still gets exactly the documented no-op rather than the server's
    /// <c>422</c>.
    /// </remarks>
    [JsonIgnore]
    [Obsolete("The server rejects scope.checksum with 422 SCOPE_NOT_SUPPORTED, failing the whole validate call. This SDK no longer sends it; setting it has no effect. Scheduled for removal in the next major release — first announced in 2.1.0.")]
    public string? Checksum { get; init; }
}

/// <summary>The JSON:API <c>attributes</c> bag for a license resource.</summary>
/// <remarks>
/// The ids (<c>policy_id</c>, <c>product_id</c>, <c>owner_id</c>, <c>group_id</c>,
/// <c>environment_id</c>) are flat signed attributes, not JSON:API relationships — the server
/// serializes them next to <c>name</c> and <c>status</c> (<c>licenses/serializer.rs</c>).
/// </remarks>
public sealed record LicenseAttributes
{
    /// <summary>The policy this license belongs to. Always signed into checkout files.</summary>
    [JsonPropertyName("policy_id")]
    public Guid? PolicyId { get; init; }

    /// <summary>The product this license belongs to. Always signed into checkout files.</summary>
    [JsonPropertyName("product_id")]
    public Guid? ProductId { get; init; }

    /// <summary>The license's owner, if one is assigned.</summary>
    [JsonPropertyName("owner_id")]
    public Guid? OwnerId { get; init; }

    /// <summary>The license's group, if one is assigned.</summary>
    [JsonPropertyName("group_id")]
    public Guid? GroupId { get; init; }

    /// <summary>The environment the license is isolated to, if any.</summary>
    [JsonPropertyName("environment_id")]
    public Guid? EnvironmentId { get; init; }

    /// <summary>The license's own core cap, if set.</summary>
    [JsonPropertyName("max_cores")]
    public int? MaxCores { get; init; }

    /// <summary>The license's own memory cap in megabytes, if set.</summary>
    [JsonPropertyName("max_memory")]
    public long? MaxMemory { get; init; }

    /// <summary>The license's own disk cap in megabytes, if set.</summary>
    [JsonPropertyName("max_disk")]
    public long? MaxDisk { get; init; }

    /// <summary>The license's own process cap, if set.</summary>
    [JsonPropertyName("max_processes")]
    public int? MaxProcesses { get; init; }

    /// <summary>
    /// Entitlement codes, sorted ascending. Present only in checkout payloads signed by a server
    /// that supports it; <see langword="null"/> otherwise.
    /// </summary>
    [JsonPropertyName("entitlements")]
    public string[]? Entitlements { get; init; }

    private bool PrintMembers(System.Text.StringBuilder builder)
    {
        builder.Append("Name = ").Append(Name)
            .Append(", Key = ").Append(Key is null ? "null" : "***")
            .Append(", Status = ").Append(Status);
        return true;
    }

    /// <summary>The license's display name, if one was set.</summary>
    [JsonPropertyName("name")]
    public string? Name { get; init; }

    /// <summary>The license key string.</summary>
    [JsonPropertyName("key")]
    public string? Key { get; init; }

    /// <summary>
    /// The license's derived lifecycle status. Deliberately a plain string, not a closed enum.
    /// </summary>
    /// <remarks>
    /// This is NOT the entitlement decision. Dispatch on <see cref="ValidationMeta.Valid"/> /
    /// <see cref="ValidationMeta.Code"/> from a validate call; this field is a coarse label for
    /// display. Known values include <c>ACTIVE</c>, <c>INACTIVE</c>, <c>EXPIRING</c>,
    /// <c>EXPIRED</c> and <c>SUSPENDED</c> — a plain string so a future addition round-trips
    /// instead of failing to deserialize. Note <c>INACTIVE</c> means "no machines and never
    /// validated", which a client that only ever quick-validates over an <c>Origin</c>-bearing
    /// transport can be stuck in permanently (see <see cref="TamgaClient.QuickValidateAsync"/>).
    /// </remarks>
    [JsonPropertyName("status")]
    public string? Status { get; init; }

    /// <summary>The license's expiration timestamp, if any.</summary>
    [JsonPropertyName("expiry")]
    public DateTimeOffset? Expiry { get; init; }

    /// <summary>Whether the license has been manually suspended.</summary>
    [JsonPropertyName("suspended")]
    public bool Suspended { get; init; }

    /// <summary>Whether the license is protected from deletion/modification by non-admin callers.</summary>
    [JsonPropertyName("protected")]
    public bool Protected { get; init; }

    /// <summary>The license's signing scheme, if one is set on the license itself: <c>ML_DSA_87_SIGN</c> or <see langword="null"/> (which means the same). Kept as the wire string so an unexpected value is never lost.</summary>
    [JsonPropertyName("scheme")]
    public string? Scheme { get; init; }

    /// <summary>Whether the license key is stored encrypted.</summary>
    [JsonPropertyName("encrypted")]
    public bool Encrypted { get; init; }

    /// <summary>Whether the license is in strict mode.</summary>
    [JsonPropertyName("strict")]
    public bool Strict { get; init; }

    /// <summary>Whether the license floats across machines rather than being pinned to one.</summary>
    [JsonPropertyName("floating")]
    public bool Floating { get; init; }

    /// <summary>The license's own machine cap, if set. Applied on top of the policy's cap, under the same overage strategy.</summary>
    [JsonPropertyName("max_machines")]
    public int? MaxMachines { get; init; }

    /// <summary>The license's own user cap, if set.</summary>
    [JsonPropertyName("max_users")]
    public int? MaxUsers { get; init; }

    /// <summary>Timestamp of the license's last successful validation, if any.</summary>
    [JsonPropertyName("last_validated_at")]
    public DateTimeOffset? LastValidatedAt { get; init; }

    /// <summary>Timestamp of the license's last check-in, if any.</summary>
    [JsonPropertyName("last_check_in_at")]
    public DateTimeOffset? LastCheckInAt { get; init; }

    /// <summary>Timestamp of the license's last checkout (offline <c>.lic</c> file issued), if any.</summary>
    [JsonPropertyName("last_check_out_at")]
    public DateTimeOffset? LastCheckOutAt { get; init; }

    /// <summary>How many machines are currently activated against this license.</summary>
    [JsonPropertyName("machines_count")]
    public int MachinesCount { get; init; }

    /// <summary>Arbitrary key/value metadata attached to the license.</summary>
    [JsonPropertyName("metadata")]
    public Dictionary<string, JsonElement>? Metadata { get; init; }

    /// <summary>When the license was created.</summary>
    [JsonPropertyName("created")]
    public DateTimeOffset? Created { get; init; }

    /// <summary>When the license was last updated.</summary>
    [JsonPropertyName("updated")]
    public DateTimeOffset? Updated { get; init; }
}

/// <summary>
/// A license resource, flattened from the JSON:API <c>data.attributes</c> + <c>data.id</c> shape
/// for ergonomic use. See <see cref="JsonApiResource{TAttributes}"/> for the raw wire shape this is
/// built from.
/// </summary>
public sealed record License
{
    /// <summary>The license's unique identifier.</summary>
    public Guid Id { get; init; }

    /// <summary>The license's display name, if one was set.</summary>
    public string? Name { get; init; }

    /// <summary>The license key string.</summary>
    public string? Key { get; init; }

    /// <summary>The license's derived lifecycle status — a display label, not the entitlement decision. See <see cref="LicenseAttributes.Status"/>.</summary>
    public string? Status { get; init; }

    /// <summary>Whether the license has been manually suspended.</summary>
    public bool Suspended { get; init; }

    /// <summary>Whether the license is protected from deletion/modification by non-admin callers.</summary>
    public bool Protected { get; init; }

    /// <summary>The license's expiration timestamp, if any.</summary>
    public DateTimeOffset? Expiry { get; init; }

    /// <summary>The license's signing scheme, if one is set on the license itself: <c>ML_DSA_87_SIGN</c> or <see langword="null"/> (which means the same). Kept as the wire string so an unexpected value is never lost.</summary>
    public string? Scheme { get; init; }

    /// <summary>Whether the license key is stored encrypted.</summary>
    public bool Encrypted { get; init; }

    /// <summary>Whether the license is in strict mode.</summary>
    public bool Strict { get; init; }

    /// <summary>Whether the license floats across machines rather than being pinned to one.</summary>
    public bool Floating { get; init; }

    /// <summary>The license's own machine cap, if set. Applied on top of the policy's cap, under the same overage strategy.</summary>
    public int? MaxMachines { get; init; }

    /// <summary>The license's own user cap, if set.</summary>
    public int? MaxUsers { get; init; }

    /// <summary>Timestamp of the license's last successful validation, if any.</summary>
    public DateTimeOffset? LastValidatedAt { get; init; }

    /// <summary>Timestamp of the license's last check-in, if any.</summary>
    public DateTimeOffset? LastCheckInAt { get; init; }

    /// <summary>Timestamp of the license's last checkout (offline <c>.lic</c> file issued), if any.</summary>
    public DateTimeOffset? LastCheckOutAt { get; init; }

    /// <summary>How many machines are currently activated against this license.</summary>
    public int MachinesCount { get; init; }

    /// <summary>When the license was created.</summary>
    public DateTimeOffset? Created { get; init; }

    /// <summary>When the license was last updated.</summary>
    public DateTimeOffset? Updated { get; init; }

    /// <summary>Arbitrary key/value metadata attached to the license.</summary>
    public IReadOnlyDictionary<string, JsonElement>? Metadata { get; init; }

    /// <summary>The policy this license belongs to. Always present in a verified file; may be absent on an online response from an older server.</summary>
    public Guid? PolicyId { get; init; }

    /// <summary>The product this license belongs to. Pin it with <c>TamgaClientOptions.ProductId</c> or <see cref="Checkout.LicenseVerifyOptions.ExpectedProductId"/>.</summary>
    public Guid? ProductId { get; init; }

    /// <summary>The license's owner, if one is assigned.</summary>
    public Guid? OwnerId { get; init; }

    /// <summary>The license's group, if one is assigned.</summary>
    public Guid? GroupId { get; init; }

    /// <summary>The environment the license is isolated to, if any.</summary>
    public Guid? EnvironmentId { get; init; }

    /// <summary>The license's own core cap, if set.</summary>
    public int? MaxCores { get; init; }

    /// <summary>The license's own memory cap in megabytes, if set.</summary>
    public long? MaxMemory { get; init; }

    /// <summary>The license's own disk cap in megabytes, if set.</summary>
    public long? MaxDisk { get; init; }

    /// <summary>The license's own process cap, if set.</summary>
    public int? MaxProcesses { get; init; }

    /// <summary>
    /// The signed entitlement codes (sorted ascending), or <see langword="null"/> when the file or
    /// response carried none — an older server, or an ordinary (non-checkout) response. Gate on
    /// these, never on unsigned <c>included</c> entitlements.
    /// </summary>
    public IReadOnlyList<string>? Entitlements { get; init; }

    // Positional-style ToString would print Key; a licence key in a log line is a credential in a
    // log line. Printed members are deliberately a short, non-sensitive subset.
    private bool PrintMembers(System.Text.StringBuilder builder)
    {
        builder.Append("Id = ").Append(Id)
            .Append(", Name = ").Append(Name)
            .Append(", Key = ").Append(Key is null ? "null" : "***")
            .Append(", Status = ").Append(Status)
            .Append(", ProductId = ").Append(ProductId)
            .Append(", PolicyId = ").Append(PolicyId);
        return true;
    }

    /// <summary>
    /// Flattens a raw JSON:API license resource (<c>data.id</c> + <c>data.attributes</c>) into a
    /// <see cref="License"/>. Shared by <see cref="TamgaClient"/>'s response mapping and
    /// <see cref="Checkout.LicenseFile"/>'s embedded-payload parsing, so both paths produce an
    /// identically-shaped result.
    /// </summary>
    /// <remarks>
    /// Does not read <c>data.relationships</c>: the server emits none on a license. The ids are
    /// FLAT attributes (<c>policy_id</c>, <c>product_id</c>, <c>owner_id</c>, <c>group_id</c>,
    /// <c>environment_id</c>) and are mapped from there. (2.1.0 removed the old relationship-backed
    /// properties on the mistaken premise that the server sends no ids at all; they are restored
    /// here, populated from the attributes that really exist.)
    /// </remarks>
    public static License FromResource(JsonApiResource<LicenseAttributes> resource)
    {
        var attrs = resource.Attributes ?? new LicenseAttributes();
        return new License
        {
            Id = resource.Id,
            Name = attrs.Name,
            Key = attrs.Key,
            Status = attrs.Status,
            Suspended = attrs.Suspended,
            Protected = attrs.Protected,
            Expiry = attrs.Expiry,
            Scheme = attrs.Scheme,
            Encrypted = attrs.Encrypted,
            Strict = attrs.Strict,
            Floating = attrs.Floating,
            MaxMachines = attrs.MaxMachines,
            MaxUsers = attrs.MaxUsers,
            LastValidatedAt = attrs.LastValidatedAt,
            LastCheckInAt = attrs.LastCheckInAt,
            LastCheckOutAt = attrs.LastCheckOutAt,
            MachinesCount = attrs.MachinesCount,
            Created = attrs.Created,
            Updated = attrs.Updated,
            Metadata = attrs.Metadata,
            PolicyId = attrs.PolicyId,
            ProductId = attrs.ProductId,
            OwnerId = attrs.OwnerId,
            GroupId = attrs.GroupId,
            EnvironmentId = attrs.EnvironmentId,
            MaxCores = attrs.MaxCores,
            MaxMemory = attrs.MaxMemory,
            MaxDisk = attrs.MaxDisk,
            MaxProcesses = attrs.MaxProcesses,
            Entitlements = attrs.Entitlements,
        };
    }
}

/// <summary>
/// The <c>{"data": &lt;LicenseResource&gt;, "meta": &lt;claims&gt;}</c> payload embedded in a
/// format-v2 <c>.lic</c> file.
/// </summary>
public sealed record LicenseFilePayload
{
    /// <summary>The wrapped JSON:API license resource.</summary>
    [JsonPropertyName("data")]
    public required JsonApiResource<LicenseAttributes> Data { get; init; }

    /// <summary>
    /// The claims that were covered by the signature. Always present on a file that
    /// verified: a payload without it is rejected.
    /// </summary>
    [JsonPropertyName("meta")]
    public LicenseFileClaims? Meta { get; init; }
}

/// <summary>
/// The claims carried <em>inside</em> the signed bytes of a <c>.lic</c> file.
/// </summary>
/// <remarks>
/// These are the point of format v2. In v1 the <c>ttl</c>/<c>expiry</c> a caller asked for lived
/// only in the JSON:API envelope around the certificate, never inside the signed bytes — so a
/// 24-hour trial file was cryptographically valid forever, because the client is the attacker and
/// any check built on the envelope is bypassed by keeping (or redistributing) the raw certificate
/// string. Unlike the envelope, these cannot be edited by whoever holds the file.
/// </remarks>
public sealed record LicenseFileClaims
{
    /// <summary>Issued-at, seconds since the Unix epoch.</summary>
    [JsonPropertyName("iat")]
    public long IssuedAt { get; init; }

    /// <summary>
    /// Expiry, seconds since the Unix epoch. <c>null</c> means the file never expires — checkout
    /// was made without a <c>ttl</c>.
    /// </summary>
    [JsonPropertyName("exp")]
    public long? ExpiresAt { get; init; }

    /// <summary>Unique per checkout — usable for replay detection.</summary>
    [JsonPropertyName("jti")]
    public string Id { get => _id; init => _id = value ?? string.Empty; }

    private readonly string _id = string.Empty;

    /// <summary>Identifies the signing key, so a file survives a key rotation.</summary>
    [JsonPropertyName("kid")]
    public string KeyId { get => _keyId; init => _keyId = value ?? string.Empty; }

    private readonly string _keyId = string.Empty;
}

/// <summary>
/// The <c>meta</c> object on the validate-by-key and validate-by-ID responses:
/// <c>{ ts, valid, detail, code }</c>.
/// </summary>
public sealed record ValidationMeta
{
    /// <summary>Timestamp the validation was performed.</summary>
    [JsonPropertyName("ts")]
    public DateTimeOffset Ts { get; init; }

    /// <summary>Whether the license passed validation.</summary>
    [JsonPropertyName("valid")]
    public bool Valid { get; init; }

    /// <summary>Human-readable description of the validation result.</summary>
    [JsonPropertyName("detail")]
    public string Detail { get; init; } = "";

    /// <summary>Machine-readable validation result code.</summary>
    [JsonPropertyName("code")]
    [JsonConverter(typeof(ValidationCodeConverter))]
    public ValidationCode Code { get; init; }
}

/// <summary>
/// Result of <see cref="TamgaClient.ValidateByKeyAsync(string, CancellationToken)"/> or <see cref="TamgaClient.ValidateByIdAsync"/>:
/// the JSON:API license resource plus its validation <see cref="ValidationMeta"/>.
/// </summary>
public sealed record ValidationResult
{
    /// <summary>The validated license resource.</summary>
    public required License License { get; init; }

    /// <summary>The validation outcome for the license.</summary>
    public required ValidationMeta Meta { get; init; }

    /// <summary>Shorthand for <see cref="ValidationMeta.Valid"/> on <see cref="Meta"/>.</summary>
    public bool Valid => Meta.Valid;

    /// <summary>Shorthand for <see cref="ValidationMeta.Code"/> on <see cref="Meta"/>.</summary>
    public ValidationCode Code => Meta.Code;

    /// <summary>Shorthand for <see cref="ValidationMeta.Detail"/> on <see cref="Meta"/>.</summary>
    public string Detail => Meta.Detail;
}

/// <summary>
/// Result of <see cref="TamgaClient.QuickValidateAsync"/> — the quick-validate endpoint's flat,
/// non-JSON:API-enveloped <c>{ ts, valid, detail, code }</c> body (no <c>data</c> key, no license
/// resource).
/// </summary>
public sealed record QuickValidationResult
{
    /// <summary>Timestamp the validation was performed.</summary>
    [JsonPropertyName("ts")]
    public DateTimeOffset Ts { get; init; }

    /// <summary>Whether the license passed validation.</summary>
    [JsonPropertyName("valid")]
    public bool Valid { get; init; }

    /// <summary>Human-readable description of the validation result.</summary>
    [JsonPropertyName("detail")]
    public string Detail { get; init; } = "";

    /// <summary>Machine-readable validation result code.</summary>
    [JsonPropertyName("code")]
    [JsonConverter(typeof(ValidationCodeConverter))]
    public ValidationCode Code { get; init; }
}

/// <summary>Request body for <c>POST /licenses/actions/validate-key</c>: <c>{ "key": "...", "scope": {...} }</c>.</summary>
public sealed record ValidateByKeyRequest
{
    /// <summary>The license key to validate.</summary>
    [JsonPropertyName("key")]
    public required string Key { get; init; }

    /// <summary>
    /// Optional scope constraints, a top-level member next to <c>key</c>. A server that predates
    /// scope support on this route silently drops it; <see cref="TamgaClient"/> therefore also
    /// asserts the scope client-side on the response.
    /// </summary>
    [JsonPropertyName("scope")]
    public Scope? Scope { get; init; }

    // The key is a credential: keep it out of ToString.
    private bool PrintMembers(System.Text.StringBuilder builder)
    {
        builder.Append("Key = ***, Scope = ").Append(Scope);
        return true;
    }
}

/// <summary>The <c>meta</c> object sent on <c>POST /licenses/{id}/actions/validate</c>.</summary>
public sealed record ValidateByIdRequestMeta
{
    /// <summary>Optional scope constraints to validate the license against.</summary>
    [JsonPropertyName("scope")]
    public Scope? Scope { get; init; }

    /// <summary>When true, skips updating the license's last-validated/check-in timestamps.</summary>
    [JsonPropertyName("skip_touch")]
    public bool SkipTouch { get; init; }
}

/// <summary>Request body for <c>POST /licenses/{id}/actions/validate</c>: <c>{ "meta": {...} }</c>, body optional.</summary>
public sealed record ValidateByIdRequest
{
    /// <summary>The <c>meta</c> payload for the request.</summary>
    [JsonPropertyName("meta")]
    public required ValidateByIdRequestMeta Meta { get; init; }
}

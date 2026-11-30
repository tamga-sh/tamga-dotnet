using System.Text.Json;
using Tamga.Sdk.Models;

namespace Tamga.Sdk;

/// <summary>
/// The Tamga SDK's single public entry point — one <c>Task&lt;T&gt;</c>-returning method per
/// endpoint, every call taking a trailing <see cref="CancellationToken"/>.
/// </summary>
public sealed partial class TamgaClient : IDisposable
{
    private readonly HttpClient _httpClient;
    private readonly bool _ownsHttpClient;
    private readonly TamgaTransport _transport;

    /// <summary>The options this client was constructed with.</summary>
    public TamgaClientOptions Options { get; }

    /// <summary>Constructs a client that owns and disposes its own internal <see cref="HttpClient"/>.</summary>
    public TamgaClient(TamgaClientOptions options)
        : this(options, new HttpClient { Timeout = options.Timeout }, ownsHttpClient: true)
    {
    }

    /// <summary>
    /// Constructs a client using an externally-injected <see cref="HttpClient"/> (e.g. from
    /// <c>IHttpClientFactory</c>) — the caller retains ownership and this instance never disposes it.
    /// </summary>
    public TamgaClient(TamgaClientOptions options, HttpClient httpClient)
        : this(options, httpClient, ownsHttpClient: false)
    {
    }

    private TamgaClient(TamgaClientOptions options, HttpClient httpClient, bool ownsHttpClient)
    {
        Options = options;
        _httpClient = httpClient;
        _ownsHttpClient = ownsHttpClient;
        _transport = new TamgaTransport(httpClient, options);
    }

    /// <summary>Disposes the internal <see cref="HttpClient"/> if this instance created and owns it; a no-op for externally-injected clients.</summary>
    /// <remarks>
    /// Covers the artifact-download client too, on the same ownership rule: one this instance
    /// lazily created for itself is disposed here, one supplied through
    /// <see cref="TamgaClientOptions.ArtifactDownloadHttpClient"/> is left alone.
    /// </remarks>
    public void Dispose()
    {
        if (_ownsHttpClient)
        {
            _httpClient.Dispose();
        }

        DisposeArtifactDownloadHttpClient();
    }

    // ---------------------------------------------------------------
    // §C License Validation
    //
    // Auth IS enforced. License-key auth in particular is off by default: the server accepts an
    // `Authorization: License <key>` credential only when the license's policy has
    // `authentication_strategy` set to LICENSE or MIXED, and that column defaults to 'TOKEN'.
    // Against a default policy every call on a license key answers 401 LICENSE_NOT_ALLOWED
    // (LicenseNotAllowedException) — a configuration precondition, not a transient failure, so
    // retrying will not help. Suspended licenses (401 LICENSE_SUSPENDED) and expired licenses
    // under a REVOKE_ACCESS policy (401 LICENSE_EXPIRED) are refused at the same front door,
    // before any per-endpoint check runs.
    // ---------------------------------------------------------------

    /// <summary><c>POST /licenses/actions/validate-key</c> — validates by raw license key. No scope support.</summary>
    public Task<ValidationResult> ValidateByKeyAsync(string key, CancellationToken cancellationToken = default) =>
        ValidateByKeyAsync(key, scope: null, cancellationToken);

    /// <summary>
    /// <c>POST /licenses/actions/validate-key</c> with a <see cref="Scope"/> (a top-level member next
    /// to <c>key</c>). Pin at least <see cref="Scope.Product"/> — or set
    /// <see cref="TamgaClientOptions.ProductId"/> — because one account serves every product, and a
    /// valid key for product A is otherwise "valid" in product B.
    /// </summary>
    /// <remarks>
    /// A server that predates scope support on this route silently drops the member, so the scope is
    /// also asserted client-side against the returned license (see
    /// <see cref="TamgaClientOptions.ProductId"/>). <c>Version</c>/<c>Checksum</c> are never sent.
    /// </remarks>
    public async Task<ValidationResult> ValidateByKeyAsync(string key, Scope? scope, CancellationToken cancellationToken = default)
    {
        var effective = EffectiveScope(scope);
        var doc = await _transport.SendJsonApiAsync<LicenseAttributes>(
            HttpMethod.Post,
            "/licenses/actions/validate-key",
            jsonBody: new ValidateByKeyRequest { Key = key, Scope = effective },
            cancellationToken: cancellationToken).ConfigureAwait(false);
        return BuildValidationResult(doc, effective);
    }

    /// <summary>
    /// <c>POST /licenses/{license_id}/actions/validate</c> — validates by license ID with an
    /// optional <see cref="Scope"/> constraint. <paramref name="skipTouch"/> suppresses the
    /// <c>last_validated_at</c> update side effect.
    /// </summary>
    public async Task<ValidationResult> ValidateByIdAsync(
        Guid licenseId,
        Scope? scope = null,
        bool skipTouch = false,
        CancellationToken cancellationToken = default)
    {
        var effective = EffectiveScope(scope);
        object? body = effective is not null || skipTouch
            ? new ValidateByIdRequest { Meta = new ValidateByIdRequestMeta { Scope = effective, SkipTouch = skipTouch } }
            : null;

        var doc = await _transport.SendJsonApiAsync<LicenseAttributes>(
            HttpMethod.Post,
            $"/licenses/{licenseId}/actions/validate",
            jsonBody: body,
            cancellationToken: cancellationToken).ConfigureAwait(false);
        return BuildValidationResult(doc, effective);
    }

    /// <summary>
    /// <c>GET /licenses/{license_id}/actions/validate</c> — quick-validate. Returns the flat,
    /// non-JSON:API-enveloped <c>{ ts, valid, detail, code }</c> body directly (no license resource).
    /// </summary>
    /// <remarks>
    /// Unlike <see cref="ValidateByIdAsync"/>, this route writes <c>last_validated_at</c> only when
    /// the request carries no <c>Origin</c> header — and the response body is byte-identical either
    /// way, so a caller cannot tell that the write was skipped. That silence is expensive:
    /// <c>last_validated_at</c> is what moves a license out of <c>INACTIVE</c>, and it is the
    /// baseline the server's check-in-overdue sweep measures against, so a client that only ever
    /// quick-validates over an <c>Origin</c>-bearing transport keeps the license looking inactive
    /// and overdue forever.
    ///
    /// <see cref="AuthTransport.Cookie"/> is the one transport this SDK sends <c>Origin</c> on. So
    /// when it is configured, this method transparently issues
    /// <c>POST /licenses/{id}/actions/validate</c> instead (which has no <c>Origin</c> branch) and
    /// projects its <c>meta</c> onto the same <see cref="QuickValidationResult"/> shape — one
    /// request either way, same return type, and the timestamp actually gets written. Note that a
    /// proxy or middleware outside this SDK can add <c>Origin</c> to any transport; if that happens
    /// the fallback cannot fire, and only <see cref="ValidateByIdAsync"/> is safe.
    /// <para>
    /// <b>This GET form is not product-bound.</b> Its reply is the flat <c>{ ts, valid, detail, code }</c>
    /// with no <c>data</c>, it takes no scope, and no scope assertion can run on it. A product-bound or
    /// scoped caller must use <see cref="ValidateByIdAsync"/>. As a safeguard, a client with
    /// <see cref="TamgaClientOptions.ProductId"/> set takes the same POST fallback as above, which carries
    /// <c>scope.product</c> and is asserted client-side. A signed quick-validate reply is checked
    /// against its top-level <c>ts</c>.
    /// </para>
    /// </remarks>
    public async Task<QuickValidationResult> QuickValidateAsync(Guid licenseId, CancellationToken cancellationToken = default)
    {
        // The GET form takes no scope, and its flat answer carries no license to assert against, so
        // a product-pinned client cannot use it: it takes the POST form, which can carry the scope
        // and be asserted. Same fallback, same shape, as the Cookie transport below.
        if (Options.Auth is AuthTransport.Cookie || Options.ProductId is not null)
        {
            var validated = await ValidateByIdAsync(licenseId, cancellationToken: cancellationToken).ConfigureAwait(false);
            return new QuickValidationResult
            {
                Ts = validated.Meta.Ts,
                Valid = validated.Meta.Valid,
                Detail = validated.Meta.Detail,
                Code = validated.Meta.Code,
            };
        }

        var (body, response) = await _transport.SendRawAsync(
            HttpMethod.Get,
            $"/licenses/{licenseId}/actions/validate",
            jsonApiContentType: false,
            cancellationToken: cancellationToken).ConfigureAwait(false);
        response.Dispose();

        return JsonSerializer.Deserialize<QuickValidationResult>(body, TamgaJsonOptions.Default)
            ?? throw new TamgaApiException(new TamgaApiError { Status = 200, Code = "EMPTY_RESPONSE", Detail = "Quick-validate returned an empty body." });
    }

    /// <summary>
    /// <c>GET /licenses/{license_id}</c> — reads a license resource without validating it.
    /// </summary>
    /// <param name="licenseId">The license to read.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <remarks>
    /// <para>
    /// A plain read: it does not touch <c>last_validated_at</c>, does not run scope or limit
    /// checks, and returns no <see cref="ValidationMeta"/>. Use it to inspect the stored record —
    /// expiry, seat counts, suspension — not to decide whether the license is usable. That
    /// decision is <see cref="ValidateByIdAsync"/>'s, and only validation applies the policy.
    /// </para>
    /// <para>
    /// <see cref="License.Status"/> is derived server-side at serialization time rather than
    /// stored, so it does reflect expiry and suspension. It still says nothing about machine,
    /// core, memory, disk or process limits.
    /// </para>
    /// <para>
    /// ⚠ The response includes <see cref="License.Key"/> in plaintext, and this route does not
    /// confine a license credential to its own license — see the note at the top of
    /// <c>Client.Policies.cs</c>.
    /// </para>
    /// <para>
    /// The ids on <see cref="License"/> (<see cref="License.ProductId"/>, <see cref="License.PolicyId"/>,
    /// <see cref="License.OwnerId"/>, <see cref="License.GroupId"/>, <see cref="License.EnvironmentId"/>)
    /// are flat attributes the server does send; there is no <c>relationships</c> object. An older
    /// server may omit them, in which case they are <see langword="null"/>.
    /// <see cref="GetLicensePolicyAsync"/> resolves the policy itself.
    /// </para>
    /// </remarks>
    /// <exception cref="TamgaNotFoundException"><c>404 NOT_FOUND</c> — no such license in this account.</exception>
    public async Task<License> GetLicenseAsync(Guid licenseId, CancellationToken cancellationToken = default)
    {
        var doc = await _transport.SendJsonApiAsync<LicenseAttributes>(
            HttpMethod.Get, $"/licenses/{licenseId}", cancellationToken: cancellationToken).ConfigureAwait(false);
        return MapLicense(doc);
    }

    // ---------------------------------------------------------------
    // §D License Check-In
    // ---------------------------------------------------------------

    /// <summary>
    /// <c>POST /licenses/{license_id}/actions/check-in</c> — no request body. On success returns
    /// the updated license resource with a bumped <c>last_check_in_at</c> (no <c>meta</c>).
    /// </summary>
    /// <exception cref="CheckInNotRequiredException">
    /// <c>422 CHECK_IN_NOT_REQUIRED</c> — a caller-logic error. Callers should check
    /// <c>policy.RequireCheckIn</c> before scheduling periodic check-ins rather than retry-looping
    /// on this exception.
    /// </exception>
    public async Task<License> CheckInAsync(Guid licenseId, CancellationToken cancellationToken = default)
    {
        var doc = await _transport.SendJsonApiAsync<LicenseAttributes>(
            HttpMethod.Post,
            $"/licenses/{licenseId}/actions/check-in",
            cancellationToken: cancellationToken).ConfigureAwait(false);
        return MapLicense(doc);
    }

    // ---------------------------------------------------------------
    // Internal mapping helpers
    // ---------------------------------------------------------------

    private static ValidationResult BuildValidationResult(JsonApiDocument<LicenseAttributes> doc, Scope? effectiveScope = null)
    {
        var license = MapLicense(doc);
        var meta = doc.Meta?.Deserialize<ValidationMeta>(TamgaJsonOptions.Default)
            ?? throw new TamgaApiException(new TamgaApiError { Status = 200, Code = "MISSING_META", Detail = "Validation response had no meta object." });
        return new ValidationResult { License = license, Meta = AssertScope(meta, license, effectiveScope) };
    }

    /// <summary>Merges <see cref="TamgaClientOptions.ProductId"/> into <paramref name="scope"/>; an explicit product wins.</summary>
    private Scope? EffectiveScope(Scope? scope) =>
        Options.ProductId is { } pinned && scope?.Product is null
            ? (scope ?? new Scope()) with { Product = pinned }
            : scope;

    /// <summary>
    /// Defence in depth, fail-closed: whatever the server said, a reply whose <c>product_id</c> /
    /// <c>policy_id</c> is ABSENT or DIFFERENT under a set <c>scope.product</c> / <c>scope.policy</c> is
    /// not valid here. This is what makes validate-key product-safe against an older server that
    /// drops the scope and sends no ids. Only 2xx replies get here; a non-2xx reply raised its typed
    /// error before this runs.
    /// </summary>
    private static ValidationMeta AssertScope(ValidationMeta meta, License license, Scope? scope)
    {
        if (scope?.Product is { } product && license.ProductId != product)
        {
            return meta with
            {
                Valid = false,
                Code = ValidationCode.ProductScopeMismatch,
                Detail = "The license belongs to a different product than the one this client is scoped to.",
            };
        }

        if (scope?.Policy is { } policy && license.PolicyId != policy)
        {
            return meta with
            {
                Valid = false,
                Code = ValidationCode.PolicyScopeMismatch,
                Detail = "The license belongs to a different policy than the one this client is scoped to.",
            };
        }

        return meta;
    }

    private static License MapLicense(JsonApiDocument<LicenseAttributes> doc) =>
        License.FromResource(doc.Data ?? throw MissingDataError());
}

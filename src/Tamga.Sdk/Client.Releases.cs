using Tamga.Sdk.Models;

namespace Tamga.Sdk;

public sealed partial class TamgaClient
{
    private const int MaxReleasesPageSize = 100;

    /// <summary><c>GET /releases</c> — the releases this credential may see, <b>offset</b>-paginated.</summary>
    /// <param name="options">The page and the filters; the default asks for the first page of everything.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <returns>One page. <see cref="OffsetPage{T}.Total"/> counts only what the caller may see.</returns>
    /// <remarks>A license sees only releases it may reach: the server leaves the others out, and out of the total.</remarks>
    /// <exception cref="ArgumentOutOfRangeException">The page number or size is less than 1.</exception>
    /// <exception cref="TamgaNotFoundException">The product filtered on is not visible to this credential.</exception>
    /// <exception cref="TamgaForbiddenException">The credential may not read releases.</exception>
    public async Task<OffsetPage<Release>> ListReleasesAsync(
        ListReleasesOptions options = default,
        CancellationToken cancellationToken = default)
    {
        var (number, size) = EffectiveOffsetPage(options.PageNumber, options.PageSize, MaxReleasesPageSize);
        var parts = new List<string> { $"page%5Bnumber%5D={number}", $"page%5Bsize%5D={size}" };
        if (options.ProductId is { } product)
        {
            parts.Add($"filter%5Bproduct%5D={product}");
        }

        if (!string.IsNullOrEmpty(options.Channel))
        {
            parts.Add($"filter%5Bchannel%5D={Uri.EscapeDataString(options.Channel)}");
        }

        if (!string.IsNullOrEmpty(options.Status))
        {
            parts.Add($"filter%5Bstatus%5D={Uri.EscapeDataString(options.Status)}");
        }

        var doc = await _transport.SendJsonApiListAsync<ReleaseAttributes>(
            HttpMethod.Get, "/releases", query: string.Join('&', parts), cancellationToken: cancellationToken).ConfigureAwait(false);

        return ToOffsetPage(doc.Data.Select(Release.FromResource).ToList(), doc.Meta, number, size);
    }

    /// <summary><c>GET /releases/{release_id}</c> — one release.</summary>
    /// <param name="releaseId">The release to read.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <exception cref="TamgaNotFoundException">No such release, or not visible to this credential.</exception>
    /// <exception cref="TamgaForbiddenException">The release's access rules refuse this credential.</exception>
    public async Task<Release> GetReleaseAsync(Guid releaseId, CancellationToken cancellationToken = default)
    {
        var doc = await _transport.SendJsonApiAsync<ReleaseAttributes>(
            HttpMethod.Get, $"/releases/{releaseId}", cancellationToken: cancellationToken).ConfigureAwait(false);
        return Release.FromResource(doc.Data ?? throw MissingDataError());
    }

    // ---------------------------------------------------------------
    // §L Auto-update
    //
    // The route is `OptionalAuth`: on a product whose distribution strategy is Open it answers an
    // unauthenticated caller, because otherwise every auto-updater in the field would break the
    // moment its credential lapsed. This SDK still sends whatever transport is configured — a
    // Licensed or Closed product needs it, and sending it costs an Open product nothing.
    // ---------------------------------------------------------------

    /// <summary>
    /// <c>GET /releases/actions/upgrade</c> — asks whether a newer release is available to this
    /// caller.
    /// </summary>
    /// <param name="request">The product, platform, filetype and current version to check, plus the optional channel, constraint and package.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <returns>
    /// An <see cref="UpgradeCheck"/> whose <see cref="UpgradeCheck.Release"/> is the offered
    /// release, or <see langword="null"/> when none is being offered.
    /// </returns>
    /// <remarks>
    /// <para>
    /// <b>Without <see cref="UpgradeCheckRequest.Constraint"/> the server offers patch releases only</b>
    /// (<c>~major.minor.patch</c> of the current version). Pass a constraint such as <c>&gt;=1.0.0</c> to be offered
    /// minor and major releases. The version has no <c>v</c> prefix (<c>422 INVALID_VERSION</c>).
    /// </para>
    /// <para>
    /// ⚠ <b>Do not render a <see langword="null"/> result as "you are up to date".</b> The server
    /// answers <c>204 No Content</c> both when nothing newer exists and when something newer exists
    /// that this license may not have, and it does so deliberately — see
    /// <see cref="UpgradeCheck"/> for the reasoning and the exact two cases. The only claim the
    /// response supports is <em>"no update is available to you"</em>.
    /// </para>
    /// <para>
    /// Access follows the product's distribution strategy, not this SDK's credential: <c>Open</c>
    /// products answer anonymously, <c>Licensed</c> and <c>Closed</c> ones answer <c>401</c>
    /// without a bearer and <c>403</c> without the right permission or role. A <b>suspended</b>
    /// license gets <c>403</c> here rather than the silent <c>204</c> an expired one gets.
    /// </para>
    /// <para>
    /// Note what this endpoint does not give you: the release, not its bytes. The artifacts that
    /// carry the bytes are a separate resource — see <see cref="ListReleaseArtifactsAsync"/> and
    /// <see cref="DownloadArtifactAsync"/>. Their metadata was always readable with a licence key
    /// (<c>Role::LicenseToken</c> has held <c>artifact.read</c> throughout); what was unreachable
    /// was the byte fetch, until <c>tamga-api</c> <c>e6d317b</c> granted
    /// <c>artifact.download</c>. This SDK documented the download as permanently <c>403</c>; that
    /// is no longer true.
    /// </para>
    /// </remarks>
    /// <exception cref="TamgaApiException">
    /// <c>422 INVALID_VERSION</c> / <c>INVALID_CONSTRAINT</c> when <see cref="UpgradeCheckRequest.Version"/>
    /// is not valid semver or <see cref="UpgradeCheckRequest.Constraint"/> is not a valid semver
    /// requirement. Both arrive as the base type; match on <see cref="TamgaApiError.Code"/> via
    /// <see cref="TamgaApiException.Error"/>.
    /// </exception>
    /// <exception cref="TamgaNotFoundException"><c>404 NOT_FOUND</c> — no such product in this account.</exception>
    /// <exception cref="TamgaForbiddenException"><c>403 FORBIDDEN</c> — the credential may not read this product's releases, or its license is suspended.</exception>
    public async Task<UpgradeCheck> CheckForUpgradeAsync(UpgradeCheckRequest request, CancellationToken cancellationToken = default)
    {
        var parts = new List<string>
        {
            $"product={Uri.EscapeDataString(request.ProductId.ToString())}",
            $"platform={Uri.EscapeDataString(request.Platform)}",
            $"filetype={Uri.EscapeDataString(request.Filetype)}",
            $"version={Uri.EscapeDataString(request.Version)}",
        };
        if (!string.IsNullOrEmpty(request.Channel))
        {
            parts.Add($"channel={Uri.EscapeDataString(request.Channel)}");
        }

        if (!string.IsNullOrEmpty(request.Constraint))
        {
            parts.Add($"constraint={Uri.EscapeDataString(request.Constraint)}");
        }

        if (!string.IsNullOrEmpty(request.Package))
        {
            parts.Add($"package={Uri.EscapeDataString(request.Package)}");
        }

        var doc = await _transport.SendJsonApiAllowNoContentAsync<ReleaseAttributes>(
            HttpMethod.Get,
            "/releases/actions/upgrade",
            query: string.Join('&', parts),
            cancellationToken: cancellationToken).ConfigureAwait(false);

        return new UpgradeCheck
        {
            Release = doc?.Data is { } data ? Release.FromResource(data) : null,
        };
    }
}

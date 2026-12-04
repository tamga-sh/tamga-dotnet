using Tamga.Sdk.Models;

namespace Tamga.Sdk;

/// <summary>
/// Filters and paging for <see cref="TamgaClient.ListMachinesAsync(ListMachinesOptions, CancellationToken)"/>.
/// Every member is optional; the defaults list the account's first page of 100.
/// </summary>
/// <remarks>
/// A struct on purpose: a class would make <c>ListMachinesAsync(null)</c>, which compiled before this
/// type existed (a null <c>pageNumber</c>), ambiguous between the two overloads.
/// </remarks>
public readonly record struct ListMachinesOptions
{
    /// <summary>1-based page number. Defaults to the first page.</summary>
    public int? PageNumber { get; init; }

    /// <summary>Rows per page, <c>1..100</c>. Defaults to 100; larger values are clamped.</summary>
    public int? PageSize { get; init; }

    /// <summary>Free-text search, sent as <c>filter[q]</c> (a case-insensitive substring across name, hostname and fingerprint).</summary>
    public string? Search { get; init; }

    /// <summary>Restrict the listing to one license, sent as <c>filter[license]</c>. Omitted, the listing is account-wide.</summary>
    public Guid? LicenseId { get; init; }

    /// <summary>
    /// Keep only machines whose fingerprint the server rates as one of these, sent as ONE
    /// comma-separated <c>filter[fingerprint_strength]</c>. <see langword="null"/> or empty sends no
    /// filter. To find the weak ones ask for <see cref="FingerprintStrength.HardwareWeak"/>,
    /// <see cref="FingerprintStrength.OsInstall"/>, <see cref="FingerprintStrength.Custom"/> and
    /// <see cref="FingerprintStrength.Unreported"/> rather than reading
    /// <see cref="Machine.FingerprintBelowMinimum"/> off every page: that flag follows each machine's
    /// policy, this filter does not.
    /// </summary>
    public IReadOnlyCollection<FingerprintStrength>? FingerprintStrengths { get; init; }
}

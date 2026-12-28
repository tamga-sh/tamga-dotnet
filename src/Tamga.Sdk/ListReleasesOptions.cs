namespace Tamga.Sdk;

/// <summary>What <see cref="TamgaClient.ListReleasesAsync"/> asks for. Every member is optional.</summary>
public readonly record struct ListReleasesOptions
{
    /// <summary>The 1-based page number; <see langword="null"/> is the first page.</summary>
    public int? PageNumber { get; init; }

    /// <summary>Rows per page, <c>1..100</c>; <see langword="null"/> is 100 and larger values are clamped to it.</summary>
    public int? PageSize { get; init; }

    /// <summary>Only releases of this product (<c>filter[product]</c>).</summary>
    public Guid? ProductId { get; init; }

    /// <summary>Only releases on this channel (<c>filter[channel]</c>).</summary>
    public string? Channel { get; init; }

    /// <summary>Only releases with this status, e.g. <c>PUBLISHED</c> (<c>filter[status]</c>).</summary>
    public string? Status { get; init; }
}

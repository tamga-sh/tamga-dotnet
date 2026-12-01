using System.Text;
using System.Text.Json;
using Tamga.Sdk.Models;

namespace Tamga.Sdk.Checkout;

/// <summary>
/// What an application requires of a verified <c>.lic</c> beyond "the signature is good". A
/// signature proves the file came from this account's server; it says nothing about WHICH of the
/// account's products, policies or licenses it is for. One Tamga account has one signing key set,
/// so a file for product A verifies in product B unless the app asks the question.
/// </summary>
/// <remarks>
/// Recommended for production: set <see cref="ExpectedProductId"/>, <see cref="RequireEncrypted"/>
/// and <see cref="RequireExpiry"/>, and pass a trusted clock through <see cref="TimeProvider"/>.
/// <see cref="EnforceLicenseState"/> is on by default.
/// </remarks>
public sealed record LicenseVerifyOptions
{
    /// <summary>The product the license must belong to; a different one throws <see cref="ProductMismatchException"/>.</summary>
    public Guid? ExpectedProductId { get; init; }

    /// <summary>The policies the license may belong to; one outside the set throws <see cref="PolicyMismatchException"/>.</summary>
    public IReadOnlyCollection<Guid>? ExpectedPolicyIds { get; init; }

    /// <summary>
    /// Refuse a plain (<c>base64+…</c>) file with <see cref="FileEncryptionRequiredException"/>. Off
    /// by default for source compatibility; set it. A plain file is readable by anyone who holds
    /// it, and a licence-key bearer can only receive encrypted files from an up-to-date server.
    /// </summary>
    public bool RequireEncrypted { get; init; }

    /// <summary>Refuse a file with no signed <c>exp</c> — one that never expires — with <see cref="ExpiryRequiredException"/>.</summary>
    public bool RequireExpiry { get; init; }

    /// <summary>
    /// Enforce the signed license state: <c>suspended</c> throws <see cref="LicenseSuspendedException"/>
    /// and an <c>expiry</c> more than 60 s in the past throws <see cref="LicenseExpiredException"/>.
    /// Both carry the verified license, so an app with a grace period can catch them and keep reading
    /// the signed limits. <see langword="true"/> by default.
    /// </summary>
    public bool EnforceLicenseState { get; init; } = true;

    /// <summary>
    /// Entitlement codes the signed list must contain. A missing code throws
    /// <see cref="EntitlementsMissingException"/>; a file with no signed list at all (an older
    /// server) throws <see cref="EntitlementsUnavailableException"/> — it fails closed.
    /// </summary>
    public IReadOnlyCollection<string>? RequiredEntitlements { get; init; }

    /// <summary>The clock for every time check. Defaults to the system clock; inject a trusted one.</summary>
    public TimeProvider? TimeProvider { get; init; }

    internal long NowUnixSeconds() => (TimeProvider ?? TimeProvider.System).GetUtcNow().ToUnixTimeSeconds();
}

/// <summary>What an application requires of a verified <c>.machine</c> file beyond a good signature.</summary>
public sealed record MachineVerifyOptions
{
    /// <summary>Refuse a plain file with <see cref="FileEncryptionRequiredException"/>. A plain machine file is not bound to its machine's fingerprint by decryption.</summary>
    public bool RequireEncrypted { get; init; }

    /// <summary>Refuse a file with no signed <c>exp</c> with <see cref="ExpiryRequiredException"/>.</summary>
    public bool RequireExpiry { get; init; }

    /// <summary>The license the machine must be activated against; a different one throws <see cref="LicenseMismatchException"/>.</summary>
    public Guid? ExpectedLicenseId { get; init; }

    /// <summary>The policies the machine may belong to; one outside the set throws <see cref="PolicyMismatchException"/>.</summary>
    public IReadOnlyCollection<Guid>? ExpectedPolicyIds { get; init; }

    /// <summary>The clock for every time check. Defaults to the system clock.</summary>
    public TimeProvider? TimeProvider { get; init; }

    /// <summary>
    /// TEST SEAM, not exported: lets the crypto-stage tests (signature, decryption, expiry) run on the
    /// repository's server-minted <c>.machine</c> fixtures, which predate the signed
    /// <c>license_id</c>/<c>policy_id</c> (tamga-api 2026-09-06). No shipped code path sets it.
    /// TODO: drop it when the API team supplies regenerated fixtures.
    /// </summary>
    internal bool AllowLegacyFilesWithoutIds { get; init; }

    internal long NowUnixSeconds() => (TimeProvider ?? TimeProvider.System).GetUtcNow().ToUnixTimeSeconds();
}

/// <summary>A <c>.lic</c> file that passed every check: the license, the signed claims and the raw verified payload.</summary>
/// <param name="License">The license carried by the file.</param>
/// <param name="Claims">The claims inside the signed bytes.</param>
/// <param name="Raw">
/// The verified (decrypted) payload JSON, so a field this SDK does not model yet is never lost.
/// It may contain the license key in a plain file — do not log it.
/// </param>
/// <param name="Key">The key-set key that verified the file; <see langword="null"/> when a single raw public key was used.</param>
public sealed record VerifiedLicenseFile(License License, LicenseFileClaims Claims, JsonElement Raw, SigningKey? Key = null)
{
    /// <summary>Deconstructs into the license and claims, matching the older tuple-returning overloads.</summary>
    public void Deconstruct(out License license, out LicenseFileClaims claims) => (license, claims) = (License, Claims);

    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("LicenseId = ").Append(License.Id).Append(", Raw = ***");
        return true;
    }
}

/// <summary>A <c>.machine</c> file that passed every check: the machine, the signed claims and the raw verified payload.</summary>
/// <param name="Machine">The machine carried by the file.</param>
/// <param name="Claims">The claims inside the signed bytes.</param>
/// <param name="Raw">The verified (decrypted) payload JSON, so a field this SDK does not model yet is never lost.</param>
/// <param name="Key">The key-set key that verified the file; <see langword="null"/> when a single raw public key was used.</param>
public sealed record VerifiedMachineFile(Machine Machine, LicenseFileClaims Claims, JsonElement Raw, SigningKey? Key = null)
{
    /// <summary>Deconstructs into the machine and claims, matching the older tuple-returning overloads.</summary>
    public void Deconstruct(out Machine machine, out LicenseFileClaims claims) => (machine, claims) = (Machine, Claims);

    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("MachineId = ").Append(Machine.Id).Append(", Raw = ***");
        return true;
    }
}

/// <summary>The result of <c>OfflineFiles.VerifyLicenseAndMachine</c>.</summary>
/// <param name="License">The verified license file.</param>
/// <param name="Machine">The verified machine file, cross-checked against <paramref name="License"/>.</param>
public sealed record VerifiedLicenseAndMachine(VerifiedLicenseFile License, VerifiedMachineFile Machine);

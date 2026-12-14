using Tamga.Sdk.Checkout;

namespace Tamga.Sdk.Offline;

/// <summary>The verified envelope data of a bundle.</summary>
/// <param name="Kind"><see cref="OfflineRequestKind.Activate"/> or <see cref="OfflineRequestKind.Renew"/>.</param>
/// <param name="Jti">The bundle's unique id.</param>
/// <param name="KeyId">The <c>kid</c> the bundle names. Informational: the signature was checked against the whole compiled-in set.</param>
/// <param name="LicenseId">The licence the bundle is for.</param>
/// <param name="MachineId">The machine (seat) the bundle is for.</param>
/// <param name="IssuedAt">The bundle's <c>iat</c>.</param>
/// <param name="ExpiresAt">The bundle's <c>exp</c>; <see langword="null"/> when the files never expire.</param>
public sealed record OfflineBundleInfo(
    OfflineRequestKind Kind,
    string Jti,
    string KeyId,
    Guid LicenseId,
    Guid MachineId,
    DateTimeOffset IssuedAt,
    DateTimeOffset? ExpiresAt);

/// <summary>An installed offline activation that passed every check.</summary>
/// <param name="License">The verified licence file.</param>
/// <param name="Machine">The verified machine file, cross-checked against the licence file and this machine.</param>
/// <param name="Bundle">The bundle's envelope data.</param>
public sealed record VerifiedOffline(VerifiedLicenseFile License, VerifiedMachineFile Machine, OfflineBundleInfo Bundle);

/// <summary>Where this machine is in the offline flow.</summary>
public enum OfflineStatusState
{
    /// <summary>Nothing has been requested or installed.</summary>
    None,

    /// <summary>A request waits for its bundle and nothing is installed.</summary>
    Pending,

    /// <summary>A bundle is installed (a renewal may also be pending).</summary>
    Installed,

    /// <summary>The installed bundle was deactivated here; the receipt has to reach the server for the seat to come free.</summary>
    Tombstoned,
}

/// <summary>The result of <see cref="OfflineActivator.Status"/>.</summary>
/// <param name="State">Where the machine is in the flow.</param>
/// <param name="PendingKind">The kind of the waiting request; <see langword="null"/> when none.</param>
/// <param name="ExpiresAt">The installed bundle's expiry; <see langword="null"/> when it has none or nothing is installed.</param>
/// <param name="ReceiptOutstanding">A deactivation receipt has not been cleared yet (<see cref="OfflineActivator.PendingReceipts"/> shows them again).</param>
public sealed record OfflineStatus(OfflineStatusState State, OfflineRequestKind? PendingKind, DateTimeOffset? ExpiresAt, bool ReceiptOutstanding);

/// <summary>One deactivation receipt that has not been delivered yet.</summary>
/// <param name="Request">The receipt to carry to the offline activation page.</param>
/// <param name="Jti">The id of the bundle the receipt released; it keys <see cref="OfflineActivator.ClearDeactivationReceipt"/>.</param>
/// <param name="LicenseId">The licence the released bundle was for.</param>
/// <param name="MachineId">The machine (seat) being released.</param>
/// <param name="CreatedAt">When this receipt was made. A receipt shown again after more than 7 days is made anew (fresh nonce and time, same <paramref name="Jti"/>), because the server refuses a request older than 30 days.</param>
public sealed record OfflineDeactivationReceipt(OfflineRequest Request, string Jti, Guid LicenseId, Guid MachineId, DateTimeOffset CreatedAt);

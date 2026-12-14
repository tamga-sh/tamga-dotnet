using System.Globalization;
using Tamga.Sdk.Checkout;
using Tamga.Sdk.Models;

namespace Tamga.Sdk.Offline;

/// <summary>Configuration of an <see cref="OfflineActivator"/>.</summary>
/// <remarks>
/// The licence key never appears in <see cref="ToString"/>, in any exception, or in a log line of this module.
/// Read it from an environment variable, a prompt or a secret store, never from a command-line flag.
/// A licence key that is mistyped or set for another licence cannot be told apart from a damaged state record: the sealed
/// state then fails to open and reads as <see cref="StateTamperedException"/>, and starting a new activation recovers from
/// it (<see cref="OfflineActivator.CreateRequest"/>), so check the key before blaming the disk.
/// </remarks>
public sealed class OfflineConfig
{
    /// <summary>The default for <see cref="RollbackTolerance"/>: 300 seconds.</summary>
    public static readonly TimeSpan DefaultRollbackTolerance = TimeSpan.FromSeconds(300);

    /// <summary>The smallest <see cref="RollbackTolerance"/>: below a minute, ordinary clock adjustments would lock a device out.</summary>
    public static readonly TimeSpan MinRollbackTolerance = TimeSpan.FromSeconds(60);

    /// <summary>The largest <see cref="RollbackTolerance"/>.</summary>
    public static readonly TimeSpan MaxRollbackTolerance = TimeSpan.FromSeconds(3600);

    /// <summary>The account this application belongs to.</summary>
    public required Guid AccountId { get; init; }

    /// <summary>The product this application belongs to. A bundle for another product is refused.</summary>
    public required Guid ProductId { get; init; }

    /// <summary>
    /// The customer's licence key. It opens the encrypted files in a bundle and seals the local state; it is never
    /// written anywhere.
    /// </summary>
    public required string LicenseKey { get; init; }

    /// <summary>
    /// The account's signing keys compiled into the build (<see cref="SigningKeySet.FromPublicKeys(string[])"/>). Never fill it
    /// from a fetched key set: a client application trusts only keys it ships with. <see cref="SigningKey.Status"/> must be
    /// as <c>GET /signing-keys</c> serves it (<c>active</c> or <c>retired</c>): an import accepts only an active key, while
    /// an installed bundle is verified against every key, so a rotation shipped in a later release cannot brick it.
    /// </summary>
    public required SigningKeySet TrustedKeys { get; init; }

    /// <summary>
    /// This machine's fingerprint as a plain string (a vendor-chosen id through <c>MachineFingerprint.Compute</c>, for
    /// example), recorded with the scheme <c>custom</c>. Set exactly one of this and <see cref="DetectedFingerprint"/>.
    /// </summary>
    public string? Fingerprint { get; init; }

    /// <summary>
    /// A fingerprint read from the hardware (<see cref="MachineFingerprint.Detect(Guid, HardwareFingerprintOptions?)"/>): the request
    /// carries its scheme and source exactly as an online activation records them. Set exactly one of this and <see cref="Fingerprint"/>.
    /// </summary>
    public HardwareFingerprint? DetectedFingerprint { get; init; }

    /// <summary>The licence's id, when the application knows it. A bundle for another licence is refused.</summary>
    public Guid? LicenseId { get; init; }

    /// <summary>When set, the policies a bundle's files may belong to.</summary>
    public IReadOnlyCollection<Guid>? PolicyIds { get; init; }

    /// <summary>
    /// Stores the sealed state record. <see langword="null"/> means a <see cref="FileOfflineStateBackend"/> in
    /// <see cref="FileOfflineStateBackend.DefaultDirectory(Guid, Guid)"/>, which does not exist on iOS and Android: pass a backend there.
    /// </summary>
    public IOfflineStateBackend? State { get; init; }

    /// <summary>
    /// The console origin (<c>https://console.example.com</c>). When set, a request also carries the URL of the offline
    /// activation page. An http(s) URL without credentials, query or fragment.
    /// </summary>
    public string? PageBaseUrl { get; init; }

    /// <summary>
    /// How far the system clock may fall behind the highest time already seen before <see cref="ClockRollbackException"/>.
    /// Default 300 s; allowed 60 s to 3600 s.
    /// </summary>
    public TimeSpan RollbackTolerance { get; init; } = DefaultRollbackTolerance;

    /// <summary>The system clock. <see langword="null"/> means <see cref="TimeProvider.System"/>. It also drives every file expiry check of this module.</summary>
    public TimeProvider? TimeProvider { get; init; }

    /// <inheritdoc/>
    public override string ToString() =>
        string.Create(CultureInfo.InvariantCulture, $"OfflineConfig {{ AccountId = {AccountId:D}, ProductId = {ProductId:D}, LicenseKey = ***, Fingerprint = *** }}");
}

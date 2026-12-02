using Tamga.Sdk.Models;

namespace Tamga.Sdk;

public sealed partial class TamgaClient
{
    // ---------------------------------------------------------------
    // Hardware fingerprints. Detection is synchronous and local: it reads files, firmware tables
    // and OS registries, makes no network call and starts no process. See MachineFingerprint.Detect.
    // ---------------------------------------------------------------

    /// <summary>
    /// Detects this machine's hardware fingerprint, namespaced by <see cref="TamgaClientOptions.AccountId"/>.
    /// </summary>
    /// <remarks>
    /// Blocking and fast (a few milliseconds of local reads). From a UI thread or an async request
    /// path, wrap it: <c>await Task.Run(() =&gt; client.DetectFingerprint())</c>. If
    /// <see cref="TamgaClientOptions.AccountId"/> is an account code rather than the account's UUID,
    /// use <see cref="DetectFingerprint(Guid, HardwareFingerprintOptions?)"/> — a slug is refused
    /// because one app using the slug and another the UUID would split one machine into two seats.
    /// </remarks>
    /// <param name="options">Source pinning and the OS-install opt-in; <see langword="null"/> for the platform default.</param>
    /// <returns>The detected fingerprint, its source and its strength.</returns>
    /// <exception cref="InvalidFingerprintNamespaceException"><see cref="TamgaClientOptions.AccountId"/> is not a lowercase hyphenated UUID.</exception>
    /// <exception cref="NoUsableFingerprintSourceException">No source produced a usable value.</exception>
    /// <exception cref="InvalidFingerprintOptionsException">The pinned source list is invalid — see <see cref="HardwareFingerprintOptions.Sources"/>.</exception>
    public HardwareFingerprint DetectFingerprint(HardwareFingerprintOptions? options = null) =>
        HardwareFingerprintDetection.Detect(Options.AccountId, options);

    /// <summary>Detects this machine's hardware fingerprint, namespaced by <paramref name="accountId"/>.</summary>
    /// <param name="accountId">The Tamga account UUID.</param>
    /// <param name="options">Source pinning and the OS-install opt-in; <see langword="null"/> for the platform default.</param>
    /// <returns>The detected fingerprint, its source and its strength.</returns>
    /// <exception cref="NoUsableFingerprintSourceException">No source produced a usable value.</exception>
    /// <exception cref="InvalidFingerprintOptionsException">The pinned source list is invalid — see <see cref="HardwareFingerprintOptions.Sources"/>.</exception>
    public HardwareFingerprint DetectFingerprint(Guid accountId, HardwareFingerprintOptions? options = null) =>
        MachineFingerprint.Detect(accountId, options);

    /// <summary>
    /// As <see cref="ActivateMachineAsync(CreateMachineRequest, bool, CancellationToken)"/> for a
    /// detected fingerprint: <paramref name="request"/>'s <see cref="CreateMachineRequest.Fingerprint"/>
    /// must be <paramref name="fingerprint"/>'s value, and the activation records the fingerprint's
    /// scheme, source and strength under <c>metadata.fingerprint</c>.
    /// </summary>
    /// <remarks>
    /// <c>metadata.fingerprint</c> is reserved: a request whose own metadata already holds that key is
    /// refused before any network call. All other metadata keys pass through unchanged.
    /// </remarks>
    /// <param name="request">The machine to create; its <c>Fingerprint</c> is <c>fingerprint.Value</c>.</param>
    /// <param name="fingerprint">The detected fingerprint.</param>
    /// <param name="deleteOnOverLimit">See the string overload.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <exception cref="ArgumentException"><paramref name="request"/>'s fingerprint differs from the detected value, or its metadata holds the reserved key.</exception>
    public Task<(Machine Machine, ValidationResult Validation)> ActivateMachineAsync(
        CreateMachineRequest request,
        HardwareFingerprint fingerprint,
        bool deleteOnOverLimit = true,
        CancellationToken cancellationToken = default) =>
        ActivateMachineAsync(request, fingerprint, scope: null, deleteOnOverLimit, cancellationToken);

    /// <summary>
    /// As <see cref="ActivateMachineAsync(CreateMachineRequest, HardwareFingerprint, bool, CancellationToken)"/>,
    /// validating against <paramref name="scope"/> (merged with <see cref="TamgaClientOptions.ProductId"/>).
    /// </summary>
    /// <param name="request">The machine to create; its <c>Fingerprint</c> is <c>fingerprint.Value</c>.</param>
    /// <param name="fingerprint">The detected fingerprint.</param>
    /// <param name="scope">The validation scope.</param>
    /// <param name="deleteOnOverLimit">See the string overload.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <exception cref="ArgumentException"><paramref name="request"/>'s fingerprint differs from the detected value, or its metadata holds the reserved key.</exception>
    public Task<(Machine Machine, ValidationResult Validation)> ActivateMachineAsync(
        CreateMachineRequest request,
        HardwareFingerprint fingerprint,
        Scope? scope,
        bool deleteOnOverLimit = true,
        CancellationToken cancellationToken = default) =>
        ActivateCoreAsync(FingerprintMetadata.ForDetected(request, fingerprint), scope, deleteOnOverLimit, cancellationToken);

    /// <summary>
    /// As <see cref="ActivateMachineIdempotentAsync(CreateMachineRequest, bool, CancellationToken)"/>
    /// for a detected fingerprint; see
    /// <see cref="ActivateMachineAsync(CreateMachineRequest, HardwareFingerprint, bool, CancellationToken)"/>
    /// for how the request and its metadata are treated.
    /// </summary>
    /// <param name="request">The machine to create; its <c>Fingerprint</c> is <c>fingerprint.Value</c>.</param>
    /// <param name="fingerprint">The detected fingerprint.</param>
    /// <param name="deleteOnOverLimit">See the string overload.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <exception cref="ArgumentException"><paramref name="request"/>'s fingerprint differs from the detected value, or its metadata holds the reserved key.</exception>
    public Task<MachineActivation> ActivateMachineIdempotentAsync(
        CreateMachineRequest request,
        HardwareFingerprint fingerprint,
        bool deleteOnOverLimit = true,
        CancellationToken cancellationToken = default) =>
        ActivateMachineIdempotentAsync(request, fingerprint, scope: null, deleteOnOverLimit, cancellationToken);

    /// <summary>
    /// As <see cref="ActivateMachineIdempotentAsync(CreateMachineRequest, HardwareFingerprint, bool, CancellationToken)"/>,
    /// validating against <paramref name="scope"/>.
    /// </summary>
    /// <param name="request">The machine to create; its <c>Fingerprint</c> is <c>fingerprint.Value</c>.</param>
    /// <param name="fingerprint">The detected fingerprint.</param>
    /// <param name="scope">The validation scope.</param>
    /// <param name="deleteOnOverLimit">See the string overload.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <exception cref="ArgumentException"><paramref name="request"/>'s fingerprint differs from the detected value, or its metadata holds the reserved key.</exception>
    public Task<MachineActivation> ActivateMachineIdempotentAsync(
        CreateMachineRequest request,
        HardwareFingerprint fingerprint,
        Scope? scope,
        bool deleteOnOverLimit = true,
        CancellationToken cancellationToken = default) =>
        ActivateIdempotentCoreAsync(FingerprintMetadata.ForDetected(request, fingerprint), scope, deleteOnOverLimit, cancellationToken);
}

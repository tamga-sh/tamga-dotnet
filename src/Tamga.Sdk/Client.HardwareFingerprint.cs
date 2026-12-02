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
    /// <para>
    /// <c>metadata.fingerprint</c> is reserved: a request whose own metadata already holds that exact key
    /// is refused before any network call (as a faulted task, like every other argument error here). All
    /// other metadata keys pass through unchanged.
    /// </para>
    /// <para>
    /// The fingerprint comes FIRST on purpose. A second positional parameter of a reference type next to
    /// the existing <c>Scope?</c> overloads would make <c>ActivateMachineAsync(request, null)</c> ambiguous
    /// (CS0121); with the fingerprint first, every call shape that compiled against 2.3.1 still does.
    /// </para>
    /// </remarks>
    /// <param name="fingerprint">The detected fingerprint.</param>
    /// <param name="request">The machine to create; its <c>Fingerprint</c> is <c>fingerprint.Value</c>.</param>
    /// <param name="deleteOnOverLimit">See the string overload.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <exception cref="ArgumentException"><paramref name="request"/>'s fingerprint differs from the detected value, or its metadata holds the reserved key.</exception>
    public Task<(Machine Machine, ValidationResult Validation)> ActivateMachineAsync(
        HardwareFingerprint fingerprint,
        CreateMachineRequest request,
        bool deleteOnOverLimit = true,
        CancellationToken cancellationToken = default) =>
        ActivateMachineAsync(fingerprint, request, scope: null, deleteOnOverLimit, cancellationToken);

    /// <summary>
    /// As <see cref="ActivateMachineAsync(HardwareFingerprint, CreateMachineRequest, bool, CancellationToken)"/>,
    /// validating against <paramref name="scope"/> (merged with <see cref="TamgaClientOptions.ProductId"/>).
    /// </summary>
    /// <param name="fingerprint">The detected fingerprint.</param>
    /// <param name="request">The machine to create; its <c>Fingerprint</c> is <c>fingerprint.Value</c>.</param>
    /// <param name="scope">The validation scope.</param>
    /// <param name="deleteOnOverLimit">See the string overload.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <exception cref="ArgumentException"><paramref name="request"/>'s fingerprint differs from the detected value, or its metadata holds the reserved key.</exception>
    public async Task<(Machine Machine, ValidationResult Validation)> ActivateMachineAsync(
        HardwareFingerprint fingerprint,
        CreateMachineRequest request,
        Scope? scope,
        bool deleteOnOverLimit = true,
        CancellationToken cancellationToken = default) =>
        await ActivateCoreAsync(FingerprintMetadata.ForDetected(request, fingerprint), scope, deleteOnOverLimit, cancellationToken).ConfigureAwait(false);

    /// <summary>
    /// As <see cref="ActivateMachineIdempotentAsync(CreateMachineRequest, bool, CancellationToken)"/>
    /// for a detected fingerprint; see
    /// <see cref="ActivateMachineAsync(HardwareFingerprint, CreateMachineRequest, bool, CancellationToken)"/>
    /// for how the request, its metadata and the argument order are treated.
    /// </summary>
    /// <param name="fingerprint">The detected fingerprint.</param>
    /// <param name="request">The machine to create; its <c>Fingerprint</c> is <c>fingerprint.Value</c>.</param>
    /// <param name="deleteOnOverLimit">See the string overload.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <exception cref="ArgumentException"><paramref name="request"/>'s fingerprint differs from the detected value, or its metadata holds the reserved key.</exception>
    public Task<MachineActivation> ActivateMachineIdempotentAsync(
        HardwareFingerprint fingerprint,
        CreateMachineRequest request,
        bool deleteOnOverLimit = true,
        CancellationToken cancellationToken = default) =>
        ActivateMachineIdempotentAsync(fingerprint, request, scope: null, deleteOnOverLimit, cancellationToken);

    /// <summary>
    /// As <see cref="ActivateMachineIdempotentAsync(HardwareFingerprint, CreateMachineRequest, bool, CancellationToken)"/>,
    /// validating against <paramref name="scope"/>.
    /// </summary>
    /// <param name="fingerprint">The detected fingerprint.</param>
    /// <param name="request">The machine to create; its <c>Fingerprint</c> is <c>fingerprint.Value</c>.</param>
    /// <param name="scope">The validation scope.</param>
    /// <param name="deleteOnOverLimit">See the string overload.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <exception cref="ArgumentException"><paramref name="request"/>'s fingerprint differs from the detected value, or its metadata holds the reserved key.</exception>
    public async Task<MachineActivation> ActivateMachineIdempotentAsync(
        HardwareFingerprint fingerprint,
        CreateMachineRequest request,
        Scope? scope,
        bool deleteOnOverLimit = true,
        CancellationToken cancellationToken = default) =>
        await ActivateIdempotentCoreAsync(FingerprintMetadata.ForDetected(request, fingerprint), scope, deleteOnOverLimit, cancellationToken).ConfigureAwait(false);
}

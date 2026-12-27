using System.Runtime.CompilerServices;
using System.Text.Json;
using System.Text.Json.Serialization;
using Tamga.Sdk.Models;

namespace Tamga.Sdk;

public sealed partial class TamgaClient
{
    /// <summary>
    /// As <see cref="ActivateMachineAsync(CreateMachineRequest, bool, CancellationToken)"/> for an installation identity: the request's
    /// <c>Fingerprint</c> must be <see cref="InstallationIdentity.Fingerprint"/> and the SDK records its provenance in <c>metadata.fingerprint</c>.
    /// </summary>
    /// <param name="identity">The identity being activated.</param>
    /// <param name="request">The machine to create.</param>
    /// <param name="deleteOnOverLimit">See the string overload.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <exception cref="ArgumentException">The request's fingerprint differs from the identity's, or its metadata holds the reserved key.</exception>
    public Task<(Machine Machine, ValidationResult Validation)> ActivateInstallationAsync(
        InstallationIdentity identity,
        CreateMachineRequest request,
        bool deleteOnOverLimit = true,
        CancellationToken cancellationToken = default) =>
        ActivateInstallationAsync(identity, request, scope: null, deleteOnOverLimit, cancellationToken);

    /// <summary>As <see cref="ActivateInstallationAsync(InstallationIdentity, CreateMachineRequest, bool, CancellationToken)"/>, validating against <paramref name="scope"/>.</summary>
    /// <param name="identity">The identity being activated.</param>
    /// <param name="request">The machine to create.</param>
    /// <param name="scope">The validation scope.</param>
    /// <param name="deleteOnOverLimit">See the string overload.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    public async Task<(Machine Machine, ValidationResult Validation)> ActivateInstallationAsync(
        InstallationIdentity identity,
        CreateMachineRequest request,
        Scope? scope,
        bool deleteOnOverLimit = true,
        CancellationToken cancellationToken = default) =>
        await ActivateCoreAsync(FingerprintMetadata.ForInstallation(request, identity), scope, deleteOnOverLimit, cancellationToken).ConfigureAwait(false);

    /// <summary>
    /// As <see cref="ActivateMachineIdempotentAsync(CreateMachineRequest, bool, CancellationToken)"/> for an installation identity: safe to run on every start.
    /// </summary>
    /// <param name="identity">The identity being activated.</param>
    /// <param name="request">The machine to create.</param>
    /// <param name="deleteOnOverLimit">See the string overload.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <exception cref="ArgumentException">The request's fingerprint differs from the identity's, or its metadata holds the reserved key.</exception>
    public Task<MachineActivation> ActivateInstallationIdempotentAsync(
        InstallationIdentity identity,
        CreateMachineRequest request,
        bool deleteOnOverLimit = true,
        CancellationToken cancellationToken = default) =>
        ActivateInstallationIdempotentAsync(identity, request, scope: null, deleteOnOverLimit, cancellationToken);

    /// <summary>As <see cref="ActivateInstallationIdempotentAsync(InstallationIdentity, CreateMachineRequest, bool, CancellationToken)"/>, validating against <paramref name="scope"/>.</summary>
    /// <param name="identity">The identity being activated.</param>
    /// <param name="request">The machine to create.</param>
    /// <param name="scope">The validation scope.</param>
    /// <param name="deleteOnOverLimit">See the string overload.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    public async Task<MachineActivation> ActivateInstallationIdempotentAsync(
        InstallationIdentity identity,
        CreateMachineRequest request,
        Scope? scope,
        bool deleteOnOverLimit = true,
        CancellationToken cancellationToken = default) =>
        await ActivateIdempotentCoreAsync(FingerprintMetadata.ForInstallation(request, identity), scope, deleteOnOverLimit, cancellationToken).ConfigureAwait(false);

    /// <summary>
    /// <c>POST /machines/{id}/actions/ping-heartbeat</c> with the heartbeat sequence: sends the stored value and this process's
    /// boot nonce, and stores the value the server returns before this call returns.
    /// </summary>
    /// <remarks>
    /// The identity store's lock is held for the whole call. <paramref name="cancellationToken"/> ends the wait for it and
    /// the request; reading and writing the record itself (including the file backend's flush to disk) is short synchronous
    /// I/O that is not cancelled.
    /// </remarks>
    /// <param name="machineId">The machine to ping.</param>
    /// <param name="sequence">The sequence of the installation identity, <see cref="InstallationIdentity.HeartbeatSequence"/>.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <exception cref="TamgaNotFoundException"><c>404 NOT_FOUND</c> — the machine row no longer exists; re-activate.</exception>
    /// <exception cref="InstallationIdentityException">The stored identity is damaged, gone or replaced.</exception>
    public Task<HeartbeatPing> PingHeartbeatWithSequenceAsync(
        Guid machineId,
        HeartbeatSequence sequence,
        CancellationToken cancellationToken = default) =>
        PingHeartbeatWithSequenceAsync(machineId, sequence, answered: null, cancellationToken);

    /// <summary>As the public method; <paramref name="answered"/> becomes true once the server has answered the ping.</summary>
    internal async Task<HeartbeatPing> PingHeartbeatWithSequenceAsync(
        Guid machineId,
        HeartbeatSequence sequence,
        StrongBox<bool>? answered,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(sequence);
        await sequence.Gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            using var storeLock = await sequence.Identity.AcquireLockAsync(cancellationToken).ConfigureAwait(false);
            var body = new HeartbeatRequest
            {
                Meta = new HeartbeatRequestMeta { Sequence = sequence.Identity.SequenceFor(machineId), Boot = HeartbeatSequence.Boot },
            };
            var doc = await _transport.SendJsonApiAsync<MachineAttributes>(
                HttpMethod.Post,
                $"/machines/{machineId}/actions/ping-heartbeat",
                jsonBody: body,
                cancellationToken: cancellationToken).ConfigureAwait(false);
            if (answered is not null)
            {
                answered.Value = true;
            }

            var machine = Machine.FromResource(doc.Data ?? throw MissingDataError());

            string? next = null;
            string? status = null;
            if (doc.Meta is { ValueKind: JsonValueKind.Object } meta)
            {
                next = meta.TryGetProperty("sequence", out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
                status = meta.TryGetProperty("sequence_status", out var verdict) && verdict.ValueKind == JsonValueKind.String ? verdict.GetString() : null;
            }

            if (next is not null)
            {
                sequence.Identity.SaveSequence(machineId, next);
            }

            return new HeartbeatPing
            {
                Machine = machine,
                SequenceStatus = status is null ? null : HeartbeatPing.ParseStatus(status),
            };
        }
        finally
        {
            sequence.Gate.Release();
        }
    }

    private sealed record HeartbeatRequest
    {
        [JsonPropertyName("meta")]
        public required HeartbeatRequestMeta Meta { get; init; }
    }

    private sealed record HeartbeatRequestMeta
    {
        // Sent as an explicit null on the first call, so it must not be dropped by the serializer options.
        [JsonPropertyName("sequence")]
        [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
        public string? Sequence { get; init; }

        [JsonPropertyName("boot")]
        public required string Boot { get; init; }
    }
}

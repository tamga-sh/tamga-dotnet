using System.Runtime.CompilerServices;
using System.Text.Json;
using Tamga.Sdk.Models;

namespace Tamga.Sdk;

public sealed partial class TamgaClient
{
    // ---------------------------------------------------------------
    // §G Machine Management
    //
    // Machine/core/memory/disk limits are checked BOTH at creation time and by license validation
    // (§C), and the two are not redundant. The create-time check runs through the policy's overage
    // strategy, so under ALLOW_ACCESS / ALLOW_1_25X_OVERAGE the create still succeeds and the
    // limit only surfaces at validate. ActivateMachineAsync below therefore keeps the full
    // "create → validate → interpret over-limit codes → optionally delete" dance AND surfaces the
    // create-time 422 path, normalized onto the same ValidationCode values.
    // ---------------------------------------------------------------

    /// <summary><c>POST /machines</c> — creates a machine. Required: <see cref="CreateMachineRequest.Fingerprint"/>, <see cref="CreateMachineRequest.LicenseId"/>.</summary>
    /// <remarks>
    /// Quota is enforced here, not only at validation time. Uniqueness is checked first, so
    /// re-sending an already-activated fingerprint is reported as
    /// <see cref="FingerprintTakenException"/> ("already activated, carry on") rather than as a
    /// quota failure — do not tell the user to buy more seats on a <c>409</c>.
    /// </remarks>
    /// <exception cref="FingerprintTakenException"><c>409 FINGERPRINT_TAKEN</c> — the fingerprint is already activated within the policy's uniqueness scope (which may be a <em>different</em> license under <c>UNIQUE_PER_POLICY</c>/<c>UNIQUE_PER_ACCOUNT</c>).</exception>
    /// <exception cref="MachineLimitExceededException"><c>422 MACHINE_LIMIT_EXCEEDED</c> — the license is at its machine limit under the policy's overage strategy.</exception>
    /// <exception cref="CoreLimitExceededException"><c>422 CORE_LIMIT_EXCEEDED</c>.</exception>
    /// <exception cref="MemoryLimitExceededException"><c>422 MEMORY_LIMIT_EXCEEDED</c> — remember <see cref="CreateMachineRequest.Memory"/> is in megabytes.</exception>
    /// <exception cref="DiskLimitExceededException"><c>422 DISK_LIMIT_EXCEEDED</c> — remember <see cref="CreateMachineRequest.Disk"/> is in megabytes.</exception>
    public async Task<Machine> CreateMachineAsync(CreateMachineRequest request, CancellationToken cancellationToken = default)
    {
        var body = new JsonApiCreateRequest<MachineAttributes>
        {
            Data = new JsonApiCreateRequestData<MachineAttributes>
            {
                Type = "machines",
                Attributes = new MachineAttributes
                {
                    Fingerprint = request.Fingerprint,
                    Name = request.Name,
                    Ip = request.Ip,
                    Hostname = request.Hostname,
                    Platform = request.Platform,
                    Cores = request.Cores,
                    Memory = request.Memory,
                    Disk = request.Disk,
                    Metadata = request.Metadata,
                },
                Relationships = new Dictionary<string, JsonApiRelationship>
                {
                    ["license"] = new JsonApiRelationship { Data = new JsonApiResourceIdentifier { Type = "licenses", Id = request.LicenseId } },
                },
            },
        };

        var doc = await _transport.SendJsonApiAsync<MachineAttributes>(
            HttpMethod.Post, "/machines", jsonBody: body, cancellationToken: cancellationToken).ConfigureAwait(false);
        return Machine.FromResource(doc.Data ?? throw MissingDataError());
    }

    /// <summary><c>DELETE /machines/{id}</c>.</summary>
    /// <remarks>
    /// Made with a licence key (<see cref="AuthTransport.License"/>) this can answer <c>422 TRANSFER_LIMIT_EXCEEDED</c> when the
    /// policy's <c>max_transfers_per_year</c> is used up. It is thrown as a <see cref="TamgaApiException"/> whose
    /// <see cref="TamgaApiError.Code"/> is <c>TRANSFER_LIMIT_EXCEEDED</c>, never swallowed.
    /// </remarks>
    public Task DeleteMachineAsync(Guid machineId, CancellationToken cancellationToken = default) =>
        _transport.DeleteAsync($"/machines/{machineId}", cancellationToken);

    /// <summary>
    /// Convenience helper implementing "reject over-limit activation" UX: creates the machine,
    /// then validates the license and interprets <see cref="ValidationCode.TooManyMachines"/>/
    /// <see cref="ValidationCode.TooManyCores"/>/<see cref="ValidationCode.TooMuchMemory"/>/
    /// <see cref="ValidationCode.TooMuchDisk"/>/<see cref="ValidationCode.TooManyProcesses"/>. On
    /// any of these, when <paramref name="deleteOnOverLimit"/> is <see langword="true"/> (the
    /// default), deletes the just-created machine — because the row exists and is counted against
    /// the license until this SDK removes it — and then <b>throws</b>
    /// <see cref="MachineOverLimitException"/>. With <paramref name="deleteOnOverLimit"/>
    /// <see langword="false"/> the tuple is returned unconditionally and the row is left in place.
    /// </summary>
    /// <remarks>
    /// There are TWO ways an activation can be over-limit, and a caller has to handle both:
    ///
    /// <list type="number">
    /// <item>
    /// <description>
    /// <b>The create is refused outright</b> (<c>422</c>, e.g. <c>MACHINE_LIMIT_EXCEEDED</c>).
    /// This method then throws a <see cref="TamgaLimitExceededException"/> subclass and never
    /// reaches the validate or delete steps — there is nothing to roll back, because nothing was
    /// created. Read <see cref="TamgaLimitExceededException.EquivalentValidationCode"/> to get the
    /// same <see cref="ValidationCode"/> path 2 reports.
    /// </description>
    /// </item>
    /// <item>
    /// <description>
    /// <b>The create succeeds and validation reports the overage.</b> The server's create-time
    /// check runs through the policy's overage strategy, so under <c>ALLOW_ACCESS</c> or
    /// <c>ALLOW_1_25X_OVERAGE</c> the row is created and only <c>validate</c> objects. This is the
    /// path <paramref name="deleteOnOverLimit"/> exists for, and it is still live — do not assume
    /// path 1 replaced it. After the rollback this method throws
    /// <see cref="MachineOverLimitException"/>, also a <see cref="TamgaLimitExceededException"/>,
    /// carrying the verdict and the deleted id. It used to return the deleted machine as a
    /// success value (audit D15), which left a caller heartbeating a row that answers <c>404</c>.
    /// </description>
    /// </item>
    /// </list>
    ///
    /// Both paths are therefore one <c>catch (TamgaLimitExceededException)</c>. A successful
    /// return means the machine exists; a validation that is not over-limit but still not
    /// <see cref="ValidationResult.Valid"/> (e.g. <see cref="ValidationCode.Expired"/>) is
    /// returned, not thrown — that machine is real. If the rollback <c>DELETE</c> itself fails,
    /// that failure propagates in place of <see cref="MachineOverLimitException"/> and the row may
    /// still exist.
    /// </remarks>
    /// <exception cref="TamgaLimitExceededException">The server refused the create itself (path 1), or — as <see cref="MachineOverLimitException"/> — validation reported the overage and the machine was deleted again (path 2).</exception>
    /// <exception cref="MachineOverLimitException">Path 2 with <paramref name="deleteOnOverLimit"/> <see langword="true"/>: the machine was created, validation answered an over-limit code, and the machine was deleted. <see cref="MachineOverLimitException.Validation"/> and <see cref="MachineOverLimitException.DeletedMachineId"/> carry what the tuple used to.</exception>
    /// <exception cref="FingerprintTakenException">The fingerprint is already activated in the policy's uniqueness scope; the existing machine is untouched. <see cref="FingerprintTakenException.ExistingMachineId"/> names it when it is on this license.</exception>
    public Task<(Machine Machine, ValidationResult Validation)> ActivateMachineAsync(
        CreateMachineRequest request,
        bool deleteOnOverLimit = true,
        CancellationToken cancellationToken = default) =>
        ActivateMachineAsync(request, scope: null, deleteOnOverLimit, cancellationToken);

    /// <summary>
    /// As <see cref="ActivateMachineAsync(CreateMachineRequest, bool, CancellationToken)"/>, validating
    /// the license against <paramref name="scope"/> (merged with <see cref="TamgaClientOptions.ProductId"/>).
    /// </summary>
    /// <remarks>
    /// <b>Fails closed.</b> Any verdict other than <see cref="ValidationCode.Valid"/> — not only the
    /// five over-limit codes — deletes the machine this call just created and throws: a wrong-product
    /// key, a suspended or expired license and every other refusal otherwise left a live seat behind
    /// and an invalid verdict for the caller to forget to read. Over-limit verdicts throw
    /// <see cref="MachineOverLimitException"/> as before; everything else throws
    /// <see cref="ActivationRejectedException"/>. If the rollback <c>DELETE</c> itself fails, the
    /// <see cref="ActivationRejectedException"/> carries that failure in
    /// <see cref="ActivationRejectedException.RollbackException"/> — it is never swallowed. A network
    /// failure during the validation call propagates unchanged and deletes nothing (the verdict is
    /// unknown). <paramref name="deleteOnOverLimit"/> <see langword="false"/> is the explicit opt-out:
    /// nothing is deleted or thrown and the caller must read <c>Validation</c>.
    /// </remarks>
    /// <exception cref="ActivationRejectedException">The verdict was not valid; the machine was deleted, or <see cref="ActivationRejectedException.RollbackException"/> says why not.</exception>
    public async Task<(Machine Machine, ValidationResult Validation)> ActivateMachineAsync(
        CreateMachineRequest request,
        Scope? scope,
        bool deleteOnOverLimit = true,
        CancellationToken cancellationToken = default) =>
        // async on purpose: a null request or a reserved metadata key faults the returned task, as every
        // other failure of this method does, instead of throwing at the call site.
        await ActivateCoreAsync(FingerprintMetadata.ForCustom(request), scope, deleteOnOverLimit, cancellationToken).ConfigureAwait(false);

    private async Task<(Machine Machine, ValidationResult Validation)> ActivateCoreAsync(
        CreateMachineRequest request,
        Scope? scope,
        bool deleteOnOverLimit,
        CancellationToken cancellationToken)
    {
        // A create-time limit rejection propagates as-is: no machine row was written, so running
        // the validate/delete rollback below would delete nothing and only obscure the cause.
        var machine = await CreateMachineAsync(request, cancellationToken).ConfigureAwait(false);
        var validation = await ValidateOrRollBackAsync(machine.Id, request.LicenseId, scope, cancellationToken).ConfigureAwait(false);

        if (deleteOnOverLimit && !IsAccepted(validation))
        {
            // The row exists and counts against the license until it is removed. Once it is
            // removed, handing it back as a success value is the trap this throw closes: a
            // caller that read `validation.Valid` late, or not at all, heartbeated a 404.
            await RollBackAsync(machine.Id, validation, cancellationToken).ConfigureAwait(false);
        }

        return (machine, validation);
    }

    /// <summary>
    /// Validates, and if the ANSWER is refused as unauthentic (a failed or missing response
    /// signature) deletes the machine just created before rethrowing — the verdict is untrustworthy,
    /// not unknown, so the seat must not be left behind. A network failure still propagates untouched.
    /// </summary>
    private async Task<ValidationResult> ValidateOrRollBackAsync(Guid machineId, Guid licenseId, Scope? scope, CancellationToken cancellationToken)
    {
        try
        {
            return await ValidateByIdAsync(licenseId, scope, cancellationToken: cancellationToken).ConfigureAwait(false);
        }
        catch (Exception refused) when (refused is ResponseSignatureInvalidException or ResponseSignatureMissingException)
        {
            try
            {
                await DeleteMachineAsync(machineId, CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception rollbackFailure)
            {
                throw new ActivationRollbackFailedException(
                    ValidationCode.Unknown, refused.Message, machineId, rollbackFailure, rejection: refused);
            }

            throw;
        }
    }

    /// <summary>
    /// VALID, or HEARTBEAT_NOT_STARTED: a machine created a moment ago cannot have pinged yet, so a
    /// policy that requires heartbeats reports it on every fresh activation. Rolling back on it
    /// would make every such activation fail; the caller starts the heartbeat. Every other verdict
    /// is a refusal.
    /// </summary>
    private static bool IsAccepted(ValidationResult validation) =>
        validation.Code is ValidationCode.HeartbeatNotStarted || (validation.Valid && validation.Code == ValidationCode.Valid);

    /// <summary>Deletes the machine this activation created and throws the verdict; never swallows a failed delete.</summary>
    private async Task RollBackAsync(Guid machineId, ValidationResult validation, CancellationToken cancellationToken)
    {
        try
        {
            // Not the caller's token: a cancellation that arrives after the machine was created must
            // not leave the seat behind, and the cancellation is the signal to clean up.
            await DeleteMachineAsync(machineId, CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception rollbackFailure)
        {
            throw new ActivationRollbackFailedException(validation.Code, validation.Detail, machineId, rollbackFailure);
        }

        if (IsOverLimitCode(validation.Code))
        {
            throw new MachineOverLimitException(validation, machineId);
        }

        throw new ActivationRejectedException(validation.Code, validation.Detail, machineId, rollbackException: null);
    }

    private static bool IsOverLimitCode(ValidationCode code) => code is
        ValidationCode.TooManyMachines or
        ValidationCode.TooManyCores or
        ValidationCode.TooMuchMemory or
        ValidationCode.TooMuchDisk or
        ValidationCode.TooManyProcesses;

    /// <summary><c>POST /machines/{id}/actions/ping-heartbeat</c> — no body, sets <c>last_heartbeat_at = now</c>. Returns the updated machine resource.</summary>
    /// <remarks>
    /// Revives a machine that has gone <c>DEAD</c> server-side: this is a bare
    /// <c>UPDATE … SET last_heartbeat_at = NOW()</c> with no resurrection gate in front of it, so
    /// it succeeds however long the machine has been silent.
    ///
    /// The returned resource will not tell you that is what happened. Status is derived from the
    /// timestamp this call just wrote, so its age is ~0 and the answer is always
    /// <see cref="HeartbeatStatus.Alive"/>, or <see cref="HeartbeatStatus.Resurrected"/> when a
    /// death event had already been recorded — never <see cref="HeartbeatStatus.Dead"/>. Branching
    /// on <c>Dead</c> here is unreachable code. <c>NextHeartbeatAt</c> on this response is also
    /// fallback-derived rather than policy-derived; see <see cref="Machine.NextHeartbeatAt"/>.
    ///
    /// A <see cref="TamgaNotFoundException"/> (<c>404</c>) is the one response that means the row
    /// is gone and re-activation is required.
    /// </remarks>
    /// <exception cref="TamgaNotFoundException"><c>404 NOT_FOUND</c> — the machine row no longer exists; re-activate.</exception>
    public async Task<Machine> PingHeartbeatAsync(Guid machineId, CancellationToken cancellationToken = default)
    {
        var doc = await _transport.SendJsonApiAsync<MachineAttributes>(
            HttpMethod.Post, $"/machines/{machineId}/actions/ping-heartbeat", cancellationToken: cancellationToken).ConfigureAwait(false);
        return Machine.FromResource(doc.Data ?? throw MissingDataError());
    }

    /// <summary><c>POST /machines/{id}/actions/reset-heartbeat</c> — no body, fully rewinds heartbeat state to <see cref="HeartbeatStatus.NotStarted"/>. Returns the updated machine resource.</summary>
    /// <remarks>
    /// PERMISSIONS: this endpoint is role-gated, not permission-gated, and the license-key role is
    /// not on the list (admin / developer / product token / environment token only). A client
    /// configured with <see cref="AuthTransport.License"/> or
    /// <see cref="AuthTransport.BasicLicense"/> therefore gets <c>403</c> from this call every
    /// time. That matters because resetting is the only server-side way to unstick a machine whose
    /// heartbeat job is wedged — so an embedded client cannot self-recover here, and should not
    /// present this as a recovery action. Contrast <see cref="PingHeartbeatAsync"/>, which is
    /// permission-gated and works fine on a license key.
    /// </remarks>
    public async Task<Machine> ResetHeartbeatAsync(Guid machineId, CancellationToken cancellationToken = default)
    {
        var doc = await _transport.SendJsonApiAsync<MachineAttributes>(
            HttpMethod.Post, $"/machines/{machineId}/actions/reset-heartbeat", cancellationToken: cancellationToken).ConfigureAwait(false);
        return Machine.FromResource(doc.Data ?? throw MissingDataError());
    }

    // ---------------------------------------------------------------
    // §G.2 Machine reads
    //
    // GetMachineAsync and ListMachinesAsync are the SDK's only network routes whose query LEFT
    // JOINs `policies`, so they are the only ones whose `HeartbeatStatus` and `NextHeartbeatAt`
    // are computed against the policy's real window rather than the 600s fallback.
    //
    // Note that this is NOT the same axis as write-vs-read, and the two must not be collapsed.
    // Write-vs-read answers "can this response say DEAD?" — a response the server builds off a
    // write that touched `last_heartbeat_at` cannot, because the status is derived from the
    // timestamp that write just set. Joined-vs-unjoined answers "is next_heartbeat_at policy-
    // accurate?". UpdateMachineAsync is the case that separates them: it is a write, but it never
    // touches `last_heartbeat_at`, so its response CAN report DEAD — and its UPDATE … RETURNING
    // does not join `policies`, so its next_heartbeat_at is on the fallback side anyway.
    // ---------------------------------------------------------------

    /// <summary><c>GET /machines/{id}</c> — reads a machine resource.</summary>
    /// <param name="machineId">The machine to read.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <remarks>
    /// <para>
    /// Unlike <see cref="PingHeartbeatAsync"/>, this is a genuine staleness verdict: nothing here
    /// wrote <c>last_heartbeat_at</c> first, so <see cref="Machine.HeartbeatStatus"/> can come back
    /// <see cref="HeartbeatStatus.Dead"/> and <see cref="Machine.NextHeartbeatAt"/> is derived from
    /// the policy's window. <c>NextHeartbeatAt - LastHeartbeatAt</c> on this result therefore
    /// recovers the effective window, the same way a checked-out <c>.machine</c> file does — null
    /// until the machine has pinged at least once.
    /// </para>
    /// <para>
    /// <see cref="HeartbeatStatus.Dead"/> here still does not mean the row was culled or its seat
    /// released: culling is gated on <c>policy.require_heartbeat</c>, which defaults to
    /// <see langword="false"/>. A <c>404</c> is the only proof the row is gone.
    /// </para>
    /// </remarks>
    /// <exception cref="TamgaNotFoundException"><c>404 NOT_FOUND</c> — no such machine in this account.</exception>
    public async Task<Machine> GetMachineAsync(Guid machineId, CancellationToken cancellationToken = default)
    {
        var doc = await _transport.SendJsonApiAsync<MachineAttributes>(
            HttpMethod.Get, $"/machines/{machineId}", cancellationToken: cancellationToken).ConfigureAwait(false);
        return Machine.FromResource(doc.Data ?? throw MissingDataError());
    }

    /// <summary><c>PATCH /machines/{id}</c> — updates a machine's mutable attributes.</summary>
    /// <param name="machineId">The machine to update.</param>
    /// <param name="request">The attributes to change; omitted ones are left untouched.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <remarks>
    /// <para>
    /// Enveloped like <see cref="CreateMachineAsync"/> (<c>{"data":{"type":"machines","attributes":{…}}}</c>),
    /// unlike the flat component/process creates. A field cannot be set back to null through this
    /// route — see <see cref="UpdateMachineRequest"/>.
    /// </para>
    /// <para>
    /// ⚠ <b>This is a write whose response can still report <see cref="HeartbeatStatus.Dead"/>.</b>
    /// The rule that a write-backed response never says <c>DEAD</c> holds because the write set
    /// <c>last_heartbeat_at</c> and the status is then derived from it — and this update touches no
    /// heartbeat column at all, so the status is judged against a timestamp that is as old as it
    /// ever was. Do not treat "it was a <c>PATCH</c>" as a reason the status must be live.
    /// </para>
    /// <para>
    /// <see cref="Machine.NextHeartbeatAt"/> on this response is nevertheless the UNTRUSTWORTHY
    /// kind: the <c>UPDATE … RETURNING</c> does not join <c>policies</c>, so it is computed against
    /// the 600s fallback. Do not size a heartbeat interval from it — use
    /// <see cref="GetLicensePolicyAsync"/> or a read-backed machine.
    /// </para>
    /// <para>
    /// ⚠ This route is permission-gated (<c>machine.update</c>) and <b>not</b> scoped to the
    /// caller's own license — a license key holds <c>machine.update</c> and <c>machine.delete</c>,
    /// and no machine route applies the per-license scope check. So a credential can modify or
    /// delete any machine in the account, not only its own. Do not build a UI on the assumption
    /// that it can only reach its own row.
    /// </para>
    /// </remarks>
    /// <exception cref="TamgaNotFoundException"><c>404 NOT_FOUND</c> — no such machine in this account.</exception>
    public async Task<Machine> UpdateMachineAsync(Guid machineId, UpdateMachineRequest request, CancellationToken cancellationToken = default)
    {
        var body = new JsonApiCreateRequest<MachineAttributes>
        {
            Data = new JsonApiCreateRequestData<MachineAttributes>
            {
                Type = "machines",
                Attributes = new MachineAttributes
                {
                    Name = request.Name,
                    Ip = request.Ip,
                    Hostname = request.Hostname,
                    Platform = request.Platform,
                    Cores = request.Cores,
                    Memory = request.Memory,
                    Disk = request.Disk,
                    Metadata = request.Metadata,
                },
            },
        };

        var doc = await _transport.SendJsonApiAsync<MachineAttributes>(
            HttpMethod.Patch, $"/machines/{machineId}", jsonBody: body, cancellationToken: cancellationToken).ConfigureAwait(false);
        return Machine.FromResource(doc.Data ?? throw MissingDataError());
    }

    /// <summary>The server's maximum (and this SDK's default) page size for the machine collection — <c>page[size]</c> is clamped to <c>1..100</c> server-side.</summary>
    private const int MaxMachinesPageSize = 100;

    /// <summary>
    /// <c>GET /machines</c> — lists the account's machines, OFFSET-paginated.
    /// </summary>
    /// <param name="pageNumber">1-based page number. Defaults to <c>1</c>.</param>
    /// <param name="pageSize">Rows per page, <c>1..100</c>. Defaults to 100 (the maximum) rather than letting the server apply its silent default of 25. Values above 100 are clamped to match the server's own clamp.</param>
    /// <param name="search">
    /// Free-text search, sent as <c>filter[q]</c>. A case-insensitive SUBSTRING match run across
    /// <c>name</c>, <c>hostname</c> AND <c>fingerprint</c> — not an exact-match filter on any one
    /// of them. See <see cref="FindMachineByFingerprintAsync"/>.
    /// </param>
    /// <param name="licenseId">
    /// Restrict the listing to machines on one license, sent as <c>filter[license]</c>. Omitting it
    /// lists every machine in the account, which a license credential is permitted to do — see the
    /// remarks.
    /// </param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <remarks>
    /// <para>
    /// ⚠ <b>This listing is OFFSET-paginated, not keyset.</b> It returns
    /// <c>meta.page{number,size,total,totalPages}</c> — an exact count from the same filter that
    /// selected the rows — so it yields an <see cref="OffsetPage{T}"/> and there is no cursor to
    /// thread. Do not reach for <see cref="Page{T}"/>'s <c>NextCursor</c> pattern here, and do not
    /// synthesize one: the entitlement and component listings work the other way round and
    /// confusing the two drops rows in whichever direction the mistake was made. Walk pages while
    /// <see cref="OffsetPage{T}.HasMore"/>.
    /// </para>
    /// <para>
    /// The server refuses an offset past 100 000 rows with <c>400 PAGE_OUT_OF_RANGE</c>, which at
    /// the maximum page size is page 1001.
    /// </para>
    /// <para>
    /// ⚠ <b>The unfiltered listing is account-wide, not license-scoped.</b> No machine route
    /// applies the per-license scope check that validate and check-out apply, and the
    /// <c>LicenseToken</c> role holds <c>machine.read</c>, so a client authenticated with one
    /// license key sees every machine in the account. Pass <paramref name="licenseId"/> whenever
    /// the answer is supposed to be about one license — the server will not narrow it for you, and
    /// the machine resource carries no <c>license_id</c> to narrow it afterwards.
    /// </para>
    /// </remarks>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="pageNumber"/> or <paramref name="pageSize"/> is less than 1.</exception>
    public Task<OffsetPage<Machine>> ListMachinesAsync(
        int? pageNumber = null,
        int? pageSize = null,
        string? search = null,
        Guid? licenseId = null,
        CancellationToken cancellationToken = default)
        => ListMachinesCoreAsync(pageNumber, pageSize, search, licenseId, fingerprintStrengths: null, cancellationToken);

    /// <summary>
    /// <c>GET /machines</c> with every filter in one <see cref="ListMachinesOptions"/>, including
    /// <see cref="ListMachinesOptions.FingerprintStrengths"/> (<c>filter[fingerprint_strength]</c>).
    /// Everything else, including the account-wide-unless-<c>licenseId</c> caveat and OFFSET
    /// pagination, is as for
    /// <see cref="ListMachinesAsync(int?, int?, string?, Guid?, CancellationToken)"/>.
    /// </summary>
    /// <param name="options">The filters and paging to apply.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <exception cref="ArgumentOutOfRangeException"><see cref="ListMachinesOptions.PageNumber"/> or <see cref="ListMachinesOptions.PageSize"/> is less than 1.</exception>
    public Task<OffsetPage<Machine>> ListMachinesAsync(ListMachinesOptions options, CancellationToken cancellationToken = default)
        => ListMachinesCoreAsync(
            options.PageNumber, options.PageSize, options.Search, options.LicenseId, options.FingerprintStrengths, cancellationToken);

    private async Task<OffsetPage<Machine>> ListMachinesCoreAsync(
        int? pageNumber,
        int? pageSize,
        string? search,
        Guid? licenseId,
        IReadOnlyCollection<FingerprintStrength>? fingerprintStrengths,
        CancellationToken cancellationToken)
    {
        var (effectiveNumber, effectiveSize) = EffectiveOffsetPage(pageNumber, pageSize, MaxMachinesPageSize);

        var parts = new List<string>
        {
            $"page%5Bnumber%5D={effectiveNumber}",
            $"page%5Bsize%5D={effectiveSize}",
        };
        if (!string.IsNullOrEmpty(search))
        {
            parts.Add($"filter%5Bq%5D={Uri.EscapeDataString(search)}");
        }

        if (licenseId is { } license)
        {
            parts.Add($"filter%5Blicense%5D={license}");
        }

        // One comma-separated value, never repeated parameters: that is the server's CSV filter. The
        // commas stay literal, and a level's own text is escaped so an unknown one cannot inject.
        if (fingerprintStrengths is { Count: > 0 })
        {
            var csv = string.Join(',', fingerprintStrengths.Select(s => Uri.EscapeDataString(s.Value)));
            parts.Add($"filter%5Bfingerprint_strength%5D={csv}");
        }

        var doc = await _transport.SendJsonApiListAsync<MachineAttributes>(
            HttpMethod.Get, "/machines", query: string.Join('&', parts), cancellationToken: cancellationToken).ConfigureAwait(false);

        return ToOffsetPage(doc.Data.Select(Machine.FromResource).ToList(), doc.Meta, effectiveNumber, effectiveSize);
    }

    private static (int Number, int Size) EffectiveOffsetPage(int? pageNumber, int? pageSize, int maxSize)
    {
        if (pageNumber is < 1)
        {
            throw new ArgumentOutOfRangeException(
                nameof(pageNumber), pageNumber, "Page numbers are 1-based; pass null for the first page.");
        }

        if (pageSize is < 1)
        {
            throw new ArgumentOutOfRangeException(
                nameof(pageSize), pageSize, $"Page size must be at least 1; pass null for the default of {maxSize}.");
        }

        return (pageNumber ?? 1, Math.Min(pageSize ?? maxSize, maxSize));
    }

    private static OffsetPage<T> ToOffsetPage<T>(List<T> items, JsonElement? meta, int number, int size)
    {
        var page = meta?.Deserialize<JsonApiListMeta>(TamgaJsonOptions.Default)?.Page;

        return new OffsetPage<T>
        {
            Items = items,
            // Fall back to what was asked for rather than to zero: a missing `meta.page` would
            // otherwise report TotalPages = 0, which makes HasMore false and silently ends a walk
            // on its first page.
            Number = page?.Number ?? number,
            Size = page?.Size ?? size,
            Total = page?.Total ?? items.Count,
            TotalPages = page?.TotalPages ?? (items.Count == 0 ? 0 : number),
        };
    }

    /// <summary>
    /// Finds the machine on <paramref name="licenseId"/> holding an exact fingerprint, or
    /// <see langword="null"/> if that license has none.
    /// </summary>
    /// <param name="licenseId">The license to search within. Required — see the remarks.</param>
    /// <param name="fingerprint">The exact fingerprint to look for.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <remarks>
    /// <para>
    /// ⚠ <b>The license scope is not a convenience filter; it is the safety property.</b> The
    /// account-wide answer to "who holds this fingerprint" is a different and more dangerous
    /// question, because the machine resource carries no <c>license_id</c> — so a caller handed a
    /// machine from another license has no way to notice. It would then heartbeat and check out a
    /// machine its own license does not own, while its own <c>machines_count</c> stayed at zero.
    /// Seat-sharing across licenses is precisely what the server's wider uniqueness scopes exist to
    /// prevent (<c>machines/service.rs:47-50</c>), so an SDK must not quietly reconstruct it.
    /// </para>
    /// <para>
    /// Scoping loses nothing, because all three uniqueness strategies' duplicate checks include the
    /// caller's own license rows: <c>UNIQUE_PER_LICENSE</c> matches on
    /// <c>license_id = the caller's</c>, <c>UNIQUE_PER_POLICY</c> joins licenses on the policy the
    /// caller's license shares, and <c>UNIQUE_PER_ACCOUNT</c> covers everything. A genuine
    /// re-activation of a machine this license already owns therefore produces
    /// <c>FINGERPRINT_TAKEN</c> under all three, and a license-scoped search finds it every time.
    /// The only thing an account-wide search would add is the cross-license case — the one the
    /// server is deliberately refusing.
    /// </para>
    /// <para>
    /// ⚠ <b>There is no exact-match fingerprint filter on the machine collection.</b> The only
    /// fingerprint-aware query parameter is <c>filter[q]</c>, a case-insensitive substring search
    /// that also matches <c>name</c> and <c>hostname</c>. So this narrows with
    /// <c>filter[license]</c> plus the fingerprint as a search term, then re-checks
    /// <see cref="Machine.Fingerprint"/> for exact equality client-side, walking pages until it
    /// finds a match or runs out. Anything that trusted the search result directly could return a
    /// machine whose <em>hostname</em> merely contained the fingerprint. The narrowing and the
    /// scoping are independent: both err toward a superset, and the client-side equality check is
    /// what makes the result exact.
    /// </para>
    /// <para>
    /// The comparison is ordinal and case-sensitive, matching how the server stores and uniqueness-
    /// checks the column.
    /// </para>
    /// </remarks>
    public async Task<Machine?> FindMachineByFingerprintAsync(Guid licenseId, string fingerprint, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrEmpty(fingerprint))
        {
            return null;
        }

        var pageNumber = 1;
        while (true)
        {
            var page = await ListMachinesAsync(pageNumber, MaxMachinesPageSize, fingerprint, licenseId, cancellationToken).ConfigureAwait(false);
            var match = page.Items.FirstOrDefault(m => string.Equals(m.Fingerprint, fingerprint, StringComparison.Ordinal));
            if (match is not null)
            {
                return match;
            }

            if (!page.HasMore)
            {
                return null;
            }

            pageNumber++;
        }
    }

    /// <summary>
    /// Activation that treats <c>409 FINGERPRINT_TAKEN</c> as "already activated" instead of a
    /// dead end: creates the machine, or adopts the existing one holding that fingerprint, then
    /// validates the license either way.
    /// </summary>
    /// <param name="request">The machine to activate.</param>
    /// <param name="deleteOnOverLimit">Whether to roll back an over-limit activation. Applies ONLY to a machine this call created — see the remarks.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <remarks>
    /// <para>
    /// The server reports a re-activation of the same fingerprint as a conflict on purpose, and
    /// <see cref="CreateMachineAsync"/> and <see cref="ActivateMachineAsync(CreateMachineRequest, bool, CancellationToken)"/> both surface that
    /// raw. For an application whose activation step can run twice — a reinstall, a crash before
    /// the machine id was persisted, a user clicking "activate" again — that leaves no way forward
    /// except catching the exception and guessing. This method is the way forward: it finds the
    /// machine that already holds the fingerprint and carries on with it, reporting it as
    /// <see cref="MachineActivation.AlreadyActivated"/>.
    /// </para>
    /// <para>
    /// <b>How the existing machine is found.</b> When the server's <c>409</c> carries
    /// <c>meta.machineId</c> — which it does exactly when the conflicting machine is on
    /// <see cref="CreateMachineRequest.LicenseId"/> — the machine is read by id with
    /// <see cref="GetMachineAsync"/> and adopted after an ordinal re-check of its
    /// <see cref="Machine.Fingerprint"/>. Without <c>meta</c> (an older server; a cross-license
    /// conflict, which never carries one) the license-scoped paginated search
    /// (<see cref="FindMachineByFingerprintAsync"/>) runs as before. If the named machine has
    /// vanished (<c>404</c>) or reports a different fingerprint, the search runs too. A search
    /// that finds nothing re-throws the server's conflict.
    /// </para>
    /// <para>
    /// ⚠ <b>An adopted machine is never rolled back.</b> When the fingerprint was already taken,
    /// <paramref name="deleteOnOverLimit"/> is ignored even on an over-limit verdict: deleting a row
    /// this call did not create would destroy a seat — possibly another install's, possibly another
    /// license's — on the strength of a limit that machine did not cause. The over-limit code still
    /// reaches you in <see cref="MachineActivation.Validation"/>; what to do about a seat you did
    /// not take is the caller's decision, not this method's.
    /// </para>
    /// <para>
    /// ⚠ <b>A cross-license conflict is re-thrown, not adopted.</b> The lookup is scoped to
    /// <see cref="CreateMachineRequest.LicenseId"/>, so under a policy whose
    /// <see cref="Policy.MachineUniquenessStrategy"/> is <c>UNIQUE_PER_POLICY</c> or
    /// <c>UNIQUE_PER_ACCOUNT</c> — where the conflict can come from a machine on a
    /// <em>different</em> license — no match is found and the original
    /// <see cref="FingerprintTakenException"/> surfaces. That is the correct outcome, not a gap:
    /// returning another license's machine would have this client heartbeat and check out a machine
    /// its own license does not own while its own <c>machines_count</c> stayed at zero, and since
    /// the resource carries no license id it could never detect that. Sharing one fingerprint's
    /// seat across licenses is exactly what the wider uniqueness scopes exist to prevent.
    /// </para>
    /// <para>
    /// Scoping costs nothing for the case this method is for. All three uniqueness strategies'
    /// duplicate checks include the caller's own license rows, so a genuine re-activation of a
    /// machine this license already owns conflicts under every strategy and is found by the scoped
    /// search every time. <see cref="MachineActivation.AlreadyActivated"/> therefore means "this
    /// license already has this machine" — the strong reading, not a hedge.
    /// </para>
    /// <para>
    /// A create-time limit rejection (<c>422</c>) still propagates as a
    /// <see cref="TamgaLimitExceededException"/>: no row was written, so there is nothing to adopt
    /// and nothing to roll back.
    /// </para>
    /// <para>
    /// An over-limit verdict on a machine this call created is rolled back when
    /// <paramref name="deleteOnOverLimit"/> is <see langword="true"/> and reported as
    /// <see cref="MachineActivation.RolledBack"/> — this method does <b>not</b> throw
    /// <see cref="MachineOverLimitException"/> the way <see cref="ActivateMachineAsync(CreateMachineRequest, bool, CancellationToken)"/> does,
    /// because its result type has room to say so; the returned <see cref="MachineActivation.Machine"/>
    /// is then a documented tombstone.
    /// </para>
    /// </remarks>
    /// <exception cref="FingerprintTakenException">The create conflicted and no machine on <see cref="CreateMachineRequest.LicenseId"/> holds that exact fingerprint — so the conflict came from another license, and adopting its machine would be a seat-sharing bug rather than a re-activation. The server's original error is preserved.</exception>
    /// <exception cref="TamgaLimitExceededException">The server refused the create itself.</exception>
    public Task<MachineActivation> ActivateMachineIdempotentAsync(
        CreateMachineRequest request,
        bool deleteOnOverLimit = true,
        CancellationToken cancellationToken = default) =>
        ActivateMachineIdempotentAsync(request, scope: null, deleteOnOverLimit, cancellationToken);

    /// <summary>
    /// As <see cref="ActivateMachineIdempotentAsync(CreateMachineRequest, bool, CancellationToken)"/>,
    /// validating against <paramref name="scope"/> (merged with <see cref="TamgaClientOptions.ProductId"/>).
    /// A machine this call created is rolled back on ANY verdict other than valid — over-limit
    /// verdicts as before (<see cref="MachineActivation.RolledBack"/>), every other refusal by
    /// throwing <see cref="ActivationRejectedException"/>. A machine it merely adopted is never deleted.
    /// </summary>
    /// <exception cref="ActivationRejectedException">A created machine was rejected; <see cref="ActivationRejectedException.RollbackException"/> is set when the delete failed too.</exception>
    public async Task<MachineActivation> ActivateMachineIdempotentAsync(
        CreateMachineRequest request,
        Scope? scope,
        bool deleteOnOverLimit = true,
        CancellationToken cancellationToken = default) =>
        // async on purpose: see ActivateMachineAsync.
        await ActivateIdempotentCoreAsync(FingerprintMetadata.ForCustom(request), scope, deleteOnOverLimit, cancellationToken).ConfigureAwait(false);

    private async Task<MachineActivation> ActivateIdempotentCoreAsync(
        CreateMachineRequest request,
        Scope? scope,
        bool deleteOnOverLimit,
        CancellationToken cancellationToken)
    {
        Machine machine;
        var alreadyActivated = false;

        try
        {
            machine = await CreateMachineAsync(request, cancellationToken).ConfigureAwait(false);
        }
        catch (FingerprintTakenException conflict)
        {
            var existing = await FindConflictingMachineAsync(conflict, request, cancellationToken).ConfigureAwait(false);
            if (existing is null)
            {
                // The conflict is real, but this license does not hold that fingerprint — so it
                // came from another license under a wider uniqueness scope. Adopting that machine
                // would share a seat across licenses, which is the thing those scopes exist to
                // stop. Rethrowing keeps the server's own code and detail rather than inventing a
                // second story about it.
                throw;
            }

            machine = existing;
            alreadyActivated = true;
        }

        var validation = alreadyActivated
            ? await ValidateByIdAsync(request.LicenseId, scope, cancellationToken: cancellationToken).ConfigureAwait(false)
            : await ValidateOrRollBackAsync(machine.Id, request.LicenseId, scope, cancellationToken).ConfigureAwait(false);

        var rolledBack = false;
        if (deleteOnOverLimit && !alreadyActivated && !IsAccepted(validation))
        {
            if (!IsOverLimitCode(validation.Code))
            {
                await RollBackAsync(machine.Id, validation, cancellationToken).ConfigureAwait(false);
            }

            try
            {
                await DeleteMachineAsync(machine.Id, CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception rollbackFailure)
            {
                throw new ActivationRollbackFailedException(validation.Code, validation.Detail, machine.Id, rollbackFailure);
            }

            rolledBack = true;
        }

        return new MachineActivation
        {
            Machine = machine,
            Validation = validation,
            AlreadyActivated = alreadyActivated,
            RolledBack = rolledBack,
        };
    }

    /// <summary>
    /// Resolves the machine a <c>409 FINGERPRINT_TAKEN</c> is about: by id when the server named
    /// it in <c>meta.machineId</c>, else by the license-scoped search. <see langword="null"/> when
    /// neither yields a machine on <paramref name="request"/>'s license with that exact fingerprint.
    /// </summary>
    private async Task<Machine?> FindConflictingMachineAsync(
        FingerprintTakenException conflict,
        CreateMachineRequest request,
        CancellationToken cancellationToken)
    {
        if (conflict.ExistingMachineId is { } existingId)
        {
            Machine? named = null;
            try
            {
                named = await GetMachineAsync(existingId, cancellationToken).ConfigureAwait(false);
            }
            catch (TamgaNotFoundException)
            {
                // Deleted between the conflict and this read. The scoped search below is the
                // honest answer; if it also finds nothing, the caller re-throws the conflict.
            }

            // The server only names a machine on this license, but the fingerprint is re-checked
            // here anyway, ordinal, exactly as the search result is — cheap, and it means a row
            // is adopted on two agreeing facts rather than one.
            if (named is not null && string.Equals(named.Fingerprint, request.Fingerprint, StringComparison.Ordinal))
            {
                return named;
            }
        }

        return await FindMachineByFingerprintAsync(request.LicenseId, request.Fingerprint, cancellationToken).ConfigureAwait(false);
    }

    private static TamgaApiException MissingDataError() =>
        new(new TamgaApiError { Status = 200, Code = "MISSING_DATA", Detail = "Response had no resource." });
}

/// <summary>
/// Periodic heartbeat pinger for a single machine, built on <see cref="PeriodicTimer"/>. Pings on
/// an interval set to ~1/3 of the server's <em>default</em> 600s heartbeat window
/// (<see cref="DefaultInterval"/>) — see <see cref="ServerHeartbeatWindowSeconds"/> for why that
/// is a default and not the window in force. The loop runs until cancelled or disposed; no
/// heartbeat status it reads can stop it.
/// </summary>
/// <remarks>
/// <para>
/// ⚠ <b>On a policy that sets <c>heartbeat_duration</c> below 600s, pass your own
/// <c>interval</c>.</b> The window is policy-driven —
/// <c>Policy::effective_heartbeat_duration_secs</c> returns <c>policy.heartbeat_duration</c> when
/// set and falls back to 600 only when it is null, and the culling job measures against
/// <c>COALESCE(p.heartbeat_duration, 600)</c>. This scheduler does not adapt — there is no policy
/// getter, so <see cref="DefaultInterval"/> is always computed from the 600s fallback. Against a
/// policy with, say, a 120s duration, that default pings roughly every 200s — well outside the
/// window — and the machine lapses to <c>DEAD</c> server-side between pings. You will not see that
/// happen: the ping responses keep saying <c>ALIVE</c> (see below), so the failure is silent.
/// Nothing in this type can detect it for you.
/// </para>
/// <para>
/// You are not left without a source for the right number, though. A checked-out <c>.machine</c>
/// file carries a read-backed <see cref="Machine.NextHeartbeatAt"/>, so
/// <c>NextHeartbeatAt - LastHeartbeatAt</c> recovers the effective window — see
/// <see cref="Machine.NextHeartbeatAt"/> for the recipe and its two caveats (it needs a machine
/// that has pinged at least once, and it is a snapshot from issue time). Learning the duration out
/// of band is the fallback for when no machine file is available, not the only option.
/// </para>
/// <para>
/// ⚠ <b>THE RULE: no <see cref="HeartbeatStatus"/> read off a response ends this loop.</b> Not
/// <c>DEAD</c>, not anything else. The loop ends for exactly three reasons — the
/// <see cref="CancellationToken"/> fires, <see cref="DisposeAsync"/> runs, or you stop it
/// yourself. Everything else is a tick that pings again.
/// </para>
/// <para>
/// The reason to state that as a rule about <em>all</em> statuses rather than a warning about
/// <c>DEAD</c> specifically: a response from <see cref="TamgaClient.PingHeartbeatAsync"/> can
/// never say <c>DEAD</c> in the first place. The ping writes
/// <c>last_heartbeat_at = NOW()</c> and the server then derives <c>heartbeat_status</c> from that
/// same freshly-written timestamp, so its age is ~0 and always inside the window — the response is
/// <c>ALIVE</c>, or <c>RESURRECTED</c> when a death event had already been recorded. A
/// <c>if (status == Dead)</c> branch written against this loop is unreachable code, and writing
/// re-activation into one means the re-activation never happens.
/// </para>
/// <para>
/// The durable form of that, which survives new endpoints in a way a route list does not: <b>a
/// response the server builds off a WRITE it just performed can never report <c>DEAD</c></b>,
/// because the status is derived from the very timestamp that write set. All three heartbeat-
/// bearing writes obey it — <see cref="TamgaClient.PingHeartbeatAsync"/> sets the timestamp to
/// <c>NOW()</c> (<c>ALIVE</c>, or <c>RESURRECTED</c> when a death event predates it), while
/// <see cref="TamgaClient.CreateMachineAsync"/> leaves it unset and
/// <see cref="TamgaClient.ResetHeartbeatAsync"/> nulls it (both <c>NOT_STARTED</c>).
/// License validation emits <c>HEARTBEAT_DEAD</c> only for a <c>scope.fingerprint</c> on a policy with <c>require_heartbeat</c> — a read, never this loop's ping.
/// </para>
/// <para>
/// <b>A response built off a READ can report <c>DEAD</c>, and one such route already reaches
/// you:</b> the machine embedded in a checked-out <c>.machine</c> file.
/// <see cref="Checkout.MachineFile.VerifyAndDecrypt(System.ReadOnlySpan{byte}, string, string)"/> returns a <see cref="Machine"/> whose
/// <see cref="Machine.HeartbeatStatus"/> is bound straight from the file's payload, and that file
/// is resolved server-side through a read query. So <c>DEAD</c> is a real state a caller of this
/// SDK can genuinely receive — just never from this loop. A machine-read method added later would
/// fall in the same category, which is why <see cref="Dead"/> stays on this type.
/// </para>
/// <para>
/// Worth knowing for when you do see it there: <c>DEAD</c> does not mean the row was culled. The
/// cull job early-returns unless <c>policy.require_heartbeat</c> is set, and that column defaults
/// to <c>FALSE</c>, so under a default policy a machine reports <c>DEAD</c> indefinitely with its
/// row and its seat both still present, and a later ping simply revives it.
/// </para>
/// <para>
/// The only terminal signal from a ping is a <c>404 NOT_FOUND</c>, which means the row is gone.
/// It arrives on <see cref="Faulted"/> as a <see cref="TamgaNotFoundException"/>. Hang
/// re-activation off that, and off nothing else.
/// </para>
/// </remarks>
public sealed class HeartbeatScheduler : IAsyncDisposable
{
    /// <summary>
    /// The server's DEFAULT heartbeat window, in seconds — the value
    /// <c>Policy::effective_heartbeat_duration_secs</c> falls back to when
    /// <c>policy.heartbeat_duration</c> is null. It is NOT necessarily the window in force.
    /// </summary>
    /// <remarks>
    /// Kept at its original name for source compatibility, but read it as "default", not
    /// "hardcoded". A policy that sets <c>heartbeat_duration</c> overrides it everywhere it
    /// matters: <c>heartbeat_status</c>, <c>next_heartbeat_at</c>, and the culling job's
    /// <c>COALESCE(p.heartbeat_duration, 600)</c>.
    /// </remarks>
    public const int ServerHeartbeatWindowSeconds = 600;

    /// <summary>Default ping interval: ~1/3 of <see cref="ServerHeartbeatWindowSeconds"/>.</summary>
    /// <remarks>
    /// Safe only where the effective window really is the 600s fallback — i.e. a policy that
    /// leaves <c>heartbeat_duration</c> null, or sets it to 600 or more. Under a shorter duration
    /// this interval is too slow and the machine will lapse to <c>DEAD</c> between pings; pass an
    /// explicit <c>interval</c> to the constructor instead. Nothing picks that value for you — the
    /// scheduler does not adapt — but you can obtain it: a checked-out <c>.machine</c> file gives
    /// the real window as <c>NextHeartbeatAt - LastHeartbeatAt</c> (see
    /// <see cref="Machine.NextHeartbeatAt"/>). Fall back to learning the duration out of band only
    /// when no machine file is available.
    /// </remarks>
    public static readonly TimeSpan DefaultInterval = TimeSpan.FromSeconds(ServerHeartbeatWindowSeconds / 3.0);

    /// <summary>
    /// The shortest interval this SDK will ever ping at. Anything below it — passed to a scheduler
    /// constructor, or derived from a very short window by <see cref="IntervalForWindow"/> — is
    /// raised to this value. See <see cref="IntervalForWindow"/> for why the guard is a floor
    /// rather than a non-positive check, and for the arithmetic showing what it costs.
    /// </summary>
    /// <remarks>
    /// A <see langword="null"/>, zero or negative value means "unspecified" rather than "too
    /// fast", and still falls back to <see cref="DefaultInterval"/> rather than to this floor —
    /// the same split tamga-java draws.
    /// </remarks>
    internal static readonly TimeSpan MinimumInterval = TimeSpan.FromSeconds(1);

    /// <summary>Raises <paramref name="interval"/> to <see cref="MinimumInterval"/> if it falls short.</summary>
    /// <remarks>
    /// <see langword="internal"/> so <see cref="ProcessHeartbeatScheduler"/> shares this one floor
    /// instead of declaring a second that could drift from it.
    /// </remarks>
    internal static TimeSpan AtLeastMinimum(TimeSpan interval) =>
        interval < MinimumInterval ? MinimumInterval : interval;

    /// <summary>
    /// The ping interval for a given heartbeat window — the window divided by three, the same ratio
    /// <see cref="DefaultInterval"/> uses against the 600s fallback.
    /// </summary>
    /// <param name="window">The effective heartbeat window, e.g. <see cref="Policy.EffectiveHeartbeatWindow"/>.</param>
    /// <returns>An interval comfortably inside <paramref name="window"/>.</returns>
    /// <remarks>
    /// <para>
    /// Three ticks per window means two pings can be lost — to a 429 that outlived its retry
    /// budget, a network blip, a suspended process — before the machine falls outside the window
    /// server-side. One tick per window would leave no margin at all; the machine would lapse to
    /// <c>DEAD</c> on the first missed ping, and (on a policy that sets <c>require_heartbeat</c>)
    /// eventually be culled, without the client being able to see it happen.
    /// </para>
    /// <para>
    /// A non-positive <paramref name="window"/> yields <see cref="DefaultInterval"/> rather than a
    /// zero or negative interval, which <see cref="PeriodicTimer"/> would reject.
    /// </para>
    /// <para>
    /// The result is floored at one second, so a very short window cannot become a very fast ping
    /// loop. The guard has to be a floor and not merely a non-positive check, because
    /// <see cref="PeriodicTimer"/> rejects zero and negatives but honours a 1ms period
    /// <em>exactly</em> — measured on net8.0 at ~765 ticks per second. A rule that clamps only
    /// what the runtime silently converts would therefore clamp <c>0</c> and pass <c>1ms</c>
    /// through, giving opposite treatment to two inputs with the same observable behaviour: that
    /// is a property of the runtime's provenance, not of safety. Only a floor bounds the request
    /// rate. The range is reachable by ordinary mistake, since this parameter is a
    /// <see cref="TimeSpan"/> while the policy field behind it is <c>heartbeat_duration</c> in
    /// <em>seconds</em> (see <see cref="Policy.EffectiveHeartbeatWindow"/>), so anyone converting
    /// units by hand lands in it.
    /// </para>
    /// <para>
    /// The floor costs exactly one thing — the divisor's promise that two consecutive pings may be
    /// lost — and it degrades gracefully rather than breaking, because the server truncates.
    /// <c>heartbeat_status_within</c> judges <c>age_secs &lt;= window_secs</c> on a
    /// <c>num_seconds()</c> value, and <c>num_seconds()</c> truncates
    /// (<c>Duration::milliseconds(1999).num_seconds() == 1</c>), so a machine first reads
    /// <c>DEAD</c> at an age of <c>window_secs + 1</c> seconds. Every window therefore carries one
    /// free second. Window 3 is where floor and divisor first agree (interval 1s, <c>DEAD</c> at
    /// 4s, 2 losses tolerated); window 2 tolerates 1; window 1 tolerates 0; and window 0 is the
    /// only value the floor cannot hold. Window 0 is deliberately not served: it would need a
    /// ~333ms ping, tying this SDK's request rate to <c>num_seconds()</c> truncation — a server
    /// implementation artifact, not a protocol guarantee — for one nonsensical value.
    /// </para>
    /// <para>
    /// Pair with <see cref="TamgaClient.GetHeartbeatIntervalAsync(Guid, CancellationToken)"/>,
    /// which fetches the governing policy and applies this in one call.
    /// </para>
    /// </remarks>
    public static TimeSpan IntervalForWindow(TimeSpan window) =>
        window > TimeSpan.Zero
            ? AtLeastMinimum(TimeSpan.FromSeconds(window.TotalSeconds / 3.0))
            : DefaultInterval;

    private readonly TamgaClient _client;
    private readonly Guid _machineId;
    private readonly PeriodicTimer _timer;
    private readonly CancellationTokenSource _cts = new();
    private Task? _loop;
    private bool _disposed;

    /// <summary>Raised after each successful ping with the updated machine resource. A throwing handler is caught and rerouted to <see cref="Faulted"/> rather than killing the ping loop.</summary>
    public event Action<Machine>? Pinged;

    /// <summary>Raised when a ping throws, or when a <see cref="Pinged"/>/<see cref="Dead"/> handler itself throws — the loop continues on the next tick rather than terminating.</summary>
    /// <remarks>
    /// This — not <see cref="Dead"/> — is where the row-is-gone signal shows up: a
    /// <see cref="TamgaNotFoundException"/> here means <c>404 NOT_FOUND</c> from the ping, i.e. the
    /// machine really was deleted. Re-activate on that.
    /// </remarks>
    public event Action<Exception>? Faulted;

    /// <summary>
    /// ⚠ <b>No call this SDK currently makes can raise this.</b> Do not wire re-activation — or any
    /// other recovery — to it. Raised when a ping observes <see cref="HeartbeatStatus.Dead"/>,
    /// which a ping response cannot report: the ping writes <c>last_heartbeat_at = NOW()</c> and
    /// the status is derived from that same timestamp, so the answer is always <c>ALIVE</c> or
    /// <c>RESURRECTED</c>. See the type-level remarks.
    /// </summary>
    /// <remarks>
    /// Deliberately kept, and deliberately NOT <c>[Obsolete]</c>. The event is not deprecated and
    /// nothing supersedes it — it is correct API that goes live the moment a machine-read method
    /// lands, since a read <em>can</em> return <c>DEAD</c>. Marking it obsolete would file it
    /// alongside this SDK's genuinely dead members (the ones annotated "always null" and
    /// "scheduled for removal"), inviting a future maintainer to delete a member we want to keep,
    /// and — because this repo builds with <c>TreatWarningsAsErrors</c> — would break the build of
    /// any consumer who subscribes defensively. A doc warning costs nobody a build and says the
    /// same thing.
    ///
    /// If it does fire, treat it as information only: the loop continues, and that is correct
    /// behaviour, not a gap. A throwing handler is caught and rerouted to <see cref="Faulted"/>
    /// rather than killing the ping loop.
    /// </remarks>
    public event Action<Machine>? Dead;

    /// <summary>
    /// Set to an <see cref="InstallationIdentity.HeartbeatSequence"/> to ping with the heartbeat sequence; leave
    /// <see langword="null"/> for a plain ping. See <see cref="SequenceNotOk"/>.
    /// </summary>
    public HeartbeatSequence? Sequence { get; init; }

    /// <summary>
    /// Raised after a ping whose sequence status is anything other than <see cref="HeartbeatSequenceStatus.Ok"/>,
    /// including <see cref="HeartbeatSequenceStatus.Enrolled"/> on the first ping of a machine. The loop continues.
    /// </summary>
    public event Action<HeartbeatPing>? SequenceNotOk;

    /// <summary>Creates a scheduler for a single machine. Call <see cref="Start"/> to begin pinging.</summary>
    /// <param name="client">The client used to send each heartbeat ping.</param>
    /// <param name="machineId">The ID of the machine to ping.</param>
    /// <param name="interval">
    /// The ping interval; defaults to <see cref="DefaultInterval"/> when omitted, falls back to it
    /// when non-positive, and is raised to one second when positive but shorter.
    /// </param>
    /// <remarks>
    /// <para>
    /// A zero or negative <paramref name="interval"/> falls back to <see cref="DefaultInterval"/>
    /// rather than throwing — the same rule <see cref="IntervalForWindow"/> applies, and the same
    /// rule tamga-go, tamga-java and tamga-swift apply in their own scheduler constructors. It is
    /// reachable: <c>policy.heartbeat_duration</c> has no <c>CHECK</c> constraint server-side and
    /// <c>effective_heartbeat_duration_secs</c> returns <c>0</c> or a negative verbatim (only
    /// <see langword="null"/> falls back to <see cref="ServerHeartbeatWindowSeconds"/>), so a
    /// caller who sizes an interval from a policy by hand — rather than through
    /// <see cref="TamgaClient.GetHeartbeatIntervalAsync(Guid, CancellationToken)"/>, which routes
    /// through <see cref="IntervalForWindow"/> and is already guarded — can arrive here with one.
    /// Without this it reached <see cref="PeriodicTimer"/> and threw
    /// <see cref="ArgumentOutOfRangeException"/> from inside it.
    /// </para>
    /// <para>
    /// <see cref="Timeout.InfiniteTimeSpan"/> (-1ms) is the one exception and is passed through
    /// unchanged: <see cref="PeriodicTimer"/> accepts it on net8.0 as "never tick", so it already
    /// worked, and clamping it would silently repurpose a deliberate sentinel. Every other
    /// non-positive value threw before this and falls back now.
    /// </para>
    /// <para>
    /// A positive <paramref name="interval"/> shorter than one second is raised to one second. The
    /// timer would have accepted it — <see cref="PeriodicTimer"/> honours a 1ms period exactly, at
    /// ~765 ticks per second measured on net8.0 — and that is precisely why the guard cannot stop
    /// at "whatever the runtime refuses": refusing zero avoids a throw, but only a floor bounds the
    /// request rate. See <see cref="IntervalForWindow"/> for the truncation arithmetic showing the
    /// floor costs nothing a caller can reach through a policy, and which single window value
    /// (<c>0</c>) it declines to serve.
    /// </para>
    /// </remarks>
    public HeartbeatScheduler(TamgaClient client, Guid machineId, TimeSpan? interval = null)
    {
        _client = client;
        _machineId = machineId;
        _timer = new PeriodicTimer(TickPeriod(interval));
    }

    /// <summary>
    /// The period actually handed to <see cref="PeriodicTimer"/>: <see cref="Timeout.InfiniteTimeSpan"/>
    /// untouched, <see cref="DefaultInterval"/> for a non-positive <paramref name="interval"/>, and
    /// otherwise <paramref name="interval"/> raised to <see cref="MinimumInterval"/>. Every value
    /// this returns is either the sentinel or at least one second. See the constructor's remarks.
    /// </summary>
    private static TimeSpan TickPeriod(TimeSpan? interval)
    {
        var period = interval ?? DefaultInterval;
        if (period == Timeout.InfiniteTimeSpan)
        {
            return period;
        }

        return period > TimeSpan.Zero ? AtLeastMinimum(period) : DefaultInterval;
    }

    /// <summary>Starts the ping loop on a background task. Idempotent-unsafe: call once per instance.</summary>
    public void Start()
    {
        _loop = RunAsync(_cts.Token);
    }

    private async Task RunAsync(CancellationToken cancellationToken)
    {
        try
        {
            while (await _timer.WaitForNextTickAsync(cancellationToken).ConfigureAwait(false))
            {
                Machine machine;
                HeartbeatPing? ping = null;
                var answered = new StrongBox<bool>();
                try
                {
                    if (Sequence is null)
                    {
                        machine = await _client.PingHeartbeatAsync(_machineId, cancellationToken).ConfigureAwait(false);
                    }
                    else
                    {
                        ping = await _client.PingHeartbeatWithSequenceAsync(_machineId, Sequence, answered, cancellationToken).ConfigureAwait(false);
                        machine = ping.Machine;
                    }
                }
                // Nothing was sent because the identity could not be used: report it, then keep the machine alive.
                catch (InstallationIdentityException ex) when (!answered.Value && Faulted is not null)
                {
                    InvokeFaulted(ex);
                    try
                    {
                        machine = await _client.PingHeartbeatAsync(_machineId, cancellationToken).ConfigureAwait(false);
                    }
                    catch (Exception plain) when (plain is not OperationCanceledException)
                    {
                        InvokeFaulted(plain);
                        continue;
                    }
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    InvokeFaulted(ex);
                    continue;
                }

                // A throwing Pinged/Dead handler must not kill the loop — reroute to Faulted
                // instead, same as a failed ping itself.
                InvokeSafely(Pinged, machine);
                if (ping is { SequenceStatus: { } status } && status != HeartbeatSequenceStatus.Ok)
                {
                    InvokeSafely(SequenceNotOk, ping);
                }

                // Defensive only: a ping response cannot currently be DEAD. The ping writes
                // last_heartbeat_at = NOW() and the server derives the status from that same
                // timestamp, so it answers ALIVE or RESURRECTED. This branch exists because DEAD
                // is a real wire value that a machine-read route can return, and because the loop
                // must survive ANY status it is handed. Note what it does not do: it does not
                // break, return, or skip a tick. No status ends this loop — only cancellation,
                // disposal, or the caller. A genuinely deleted machine surfaces as a 404 on the
                // ping, via Faulted.
                if (machine.HeartbeatStatus == HeartbeatStatus.Dead)
                {
                    InvokeSafely(Dead, machine);
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Expected on Stop/DisposeAsync.
        }
    }

    private void InvokeSafely<T>(Action<T>? handler, T value)
    {
        try
        {
            handler?.Invoke(value);
        }
        catch (Exception ex)
        {
            InvokeFaulted(ex);
        }
    }

    private void InvokeFaulted(Exception ex)
    {
        try
        {
            Faulted?.Invoke(ex);
        }
        catch
        {
            // A throwing Faulted handler has nowhere left to report to — swallow rather than
            // crash the loop that exists specifically to keep reporting failures.
        }
    }

    /// <summary>Stops the ping loop and releases the underlying timer. Safe to call more than once.</summary>
    public async ValueTask DisposeAsync()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _cts.Cancel();
        if (_loop is not null)
        {
            try
            {
                await _loop.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // expected
            }
        }

        _timer.Dispose();
        _cts.Dispose();
    }
}

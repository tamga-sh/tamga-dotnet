using System.Globalization;
using Tamga.Sdk.Checkout;

namespace Tamga.Sdk.Offline;

/// <summary>
/// Runs the offline (air-gapped) activation flow of one (account, product) on one machine. It does no networking: it
/// builds a request for the customer to carry to the offline activation page, imports the signed bundle that comes back,
/// and verifies it again at every start against a trusted time that cannot be moved backwards by changing the system clock.
/// </summary>
/// <remarks>
/// <para>
/// The usual shape of an application: at every start call <see cref="Status"/>, then <see cref="VerifyInstalled"/> when a
/// bundle is installed, <see cref="PendingRequest"/> to show a request again when one is waiting, and
/// <see cref="CreateRequest"/> only when nothing is. Never mint a new request on every start.
/// </para>
/// <para>
/// Safe for concurrent use, in one process and across processes that share one state store: every change is a read-modify-write
/// under the backend's store lock (<see cref="IOfflineStateBackend.AcquireLock"/>). <b>The API is synchronous and can block</b>: a
/// call that changes the state waits for that lock, up to the file backend's 10 seconds, and then throws <see cref="IOException"/>;
/// the read-only calls (<see cref="Status"/>, <see cref="PendingRequest"/>, <see cref="TrustedNow()"/>) never wait for it. On a UI,
/// ASP.NET or other latency-sensitive thread run the changing calls through <c>Task.Run</c>.
/// </para>
/// <para>
/// <b>What the sealed state does and does not protect.</b> It stops third parties and casual edits. It does not stop the
/// licence holder: they hold the licence key and the fingerprint, so they can derive the state key and forge the record
/// (replay an old bundle, undo a local deactivation, lower the trusted-time mark) until the bundle's <c>exp</c>. The real
/// bounds are the server-side <c>offline_ttl</c> and <c>max_transfers_per_year</c> of the policy; a keychain- or
/// TPM-backed <see cref="IOfflineStateBackend"/> raises the bar. A vendor who needs a hard bound must set <c>offline_ttl</c>.
/// </para>
/// </remarks>
public sealed partial class OfflineActivator
{
    internal const long BundleIssuedSkewSeconds = 60;
    internal const long HighWaterPersistSeconds = 60;
    internal const long PendingIssuedSkewSeconds = 300;

    private readonly object _gate = new();
    private readonly OfflineConfig _config;
    private readonly IOfflineStateBackend _backend;
    private readonly OfflineStateSealer _sealer;
    private readonly TimeProvider _time;
    private readonly string _accountId;
    private readonly string _productId;
    private readonly string? _licenseId;
    private readonly string _licenseKey;
    private readonly string _fingerprint;
    private readonly string _scheme;
    private readonly string? _source;
    private readonly string? _pageBaseUrl;
    private readonly long _toleranceSeconds;
    private long _memoHighWater;

    // Read by the calls that take no lock, so every access is a volatile one.
    private long MemoMark => Volatile.Read(ref _memoHighWater);

    /// <summary>Validates <paramref name="config"/> and creates an activator. Nothing is read or written yet.</summary>
    /// <exception cref="OfflineConfigurationException">The configuration is not usable.</exception>
    public OfflineActivator(OfflineConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);
        _config = config;

        if (config.RollbackTolerance < OfflineConfig.MinRollbackTolerance || config.RollbackTolerance > OfflineConfig.MaxRollbackTolerance)
        {
            throw new OfflineConfigurationException($"RollbackTolerance must be {OfflineConfig.MinRollbackTolerance.TotalSeconds} to {OfflineConfig.MaxRollbackTolerance.TotalSeconds} seconds.");
        }

        if (config.AccountId == Guid.Empty || config.ProductId == Guid.Empty)
        {
            throw new OfflineConfigurationException("AccountId and ProductId are required.");
        }

        if (config.LicenseId == Guid.Empty)
        {
            throw new OfflineConfigurationException("LicenseId, when set, must not be the empty UUID.");
        }

        if (string.IsNullOrEmpty(config.LicenseKey))
        {
            throw new OfflineConfigurationException("LicenseKey is required.");
        }

        if (config.TrustedKeys is null || config.TrustedKeys.IsEmpty)
        {
            throw new OfflineConfigurationException("TrustedKeys must hold at least one ML-DSA-87 key.");
        }

        (_fingerprint, _scheme, _source) = FingerprintParts(config);
        OfflineRequestBuilder.CheckFingerprint(_fingerprint, _scheme, _source);

        _accountId = config.AccountId.ToString("D");
        _productId = config.ProductId.ToString("D");
        _licenseId = config.LicenseId?.ToString("D");
        _licenseKey = config.LicenseKey;
        _toleranceSeconds = (long)config.RollbackTolerance.TotalSeconds;
        _time = config.TimeProvider ?? TimeProvider.System;
        _pageBaseUrl = config.PageBaseUrl is null ? null : NormalizePageBaseUrl(config.PageBaseUrl);
        _backend = config.State ?? new FileOfflineStateBackend(FileOfflineStateBackend.DefaultDirectory(config.AccountId, config.ProductId));
        _sealer = new OfflineStateSealer(_licenseKey, _accountId, _productId, _fingerprint);
    }

    /// <inheritdoc/>
    public override string ToString() => string.Create(CultureInfo.InvariantCulture, $"OfflineActivator {{ AccountId = {_accountId}, ProductId = {_productId} }}");

    /// <summary>
    /// The time offline verification trusts: the later of the system clock and the highest time this machine has seen.
    /// </summary>
    /// <exception cref="ClockRollbackException">The system clock is behind the highest time seen by more than the rollback tolerance.</exception>
    /// <exception cref="StateTamperedException">The state record is damaged.</exception>
    public DateTimeOffset TrustedNow()
    {
        var (state, _) = Load();
        return DateTimeOffset.FromUnixTimeSeconds(TrustedNow(state, SystemNow()));
    }

    /// <summary>Reports where this machine is in the offline flow without verifying anything.</summary>
    /// <exception cref="StateTamperedException">The state record is damaged.</exception>
    public OfflineStatus Status()
    {
        var (state, _) = Load();
        RejectRevoked(state);
        var pending = state.LivePending(SystemNow());
        var outstanding = state.Receipts.Count > 0;
        if (state.Installed is { } installed)
        {
            return new OfflineStatus(
                OfflineStatusState.Installed,
                pending?.Kind,
                installed.Exp == 0 ? null : DateTimeOffset.FromUnixTimeSeconds(installed.Exp),
                outstanding);
        }

        var status = pending is not null
            ? OfflineStatusState.Pending
            : outstanding || state.Tombstones.Count > 0 ? OfflineStatusState.Tombstoned : OfflineStatusState.None;
        return new OfflineStatus(status, pending?.Kind, null, outstanding);
    }

    /// <summary>
    /// The activation or renewal request that is waiting for its bundle, exactly as it was created (same text, same nonce),
    /// so a restart between creating the request and importing the answer loses nothing. A request waits 30 days, the
    /// server's own freshness window.
    /// </summary>
    /// <exception cref="OfflineNoPendingRequestException">None is waiting, or the last one expired.</exception>
    public OfflineRequest PendingRequest()
    {
        var (state, _) = Load();
        return state.LivePending(SystemNow()) is { } pending
            ? Show(pending.Kind, pending.Text)
            : throw new OfflineNoPendingRequestException();
    }

    /// <summary>Drops the waiting activation or renewal request, so that the next <see cref="CreateRequest"/> makes a new one (for example after the page answered <c>OFFLINE_REQUEST_EXPIRED</c> or <c>OFFLINE_REPLAY_EXPIRED</c>, or an import failed because the bundle had already expired). Does nothing when none is waiting.</summary>
    public void DiscardPending()
    {
        lock (_gate)
        {
            // A call that finds nothing to change never takes the lock, so it never creates the state directory.
            if (Load().State.Pending is null)
            {
                return;
            }

            using var storeLock = _backend.AcquireLock();
            var (state, _) = Load();
            if (state.Pending is not null)
            {
                Save(state with { Pending = null }, resetMark: false);
            }
        }
    }

    /// <summary>
    /// Builds an activation or renewal request and records it as the pending one. Idempotent: while a request of the same
    /// kind is already pending, that same request is returned (<paramref name="machine"/> is not consulted again), so a
    /// caller that restarts does not strand the bundle the customer is about to bring back.
    /// </summary>
    /// <remarks>
    /// A renewal needs an installed bundle (<see cref="StateMissingException"/> otherwise); an activation is refused while
    /// one is installed (<see cref="OfflineAlreadyInstalledException"/>): renew or deactivate it first, so a seat is never
    /// silently stranded. Deactivation has its own call, <see cref="CreateDeactivationReceipt"/>. Outstanding deactivation
    /// receipts are never touched. An activation can start from a damaged state record (<see cref="StateTamperedException"/>):
    /// that is the recovery path. It starts from an empty record, exactly as if the file had been deleted: the trusted-time
    /// mark (also the in-process one), the revoked-bundle list and every outstanding receipt are gone (a lost receipt
    /// means the vendor frees that seat in the console). The server's <c>offline_ttl</c> and seat limits bound the
    /// rollback this allows, and it adopts the same machine instead of using a second seat. Nothing else resets a damaged record.
    /// </remarks>
    /// <exception cref="OfflineConfigurationException"><paramref name="kind"/> is <see cref="OfflineRequestKind.Deactivate"/>, or an input is not usable.</exception>
    public OfflineRequest CreateRequest(OfflineRequestKind kind, OfflineMachineInfo? machine = null)
    {
        if (kind is not (OfflineRequestKind.Activate or OfflineRequestKind.Renew))
        {
            throw new OfflineConfigurationException("CreateRequest builds activate and renew requests; use CreateDeactivationReceipt for deactivate.");
        }

        lock (_gate)
        {
            // Everything that ends without a write (a refusal, the request that already waits) is decided on a lock-free read, so
            // it never takes the lock and never creates the state directory or the lock file.
            // The raw clock on purpose: a request's time is informational (the server judges it against its own clock, A5), unlike the
            // trusted time that receipts and verification use.
            var now = SystemNow();
            var (state, _) = LoadForRequest(kind);
            if (DecideRequest(state, kind, now) is { } waiting)
            {
                return waiting;
            }

            using var storeLock = _backend.AcquireLock();
            (state, _) = LoadForRequest(kind);
            if (DecideRequest(state, kind, now) is { } raced)
            {
                return raced;
            }

            var licenseId = _licenseId;
            string? machineId = null;
            if (kind == OfflineRequestKind.Renew)
            {
                var installed = state.Installed!;
                (licenseId, machineId) = (installed.LicenseId, installed.MachineId);
            }

            var fields = Fields(kind, licenseId, machineId, machine ?? new OfflineMachineInfo(), now);
            var built = OfflineRequestBuilder.Build(fields);
            Save(state with { Pending = new PendingOfflineRequest(kind, fields.Nonce, built.Digest, built.Text, now) }, resetMark: false);
            return Show(kind, built.Text);
        }
    }

    // An activation request starts again from an empty record when the stored one is damaged (the recovery); anything else
    // reports the damage.
    private (OfflineStateRecord State, bool Found) LoadForRequest(OfflineRequestKind kind)
    {
        try
        {
            return Load();
        }
        catch (StateTamperedException) when (kind == OfflineRequestKind.Activate)
        {
            Volatile.Write(ref _memoHighWater, 0);
            return (new OfflineStateRecord(), false);
        }
    }

    // The request that already waits, or null when a new one has to be written; throws when none can be made.
    private OfflineRequest? DecideRequest(OfflineStateRecord state, OfflineRequestKind kind, long now)
    {
        if (kind == OfflineRequestKind.Activate && state.Installed is not null)
        {
            throw new OfflineAlreadyInstalledException();
        }

        if (state.LivePending(now) is { } pending && pending.Kind == kind)
        {
            return Show(kind, pending.Text);
        }

        if (kind == OfflineRequestKind.Renew && state.Installed is null)
        {
            throw new StateMissingException("A renewal needs an installed bundle.");
        }

        return null;
    }

    /// <summary>
    /// Hands this machine's seat back. With a bundle installed it first records the deactivation locally (the bundle's id
    /// joins the revoked list, the bundle is removed and the licence stops verifying) and only then returns the receipt, so
    /// a crash in between leaves the licence disabled, never the seat held. The customer carries the receipt to the offline
    /// activation page, which releases the seat.
    /// </summary>
    /// <remarks>
    /// Receipts are a list, one per deactivated bundle, because replacing an undelivered receipt would strand its seat:
    /// deactivate, activate again as another machine and deactivate again gives two receipts, both in <see cref="PendingReceipts"/>,
    /// each until its <see cref="ClearDeactivationReceipt"/>. Importing an activation or renewal bundle for a machine voids that
    /// machine's pending receipts (the device is no longer disabled), so they never reach the server. At most 16 wait at once; one more is <see cref="OfflineReceiptLimitException"/>
    /// and leaves the installed bundle alone. With nothing installed the most recent outstanding receipt is returned again,
    /// and with no receipt either it is <see cref="StateMissingException"/>. A renewal still pending is dropped, since nothing
    /// is left to renew.
    /// </remarks>
    public OfflineRequest CreateDeactivationReceipt()
    {
        lock (_gate)
        {
            var (state, _) = Load();
            if (state.Installed is null)
            {
                // Showing a receipt again writes nothing the caller depends on, so a lock that cannot be taken does not stop it.
                return ReshowLastReceipt(state);
            }

            if (state.Receipts.Count >= OfflineStateRecord.MaxReceipts)
            {
                throw new OfflineReceiptLimitException();
            }

            using var storeLock = _backend.AcquireLock();
            (state, _) = Load();
            if (state.Installed is not { } installed)
            {
                return ReshowLastReceipt(state, holdsLock: true);
            }

            if (state.Receipts.Count >= OfflineStateRecord.MaxReceipts)
            {
                throw new OfflineReceiptLimitException();
            }

            var now = ReceiptClock(state);
            var built = OfflineRequestBuilder.Build(Fields(OfflineRequestKind.Deactivate, installed.LicenseId, installed.MachineId, new OfflineMachineInfo(), now));
            var next = state.WithTombstone(installed.Jti) with
            {
                Receipts = [.. state.Receipts, new StoredOfflineReceipt(installed.Jti, built.Text, installed.LicenseId, installed.MachineId, now)],
                Installed = null,
                Pending = state.Pending is { Kind: OfflineRequestKind.Renew } ? null : state.Pending,
            };
            Save(next, resetMark: false);
            return Show(OfflineRequestKind.Deactivate, built.Text);
        }
    }

    // holdsLock: the caller already holds the store lock, which is not re-entrant (a second open of the lock file from the same
    // process waits for the first), so a path that holds it re-mints in place and never goes through RemintUnderLock.
    private OfflineRequest ReshowLastReceipt(OfflineStateRecord state, bool holdsLock = false)
    {
        if (state.Receipts.Count == 0)
        {
            throw new StateMissingException("There is no installed bundle to deactivate.");
        }

        var now = ReceiptClock(state);
        if (state.Receipts.Any(r => IsStale(r, now)))
        {
            state = holdsLock ? FreshReceipts(state, now) : RemintUnderLock(now);
        }

        return Show(OfflineRequestKind.Deactivate, state.Receipts[^1].Text);
    }

    /// <summary>
    /// Every deactivation receipt still waiting to be delivered, oldest first, exactly as created. Empty when none is. A receipt older
    /// than a week is made anew; when the store lock cannot be taken or the replacement cannot be saved, the receipts are still
    /// returned (re-made in memory) and no error is thrown: a receipt that waits for delivery must stay listable.
    /// </summary>
    public IReadOnlyList<OfflineDeactivationReceipt> PendingReceipts()
    {
        lock (_gate)
        {
            var (state, _) = Load();
            var now = ReceiptClock(state);
            if (state.Receipts.Any(r => IsStale(r, now)))
            {
                state = RemintUnderLock(now);
            }

            return [.. state.Receipts.Select(r => new OfflineDeactivationReceipt(
                Show(OfflineRequestKind.Deactivate, r.Text),
                r.Jti,
                Guid.Parse(r.LicenseId),
                Guid.Parse(r.MachineId),
                DateTimeOffset.FromUnixTimeSeconds(r.Created)))];
        }
    }

    /// <summary>Forgets the receipt of the bundle with this <paramref name="jti"/>. Call it once that receipt has reached the server (the page confirmed the seat is free). Does nothing when there is no such receipt.</summary>
    public void ClearDeactivationReceipt(string jti)
    {
        ArgumentNullException.ThrowIfNull(jti);
        lock (_gate)
        {
            if (!Load().State.Receipts.Any(r => r.Jti == jti))
            {
                return;
            }

            using var storeLock = _backend.AcquireLock();
            var (state, _) = Load();
            var kept = state.Receipts.Where(r => r.Jti != jti).ToList();
            if (kept.Count != state.Receipts.Count)
            {
                Save(state with { Receipts = kept }, resetMark: false);
            }
        }
    }

    private static bool IsStale(StoredOfflineReceipt receipt, long now) =>
        now - receipt.Created > OfflineStateRecord.ReceiptMaxAgeSeconds || receipt.Created - now > OfflineStateRecord.PendingFutureSlackSeconds;

    // The installed bundle was handed back through a receipt: a lost update must not be able to bring it back to life.
    private static void RejectRevoked(OfflineStateRecord state)
    {
        if (state.Installed is { } installed && state.HasTombstone(installed.Jti))
        {
            throw new OfflineBundleRevokedException();
        }
    }

    // The time a stored receipt is judged against: the system clock, never behind the highest time already seen. It does not throw
    // on a rolled-back clock, since a receipt that is waiting for delivery must stay listable.
    private long ReceiptClock(OfflineStateRecord state) => Math.Max(SystemNow(), Math.Max(state.HighWater, MemoMark));

    // What a listing may swallow from a backend it does not control: anything but a cancellation or a fatal runtime failure.
    private static bool IsRecoverable(Exception ex) =>
        ex is not (OperationCanceledException or OutOfMemoryException or StackOverflowException or AccessViolationException or ThreadAbortException);

    // Re-reads the record under the store lock and re-mints what is stale there. A lock that cannot be taken is not fatal for a
    // listing: the receipts are still shown, re-minted in memory (this swallows the lock failure on purpose; see PendingReceipts).
    private OfflineStateRecord RemintUnderLock(long now)
    {
        IDisposable? storeLock = null;
        try
        {
            storeLock = _backend.AcquireLock();
        }
        catch (Exception ex) when (IsRecoverable(ex))
        {
            // fall through: nothing can be persisted without the lock, and whatever kept it from being taken (a busy lock, a read-only
            // directory, a backend of the application's own) is no reason to hide receipts that wait for delivery
        }

        using (storeLock)
        {
            var (fresh, _) = Load();
            return FreshReceipts(fresh, now, persist: storeLock is not null);
        }
    }

    // A receipt shown again after a week (or dated ahead of the clock) is made anew (the server refuses a request older than 30 days, so a stale one must
    // never be handed out): fresh nonce and time, the same jti, licence and machine. The replacement is stored before it is
    // returned, but a store that fails does not hide the receipt: it is returned as made, and kept in memory so that the next call
    // does not make yet another one. Pending activate and renew requests are deliberately not made anew: a bundle for their nonce may be on its way.
    private OfflineStateRecord FreshReceipts(OfflineStateRecord state, long now, bool persist = true)
    {
        if (!state.Receipts.Any(r => IsStale(r, now)))
        {
            return state;
        }

        var renewed = state.Receipts.Select(r => IsStale(r, now) ? Reminted(r, now) : r).ToList();
        var next = state with { Receipts = renewed };
        if (!persist)
        {
            return next;
        }

        try
        {
            Save(next, resetMark: false);
        }
        catch (Exception ex) when (IsRecoverable(ex))
        {
            // Returned as made (whatever a custom backend's save threw); the next call finds it in _reminted.
        }

        return next;
    }

    private StoredOfflineReceipt Reminted(StoredOfflineReceipt stale, long now)
    {
        if (_reminted.TryGetValue(stale.Jti, out var made) && !IsStale(made, now))
        {
            return made;
        }

        made = new StoredOfflineReceipt(stale.Jti, OfflineRequestBuilder.Build(Fields(OfflineRequestKind.Deactivate, stale.LicenseId, stale.MachineId, new OfflineMachineInfo(), now)).Text, stale.LicenseId, stale.MachineId, now);
        _reminted[stale.Jti] = made;
        return made;
    }

    private static (string Value, string Scheme, string? Source) FingerprintParts(OfflineConfig config)
    {
        if ((config.Fingerprint is null) == (config.DetectedFingerprint is null))
        {
            throw new OfflineConfigurationException("Set exactly one of Fingerprint and DetectedFingerprint.");
        }

        return config.DetectedFingerprint is { } detected
            ? (detected.Value, HardwareFingerprintWire.Scheme, detected.SourceLabel)
            : (config.Fingerprint!, HardwareFingerprintWire.CustomScheme, null);
    }

    private static string NormalizePageBaseUrl(string raw)
    {
        const string Rule = "PageBaseUrl must be an http(s) URL without credentials, query or fragment.";
        if (!Uri.TryCreate(raw, UriKind.Absolute, out var uri)
            || (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp)
            || string.IsNullOrEmpty(uri.Host) || !string.IsNullOrEmpty(uri.UserInfo)
            || raw.Contains('?', StringComparison.Ordinal) || raw.Contains('#', StringComparison.Ordinal))
        {
            throw new OfflineConfigurationException(Rule);
        }

        return raw.TrimEnd('/');
    }

    private OfflineRequestFields Fields(OfflineRequestKind kind, string? licenseId, string? machineId, OfflineMachineInfo machine, long now) => new()
    {
        Kind = kind,
        AccountId = _accountId,
        ProductId = _productId,
        LicenseId = licenseId,
        MachineId = machineId,
        Fingerprint = _fingerprint,
        Scheme = _scheme,
        Source = _source,
        Machine = machine,
        Nonce = OfflineRequestBuilder.NewNonce(),
        Iat = now,
        Sdk = SdkIdentity.Value,
    };

    private OfflineRequest Show(OfflineRequestKind kind, string text) => new(
        kind,
        text,
        OfflineRequestBuilder.FileName(kind, _fingerprint),
        _pageBaseUrl is null ? null : $"{_pageBaseUrl}/{_accountId}/activate#r={text}");

    private readonly Dictionary<string, StoredOfflineReceipt> _reminted = [];

    private long SystemNow() => _time.GetUtcNow().ToUnixTimeSeconds();

    private (OfflineStateRecord State, bool Found) Load()
    {
        var blob = _backend.Load();
        return blob is null ? (new OfflineStateRecord(), false) : (_sealer.Open(blob), true);
    }

    // The mark only ever rises here, except when resetMark is set (a successful import): then the record's own mark is
    // stored as it is, even when lower.
    private void Save(OfflineStateRecord state, bool resetMark)
    {
        var next = state with
        {
            Writes = state.Writes + 1,
            HighWater = resetMark ? state.HighWater : Math.Max(state.HighWater, MemoMark),
        };
        _backend.Store(_sealer.Seal(next));
        Volatile.Write(ref _memoHighWater, resetMark ? next.HighWater : Math.Max(MemoMark, next.HighWater));
    }

    // sys is the one clock read of the public call that asks: a call never reads the clock twice, so two checks inside
    // it cannot disagree about the time.
    private long TrustedNow(OfflineStateRecord state, long sys)
    {
        var highWater = Math.Max(state.HighWater, MemoMark);
        return sys + _toleranceSeconds < highWater ? throw new ClockRollbackException(sys, highWater) : Math.Max(sys, highWater);
    }
}

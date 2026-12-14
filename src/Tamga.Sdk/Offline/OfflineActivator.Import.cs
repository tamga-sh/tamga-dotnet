using Tamga.Sdk.Checkout;

namespace Tamga.Sdk.Offline;

public sealed partial class OfflineActivator
{
    /// <summary>
    /// Installs the bundle the offline activation page produced for the pending request, and returns the verified
    /// licence and machine files. Checks, in this order: the envelope and its ML-DSA-87 signature (an active key of
    /// <see cref="OfflineConfig.TrustedKeys"/> only; every failure up to here is one opaque
    /// <see cref="OfflineBundleInvalidException"/>), the account, product and fingerprint, revoked bundles, that the bundle
    /// answers the pending request, and for a renewal that it continues the installed bundle; then the clock and the
    /// licence and machine files themselves. A successful import also removes every pending deactivation receipt for the
    /// bundle's machine, in the same locked write: that device is enabled again, so the receipt would be false.
    /// </summary>
    /// <remarks>
    /// The rollback check against the stored time mark is deliberately not applied: a fresh bundle signed by the issuer is better
    /// evidence of the time than a mark a wrong clock may have inflated, so importing a renewal is how a device recovers from
    /// <see cref="ClockRollbackException"/>. The bundle's own <c>iat</c> is the floor of the time its files are judged at, and the
    /// mark is set to <c>max(iat, system clock)</c> afterwards, which may be lower than before. A bundle issued more than 60 seconds
    /// after the system clock is <see cref="FileNotYetValidException"/>: the device clock is behind and only the user can fix that.
    /// </remarks>
    /// <exception cref="OfflineBundleInvalidException">The text is not a valid bundle of this account, or it is malformed once opened.</exception>
    /// <exception cref="FingerprintMismatchException">The bundle is for another machine.</exception>
    /// <exception cref="LicenseMismatchException">The bundle is for another licence than <see cref="OfflineConfig.LicenseId"/>.</exception>
    /// <exception cref="OfflineBundleRevokedException">The bundle was handed back through a deactivation receipt.</exception>
    /// <exception cref="OfflineNoPendingRequestException">No request is waiting (or it is older than 30 days): a bundle can only be imported once.</exception>
    /// <exception cref="OfflineNonceMismatchException">The bundle answers a different request.</exception>
    /// <exception cref="OfflineAlreadyInstalledException">An activation bundle while one is installed.</exception>
    /// <exception cref="OfflineBundleOutdatedException">A renewal that does not continue the installed bundle or is older than it.</exception>
    /// <exception cref="FileNotYetValidException">The bundle is dated after the system clock.</exception>
    /// <exception cref="StateTamperedException">The state record is damaged.</exception>
    public VerifiedOffline ImportBundle(string bundleText)
    {
        ArgumentNullException.ThrowIfNull(bundleText);
        var payload = OfflineBundleReader.Open(bundleText, _config.TrustedKeys, liveKeysOnly: true);
        CheckIdentity(payload);

        lock (_gate)
        {
            // A bundle nothing waits for (or one that was handed back) is refused on a lock-free read, so a failing import never
            // takes the lock or creates the state directory.
            CheckAnswersPending(Load().State, payload, SystemNow());

            using var storeLock = _backend.AcquireLock();
            var now = SystemNow();
            var (state, _) = Load();
            CheckAnswersPending(state, payload, now);
            var kind = payload.Kind == "renew" ? OfflineRequestKind.Renew : OfflineRequestKind.Activate;
            if (kind == OfflineRequestKind.Activate && state.Installed is not null)
            {
                throw new OfflineAlreadyInstalledException();
            }

            CheckContinuity(state, payload, kind);
            if (payload.IssuedAt > now + BundleIssuedSkewSeconds)
            {
                throw new FileNotYetValidException(payload.IssuedAt);
            }

            var trusted = Math.Max(now, payload.IssuedAt);
            var verified = VerifyFiles(payload, kind, trusted);
            Save(
                state with
                {
                    Installed = new InstalledOfflineBundle(payload.Canonical, payload.Jti, payload.LicenseId, payload.MachineId, payload.IssuedAt, payload.ExpiresAt ?? 0),
                    Pending = null,
                    // A deactivation receipt says this device disabled itself; once it holds a bundle for the machine again that is
                    // false, so the receipt must never reach the server. Receipts of other machines stay.
                    Receipts = [.. state.Receipts.Where(r => !string.Equals(r.MachineId, payload.MachineId, StringComparison.Ordinal))],
                    HighWater = trusted,
                },
                resetMark: true);
            return verified;
        }
    }

    /// <summary>
    /// Verifies the installed bundle again: call it at every start. Nothing is cached between calls of this method: each opens
    /// and authenticates the state, checks the envelope signature (any key of the set, so a rotation shipped in a later
    /// release does not brick an installed bundle), and verifies and decrypts both files at the trusted time. Keep the result
    /// instead of calling it per operation.
    /// </summary>
    /// <remarks>
    /// The clock is read once. The trusted-time mark is moved forward and persisted at most once a minute; a failed write is
    /// thrown, because carrying on without it would quietly weaken the rollback protection.
    /// </remarks>
    /// <exception cref="StateMissingException">Nothing is installed.</exception>
    /// <exception cref="StateTamperedException">The state record is damaged.</exception>
    /// <exception cref="ClockRollbackException">The system clock is behind the highest time seen by more than the tolerance. Importing a renewal recovers.</exception>
    /// <exception cref="OfflineVerificationException">The installed files no longer verify (expired, wrong key, wrong product, ...).</exception>
    /// <exception cref="IOException">The state could not be written.</exception>
    public VerifiedOffline VerifyInstalled()
    {
        lock (_gate)
        {
            return VerifyRecord(SystemNow(), retry: true);
        }
    }

    // now is the one clock read of the public call: the second pass of A34b judges the fresh record at the same instant.
    private VerifiedOffline VerifyRecord(long now, bool retry)
    {
        var (state, found) = Load();
        if (!found || state.Installed is not { } installed)
        {
            throw new StateMissingException("There is no installed offline bundle.");
        }

        RejectRevoked(state);
        var trusted = TrustedNow(state, now);
        var payload = OfflineBundleReader.Open(installed.Bundle, _config.TrustedKeys, liveKeysOnly: false);
        CheckIdentity(payload);
        if (payload.IssuedAt > trusted + BundleIssuedSkewSeconds)
        {
            throw new FileNotYetValidException(payload.IssuedAt);
        }

        var kind = payload.Kind == "renew" ? OfflineRequestKind.Renew : OfflineRequestKind.Activate;
        var verified = VerifyFiles(payload, kind, trusted);
        Volatile.Write(ref _memoHighWater, Math.Max(MemoMark, now));
        if (now >= state.HighWater + HighWaterPersistSeconds && !PersistHighWater(installed.Jti, now))
        {
            // Another activator renewed the bundle while this one was being verified: what was verified is no longer the
            // installed bundle. Once more, from the fresh record; a second change is not chased.
            return retry ? VerifyRecord(now, retry: false) : throw new IOException("The offline state changed again while the installed bundle was being verified; call again.");
        }

        return verified;
    }

    // The verification above took a while and ran without the store lock, so the record may have changed under it (a
    // deactivation in another process, say). It is never written back as it was loaded: under the lock it is read again, and only
    // its time mark is raised.
    private bool PersistHighWater(string jti, long now)
    {
        using var storeLock = _backend.AcquireLock();
        var (fresh, _) = Load();
        if (fresh.HasTombstone(jti))
        {
            throw new OfflineBundleRevokedException();
        }

        if (fresh.Installed is not { } current)
        {
            throw new StateMissingException("The installed bundle was removed while it was being verified.");
        }

        if (!string.Equals(current.Jti, jti, StringComparison.Ordinal))
        {
            return false;
        }

        if (fresh.HighWater < now)
        {
            Save(fresh with { HighWater = now }, resetMark: false);
        }

        return true;
    }

    private void CheckIdentity(OfflineBundlePayload payload)
    {
        if (!string.Equals(payload.AccountId, _accountId, StringComparison.Ordinal))
        {
            throw new OfflineBundleInvalidException("the bundle belongs to another account");
        }

        if (!string.Equals(payload.ProductId, _productId, StringComparison.Ordinal))
        {
            throw new OfflineBundleInvalidException("the bundle belongs to another product");
        }

        if (!OfflineText.ConstantTimeEquals(payload.Fingerprint, _fingerprint))
        {
            throw new FingerprintMismatchException();
        }
    }

    // A tombstone is looked at before the pending request: a bundle handed back through a deactivation receipt must say
    // REVOKED, which the pending check would otherwise always pre-empt.
    private static void CheckAnswersPending(OfflineStateRecord state, OfflineBundlePayload payload, long now)
    {
        if (state.HasTombstone(payload.Jti))
        {
            throw new OfflineBundleRevokedException();
        }

        var pending = state.LivePending(now) ?? throw new OfflineNoPendingRequestException();
        var sameKind = OfflineText.ConstantTimeEquals(OfflineRequestBuilder.KindName(pending.Kind), payload.Kind);
        var sameNonce = OfflineText.ConstantTimeEquals(pending.Nonce, payload.RequestNonce);
        var sameDigest = OfflineText.ConstantTimeEquals(pending.Digest, payload.RequestDigest);
        if (!(sameKind & sameNonce & sameDigest) || payload.IssuedAt < pending.Created - PendingIssuedSkewSeconds)
        {
            throw new OfflineNonceMismatchException();
        }
    }

    private void CheckContinuity(OfflineStateRecord state, OfflineBundlePayload payload, OfflineRequestKind kind)
    {
        if (kind == OfflineRequestKind.Renew)
        {
            if (state.Installed is not { } installed
                || installed.LicenseId != payload.LicenseId
                || installed.MachineId != payload.MachineId
                || payload.IssuedAt <= installed.Iat)
            {
                throw new OfflineBundleOutdatedException();
            }
        }

        if (_licenseId is not null && !string.Equals(_licenseId, payload.LicenseId, StringComparison.Ordinal))
        {
            throw new LicenseMismatchException("The bundle was issued for a different licence than the configured one.");
        }
    }

    // The existing pair verifier at the trusted time, then the checks that tie the signed envelope to the files it carries.
    private VerifiedOffline VerifyFiles(OfflineBundlePayload payload, OfflineRequestKind kind, long trustedNow)
    {
        var options = new LicenseVerifyOptions
        {
            ExpectedProductId = _config.ProductId,
            ExpectedPolicyIds = _config.PolicyIds,
            RequireEncrypted = true,
            TimeProvider = new FixedTimeProvider(trustedNow),
        };
        var pair = OfflineFiles.VerifyLicenseAndMachine(payload.LicenseFile, payload.MachineFile, _licenseKey, _fingerprint, _config.TrustedKeys, options);
        if (!string.Equals(pair.License.License.Id.ToString("D"), payload.LicenseId, StringComparison.Ordinal)
            || !string.Equals(pair.Machine.Machine.Id.ToString("D"), payload.MachineId, StringComparison.Ordinal)
            || pair.Machine.Claims.ExpiresAt != payload.ExpiresAt)
        {
            throw new OfflineBundleInvalidException("the bundle's files disagree with its signed envelope");
        }

        var info = new OfflineBundleInfo(
            kind,
            payload.Jti,
            payload.KeyId,
            pair.License.License.Id,
            pair.Machine.Machine.Id,
            DateTimeOffset.FromUnixTimeSeconds(payload.IssuedAt),
            payload.ExpiresAt is { } exp ? DateTimeOffset.FromUnixTimeSeconds(exp) : null);
        return new VerifiedOffline(pair.License, pair.Machine, info);
    }

    private sealed class FixedTimeProvider(long unixSeconds) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.FromUnixTimeSeconds(unixSeconds);
    }
}

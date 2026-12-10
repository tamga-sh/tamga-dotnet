namespace Tamga.Sdk;

/// <summary>
/// Base type for the client-side verdicts this SDK reaches by itself while verifying an offline
/// file, an offline proof or a signed response — as opposed to <see cref="TamgaApiException"/>,
/// which is the server's answer. <see cref="Code"/> is the stable, cross-SDK error name
/// (<c>PRODUCT_MISMATCH</c>, <c>RESPONSE_SIGNATURE_INVALID</c>, …).
/// </summary>
/// <remarks>
/// Failures that happen before the payload is trusted (signature, encryption requirement, decode,
/// shape, key compare) never carry or echo payload contents; the state errors that do
/// (<see cref="LicenseExpiredException"/>, <see cref="LicenseSuspendedException"/>,
/// <see cref="LicenseFileExpiredException"/>) fire only after the signature verified.
/// </remarks>
public abstract class OfflineVerificationException : Exception
{
    /// <summary>The stable, cross-SDK error name.</summary>
    public string Code { get; }

    /// <summary>Constructs the exception with its stable <paramref name="code"/>.</summary>
    protected OfflineVerificationException(string code, string message)
        : base(message) => Code = code;
}

/// <summary><c>PRODUCT_MISMATCH</c> — the verified file belongs to a different product than the one the app expects.</summary>
public sealed class ProductMismatchException : OfflineVerificationException
{
    /// <summary>The product the caller required.</summary>
    public Guid Expected { get; }

    /// <summary>The product the signed file carries.</summary>
    public Guid? Actual { get; }

    /// <summary>Constructs the exception.</summary>
    public ProductMismatchException(Guid expected, Guid? actual)
        : base("PRODUCT_MISMATCH", $"The verified file belongs to product {actual?.ToString() ?? "(none)"}, not the expected product {expected}.")
        => (Expected, Actual) = (expected, actual);
}

/// <summary><c>POLICY_MISMATCH</c> — the verified file's policy is not one the app accepts, or a machine file's policy differs from its license's.</summary>
public sealed class PolicyMismatchException : OfflineVerificationException
{
    /// <summary>The policy the signed file carries.</summary>
    public Guid? Actual { get; }

    /// <summary>Constructs the exception.</summary>
    public PolicyMismatchException(Guid? actual, string message)
        : base("POLICY_MISMATCH", message)
        => Actual = actual;
}

/// <summary><c>LICENSE_MISMATCH</c> — a machine file was issued for a different license than the <c>.lic</c> it is paired with.</summary>
public sealed class LicenseMismatchException : OfflineVerificationException
{
    /// <summary>Constructs the exception.</summary>
    public LicenseMismatchException(string message) : base("LICENSE_MISMATCH", message) { }
}

/// <summary><c>FINGERPRINT_MISMATCH</c> — a plain machine file was issued for a different fingerprint than the caller's.</summary>
public sealed class FingerprintMismatchException : OfflineVerificationException
{
    /// <summary>Constructs the exception.</summary>
    public FingerprintMismatchException()
        : base("FINGERPRINT_MISMATCH", "The machine file was issued for a different machine fingerprint than the one supplied.") { }
}

/// <summary>
/// <c>ENCRYPTION_REQUIRED</c> (client-side) — the caller required an encrypted file and the file's
/// <c>alg</c> is the plain <c>base64+…</c> one. Distinct from the server's own 422
/// <see cref="EncryptionRequiredException"/>, which refuses to ISSUE a plain file.
/// </summary>
public sealed class FileEncryptionRequiredException : OfflineVerificationException
{
    /// <summary>Constructs the exception.</summary>
    public FileEncryptionRequiredException(string fileKind)
        : base("ENCRYPTION_REQUIRED", $"{fileKind} is not encrypted, but encryption was required.") { }
}

/// <summary><c>EXPIRY_REQUIRED</c> — the caller required a signed <c>exp</c> and the file carries none, so it never expires.</summary>
public sealed class ExpiryRequiredException : OfflineVerificationException
{
    /// <summary>Constructs the exception.</summary>
    public ExpiryRequiredException(string fileKind)
        : base("EXPIRY_REQUIRED", $"{fileKind} carries no signed expiry (exp), but an expiry was required.") { }
}

/// <summary><c>FILE_NOT_YET_VALID</c> — the signed <c>iat</c> is in the future: the clock was rolled back, or the file is from the future.</summary>
public sealed class FileNotYetValidException : OfflineVerificationException
{
    /// <summary>The signed issued-at claim, seconds since the Unix epoch.</summary>
    public long IssuedAt { get; }

    /// <summary>Constructs the exception.</summary>
    public FileNotYetValidException(long issuedAt)
        : base("FILE_NOT_YET_VALID", $"The file was issued in the future (iat {issuedAt}); the local clock may have been rolled back.")
        => IssuedAt = issuedAt;
}

/// <summary><c>ENTITLEMENTS_MISSING</c> — the signed entitlements do not include every required code.</summary>
public sealed class EntitlementsMissingException : OfflineVerificationException
{
    /// <summary>The required codes that are absent.</summary>
    public IReadOnlyList<string> Missing { get; }

    /// <summary>Constructs the exception.</summary>
    public EntitlementsMissingException(IReadOnlyList<string> missing)
        : base("ENTITLEMENTS_MISSING", $"Required entitlements are missing: {string.Join(", ", missing)}.")
        => Missing = missing;
}

/// <summary><c>ENTITLEMENTS_UNAVAILABLE</c> — entitlements were required but the file carries no signed list (an older server). Fails closed.</summary>
public sealed class EntitlementsUnavailableException : OfflineVerificationException
{
    /// <summary>Constructs the exception.</summary>
    public EntitlementsUnavailableException()
        : base("ENTITLEMENTS_UNAVAILABLE", "Entitlements were required, but the file carries no signed entitlement list.") { }
}

/// <summary><c>RESPONSE_SIGNATURE_INVALID</c> — a signed validation response failed verification and must be discarded.</summary>
public sealed class ResponseSignatureInvalidException : OfflineVerificationException
{
    /// <summary>Constructs the exception.</summary>
    public ResponseSignatureInvalidException(string reason)
        : base("RESPONSE_SIGNATURE_INVALID", $"Response signature verification failed: {reason}.") { }
}

/// <summary><c>RESPONSE_SIGNATURE_MISSING</c> — a signed response was required and the server answered without the <c>meta.signed</c> envelope.</summary>
public sealed class ResponseSignatureMissingException : OfflineVerificationException
{
    /// <summary>Constructs the exception.</summary>
    public ResponseSignatureMissingException()
        : base("RESPONSE_SIGNATURE_MISSING", "A signed response was required, but the server answered without the meta.signed envelope.") { }
}

/// <summary><c>PROOF_TOO_OLD</c> — an offline proof is older than the caller's <c>maxAge</c>.</summary>
public sealed class ProofTooOldException : OfflineVerificationException
{
    /// <summary>Constructs the exception.</summary>
    public ProofTooOldException(long issuedAt, long maxAgeSeconds)
        : base("PROOF_TOO_OLD", $"The offline proof was issued at {issuedAt}, older than the allowed {maxAgeSeconds} s.") { }
}

/// <summary><c>PROOF_NOT_YET_VALID</c> — an offline proof's <c>iat</c> is in the future beyond the clock-skew tolerance.</summary>
public sealed class ProofNotYetValidException : OfflineVerificationException
{
    /// <summary>Constructs the exception.</summary>
    public ProofNotYetValidException(long issuedAt)
        : base("PROOF_NOT_YET_VALID", $"The offline proof was issued in the future (iat {issuedAt}); the local clock may have been rolled back.") { }
}

/// <summary>
/// <c>422 ENCRYPTION_REQUIRED</c> — the server refuses to issue a plain checkout file to a
/// license-key bearer, or for a policy with <c>encrypted = true</c>. Retry with encryption on.
/// </summary>
public sealed class EncryptionRequiredException : TamgaApiException
{
    /// <summary>Constructs from a parsed API error.</summary>
    public EncryptionRequiredException(TamgaApiError error) : base(error) { }

    internal EncryptionRequiredException(TamgaApiError error, Exception? errorBodyParseFailure) : base(error, errorBodyParseFailure) { }
}

/// <summary>
/// Thrown by <c>TamgaClient.ActivateMachineAsync</c> and its siblings when the post-create
/// validation was anything other than valid (and not <c>HEARTBEAT_NOT_STARTED</c>, which a fresh
/// machine legitimately reports). The machine that was just created has been deleted again; if
/// that delete failed, the more specific <see cref="ActivationRollbackFailedException"/> is thrown.
/// </summary>
public class ActivationRejectedException : Exception
{
    /// <summary>The validation verdict that caused the rejection.</summary>
    public Models.ValidationCode Code { get; }

    /// <summary>The validation detail text.</summary>
    public string Detail { get; }

    /// <summary>The machine that was created for this activation.</summary>
    public Guid MachineId { get; }

    /// <summary>The failure of the rollback <c>DELETE</c>, or <see langword="null"/> when the machine was deleted.</summary>
    public Exception? RollbackException { get; }

    /// <summary>Constructs the exception.</summary>
    public ActivationRejectedException(Models.ValidationCode code, string detail, Guid machineId, Exception? rollbackException = null)
        : this(BuildMessage(code, detail, machineId, rollbackException), code, detail, machineId, rollbackException)
    {
    }

    private protected ActivationRejectedException(string message, Models.ValidationCode code, string detail, Guid machineId, Exception? rollbackException)
        : base(message, rollbackException)
    {
        Code = code;
        Detail = detail;
        MachineId = machineId;
        RollbackException = rollbackException;
    }

    private static string BuildMessage(Models.ValidationCode code, string detail, Guid machineId, Exception? rollback) =>
        rollback is null
            ? $"Activation rejected: validation answered {Models.ValidationCodeConverter.ToWireString(code)} ({detail}); machine {machineId} was deleted again."
            : $"Activation rejected: validation answered {Models.ValidationCodeConverter.ToWireString(code)} ({detail}), AND deleting machine {machineId} failed ({rollback.GetType().Name}); the seat may still be held.";
}

/// <summary>
/// <c>ACTIVATION_ROLLBACK_FAILED</c> — activation was rejected AND deleting the machine it had just
/// created failed, so the seat may still be held. Carries both failures: the rejection
/// (<see cref="Rejection"/> when the verdict was a refused, unauthentic answer;
/// <see cref="ActivationRejectedException.Code"/>/<see cref="ActivationRejectedException.Detail"/> when
/// it was a validation verdict) and the delete failure
/// (<see cref="ActivationRejectedException.RollbackException"/>, also the inner exception).
/// </summary>
public sealed class ActivationRollbackFailedException : ActivationRejectedException
{
    /// <summary>The stable, cross-SDK error name.</summary>
    public const string ErrorCode = "ACTIVATION_ROLLBACK_FAILED";

    /// <summary>
    /// The refused-answer failure (<see cref="ResponseSignatureInvalidException"/> /
    /// <see cref="ResponseSignatureMissingException"/>) that caused the rollback, or
    /// <see langword="null"/> when the cause was a validation verdict.
    /// </summary>
    public Exception? Rejection { get; }

    /// <summary>Constructs the exception.</summary>
    public ActivationRollbackFailedException(
        Models.ValidationCode code,
        string detail,
        Guid machineId,
        Exception rollbackException,
        Exception? rejection = null)
        : base(
            $"{ErrorCode}: activation was rejected ({(rejection?.Message ?? Models.ValidationCodeConverter.ToWireString(code) + ": " + detail)}) AND deleting machine {machineId} failed ({rollbackException.GetType().Name}); the seat may still be held.",
            code,
            detail,
            machineId,
            rollbackException)
        => Rejection = rejection;
}

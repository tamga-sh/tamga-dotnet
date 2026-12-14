namespace Tamga.Sdk.Offline;

/// <summary>
/// A client-side offline activation verdict (never on the wire). <see cref="OfflineVerificationException.Code"/>
/// is the stable, upper-case name of the verdict, <c>OFFLINE_BUNDLE_INVALID</c> and the like; catch the
/// subclass, or switch on the code.
/// </summary>
public abstract class OfflineActivationException : OfflineVerificationException
{
    /// <summary>Creates the exception for <paramref name="code"/>.</summary>
    protected OfflineActivationException(string code, string message)
        : base(code, message)
    {
    }
}

/// <summary>
/// The text is not a valid offline bundle. One error, one fixed message, for every failure up to and
/// including the signature check (format, <c>alg</c>, encoding, size, signature, unknown key): nothing
/// about an unauthenticated file can be probed from the outcome. A bundle that is authentic but
/// malformed (for example <c>data.id</c> is not its <c>jti</c>) is the same code with a message that says what.
/// </summary>
public sealed class OfflineBundleInvalidException : OfflineActivationException
{
    internal const string FixedMessage = "The text is not a valid offline activation bundle.";

    internal OfflineBundleInvalidException()
        : base("OFFLINE_BUNDLE_INVALID", FixedMessage)
    {
    }

    internal OfflineBundleInvalidException(string detail)
        : base("OFFLINE_BUNDLE_INVALID", $"The offline activation bundle is not valid: {detail}.")
    {
    }
}

/// <summary>No usable request is waiting for a bundle (none was made, it was discarded, it expired, or a bundle was already imported for it).</summary>
public sealed class OfflineNoPendingRequestException : OfflineActivationException
{
    internal OfflineNoPendingRequestException(string message = "No offline request is waiting for a bundle.")
        : base("OFFLINE_NO_PENDING_REQUEST", message)
    {
    }
}

/// <summary>The bundle does not answer the pending request (another nonce or digest, another kind, or issued before the request).</summary>
public sealed class OfflineNonceMismatchException : OfflineActivationException
{
    internal OfflineNonceMismatchException()
        : base("OFFLINE_NONCE_MISMATCH", "The bundle does not answer the pending offline request.")
    {
    }
}

/// <summary>A renewal that is for another licence or machine than the installed bundle, or not newer than it.</summary>
public sealed class OfflineBundleOutdatedException : OfflineActivationException
{
    internal OfflineBundleOutdatedException()
        : base("OFFLINE_BUNDLE_OUTDATED", "The renewal is not for the installed licence and machine, or is not newer than the installed bundle.")
    {
    }
}

/// <summary>The bundle was deactivated on this machine; it can never be installed again.</summary>
public sealed class OfflineBundleRevokedException : OfflineActivationException
{
    internal OfflineBundleRevokedException()
        : base("OFFLINE_BUNDLE_REVOKED", "This bundle was deactivated on this machine.")
    {
    }
}

/// <summary>An activation was attempted while a bundle is installed: renew or deactivate it first, so a seat is never silently stranded.</summary>
public sealed class OfflineAlreadyInstalledException : OfflineActivationException
{
    internal OfflineAlreadyInstalledException()
        : base("OFFLINE_ALREADY_INSTALLED", "A bundle is already installed; renew it or deactivate it first.")
    {
    }
}

/// <summary>Too many undelivered deactivation receipts (16); clear one with <c>OfflineActivator.ClearDeactivationReceipt</c> first.</summary>
public sealed class OfflineReceiptLimitException : OfflineActivationException
{
    internal OfflineReceiptLimitException()
        : base("OFFLINE_RECEIPT_LIMIT", "Too many undelivered deactivation receipts are outstanding (16); clear one first.")
    {
    }
}

/// <summary>The request would exceed the 1536-byte cap (a QR code at error-correction level M holds that much).</summary>
public sealed class OfflineRequestTooLargeException : OfflineActivationException
{
    internal OfflineRequestTooLargeException(int length)
        : base("OFFLINE_REQUEST_TOO_LARGE", $"The offline request is {length} bytes; the limit is {OfflineRequestBuilder.MaxTextBytes}.")
    {
    }
}

/// <summary>The system clock is earlier than a time this machine has already seen, by more than the rollback tolerance.</summary>
public sealed class ClockRollbackException : OfflineActivationException
{
    internal ClockRollbackException(long systemNow, long highWater)
        : base("CLOCK_ROLLBACK", $"The system clock reads {systemNow}; an earlier run saw {highWater}. Import a fresh renewal bundle to recover from a clock that was set far forward.")
    {
        SystemNow = systemNow;
        HighWater = highWater;
    }

    /// <summary>The system clock, Unix seconds.</summary>
    public long SystemNow { get; }

    /// <summary>The highest time this machine has seen, Unix seconds.</summary>
    public long HighWater { get; }
}

/// <summary>The sealed state record is damaged or was altered (undecryptable, malformed, oversize, or not a regular file).</summary>
public sealed class StateTamperedException : OfflineActivationException
{
    internal StateTamperedException(string detail)
        : base("STATE_TAMPERED", $"The offline state record is damaged or was altered: {detail}.")
    {
    }
}

/// <summary>There is no offline activation on this machine (nothing installed, or no receipt to show).</summary>
public sealed class StateMissingException : OfflineActivationException
{
    internal StateMissingException(string message)
        : base("STATE_MISSING", message)
    {
    }
}

/// <summary>The offline configuration or a field of the request being built is not usable. Raised before anything is written.</summary>
/// <remarks>
/// This is the SDK-local name for a field failure; the wire code <c>OFFLINE_REQUEST_INVALID</c> belongs to the server's 400 and is
/// never raised here (a request over the 1536-byte cap is <see cref="OfflineRequestTooLargeException"/>).
/// Deliberately not an <see cref="OfflineVerificationException"/>: a caller that catches the verdicts of a licence check (expired,
/// revoked, damaged state) must not swallow a programming or deployment mistake with them.
/// </remarks>
public sealed class OfflineConfigurationException : ArgumentException
{
    internal OfflineConfigurationException(string message)
        : base(message)
    {
    }

    /// <summary>The stable, cross-SDK error name: <c>OFFLINE_CONFIG_INVALID</c>.</summary>
    public string Code => "OFFLINE_CONFIG_INVALID";
}

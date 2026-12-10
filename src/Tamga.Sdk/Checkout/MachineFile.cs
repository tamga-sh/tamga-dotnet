using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Tamga.Sdk.Crypto;
using Tamga.Sdk.Models;

namespace Tamga.Sdk.Checkout;

/// <summary>
/// The inner <c>{enc, sig, alg}</c> JSON structure carried inside a <c>.machine</c> file's PEM
/// envelope — same shape as <see cref="LicenseFileCertificate"/>.
/// </summary>
public sealed record MachineFileCertificate
{
    /// <summary>
    /// The payload. For a plain file (<c>alg</c> starting <c>base64</c>) this is one base64 blob
    /// of the payload JSON. For an encrypted file (<c>alg</c> starting <c>aes-256-gcm</c>) it is
    /// <c>"&lt;nonce_b64&gt;.&lt;ciphertext_b64&gt;"</c> — TWO separately base64-encoded halves
    /// joined by a literal <c>.</c>, where the second half already carries the 16-byte GCM tag.
    /// See <see cref="MachineFile"/>'s remarks; this differs from <see cref="LicenseFile"/>.
    /// </summary>
    [JsonPropertyName("enc")]
    public required string Enc { get; init; }

    /// <summary>The signature over <see cref="Enc"/>'s base64 string bytes, base64-encoded.</summary>
    [JsonPropertyName("sig")]
    public required string Sig { get; init; }

    /// <summary>
    /// The algorithm identifier reported by the server: exactly <c>base64+ml-dsa-87</c> or
    /// <c>aes-256-gcm+ml-dsa-87</c>. Read only to branch on encryption — the signature
    /// scheme is pinned to ML-DSA-87 whatever this says; see <see cref="MachineFile"/>'s type-level remarks.
    /// </summary>
    [JsonPropertyName("alg")]
    public required string Alg { get; init; }
}

/// <summary>
/// The <c>{"data": &lt;MachineResource&gt;, "meta": &lt;claims&gt;}</c> payload embedded in a
/// <c>.machine</c> file.
/// </summary>
public sealed record MachineFilePayload
{
    /// <summary>The machine resource embedded in the file's payload.</summary>
    [JsonPropertyName("data")]
    public required JsonApiResource<MachineAttributes> Data { get; init; }

    /// <summary>
    /// The claims that were covered by the signature (<c>iat</c>/<c>exp</c>/<c>jti</c>/<c>kid</c>).
    /// Machine files carry the same <see cref="LicenseFileClaims"/> shape as <c>.lic</c> files —
    /// the server builds both from one type. A payload without them is rejected.
    /// </summary>
    [JsonPropertyName("meta")]
    public LicenseFileClaims? Meta { get; init; }
}

/// <summary>
/// Parses, verifies, and decrypts an offline <c>.machine</c> file:
/// <code>
/// -----BEGIN MACHINE FILE-----
/// &lt;base64 of JSON: { "enc": "&lt;base64&gt;", "sig": "&lt;base64 sig&gt;", "alg": "..." }&gt;
/// -----END MACHINE FILE-----
/// </code>
/// Same inner <c>{enc, sig, alg}</c> JSON shape and the same signature as <see cref="LicenseFile"/>
/// (ML-DSA-87, 4627 bytes, over <c>enc</c>'s string bytes — but under the machine-file context
/// string <c>tamga/machine-file/v1</c>, not the licence one), and NOT the same
/// <c>enc</c> encoding for an encrypted file — see the remarks.
/// </summary>
/// <remarks>
/// <c>alg</c> is exactly <c>base64+ml-dsa-87</c> (plain) or <c>aes-256-gcm+ml-dsa-87</c>
/// (encrypted), compared as whole strings. Any other value — every file a pre-ML-DSA server
/// issued, and the old <c>+v2</c> suffix — is refused by <see cref="Parse"/> with
/// <see cref="UnsupportedAlgorithmException"/>, before any key or signature is known. There is no
/// scheme argument and no fallback: machine files are signed by the account's active ML-DSA-87 key
/// exactly like license files, whatever the license's own <c>scheme</c> says. <c>alg</c> is NOT
/// covered by the signature (the server signs <c>enc</c>'s bytes only), so it is attacker-malleable —
/// which is exactly why it is gated rather than trusted.
///
/// The public key is the account's <c>SubjectPublicKeyInfo</c> DER (2614 bytes), the same key that
/// verifies license files, offline proofs and signed validation responses.
///
/// CONTEXT AND LABEL. The caller chose this type, so the file must be a machine file: <see cref="Parse"/>
/// requires the <c>-----BEGIN MACHINE FILE-----</c> label (a licence file, or anything else, is an
/// <see cref="OfflineFileFormatException"/>) and the signature is always checked under
/// <see cref="SigningContext.MachineFile"/>. The label is outside the signed bytes, so it only gates;
/// it never picks the context. A licence file relabelled as a machine file still fails, because its
/// signature was made under the licence-file context.
///
/// ENCRYPTED PAYLOAD LAYOUT. An encrypted <c>enc</c> is
/// <c>"&lt;nonce_b64&gt;.&lt;ciphertext_b64&gt;"</c>: two separately base64-encoded halves, the
/// second already including the 16-byte GCM tag. It is NOT one blob with a nonce sliced off the
/// first 12 bytes — that is what <see cref="LicenseFile"/> uses, and the two formats are genuinely
/// different server-side (<c>FieldEncryption::encrypt</c> vs the license path's own single-blob
/// encoder). Order is fixed: verify the signature over the whole <c>enc</c> STRING first, then
/// split, then decode, then decrypt. Never decode attacker-controlled bytes before the signature
/// has been checked.
///
/// Encryption key derivation is HKDF-SHA256 (<see cref="Hkdf.DeriveMachineFileKey"/>). License
/// checkout uses HKDF too, but with a different salt and <c>info</c>
/// (<see cref="Hkdf.DeriveLicenseFileKey"/>), so the two keys never collide and are not
/// interchangeable. Decryption here requires BOTH the license key AND the target machine's
/// fingerprint. GOTCHA: <c>ttl</c> is server-validated
/// <c>&gt; 0 &amp;&amp; &lt;= 31536000</c> (365 days) — the SDK's checkout call validates this
/// client-side too, to fail fast, in addition to handling the server's <c>422 TTL_INVALID</c>.
/// </remarks>
public sealed class MachineFile
{
    private const string BeginMarker = "-----BEGIN MACHINE FILE-----";
    private const string EndMarker = "-----END MACHINE FILE-----";

    /// <summary>The separator between the two base64 halves of an encrypted <c>enc</c>.</summary>
    private const char EncryptedPartSeparator = '.';

    /// <summary>The maximum <c>ttl</c> the server accepts for machine checkout: 365 days in seconds.</summary>
    public const int MaxTtlSeconds = 31536000;

    /// <summary>The parsed, unverified <c>{enc, sig, alg}</c> certificate.</summary>
    public MachineFileCertificate Certificate { get; }

    private MachineFile(MachineFileCertificate certificate)
    {
        Certificate = certificate;
    }

    /// <summary>Parses a PEM-wrapped <c>.machine</c> file and enforces that <c>alg</c> is exactly <c>base64+ml-dsa-87</c> or <c>aes-256-gcm+ml-dsa-87</c>. Does NOT verify the signature.</summary>
    /// <exception cref="OfflineFileFormatException">The PEM envelope or inner JSON is malformed.</exception>
    /// <exception cref="UnsupportedAlgorithmException"><c>alg</c> is neither of the two ML-DSA-87 values — including every file a pre-ML-DSA server issued and every old <c>+v2</c> one.</exception>
    public static MachineFile Parse(string pem)
    {
        var inner = PemEnvelope.Strip(pem, BeginMarker, EndMarker);
        byte[] jsonBytes;
        try
        {
            jsonBytes = Convert.FromBase64String(inner);
        }
        catch (FormatException ex)
        {
            throw new OfflineFileFormatException($"Machine file body is not valid base64: {ex.Message}");
        }

        MachineFileCertificate? cert;
        try
        {
            StrictJson.Validate(jsonBytes);
            cert = JsonSerializer.Deserialize<MachineFileCertificate>(jsonBytes, TamgaJsonOptions.Default);
        }
        catch (Exception ex) when (StrictJson.IsInputFailure(ex))
        {
            throw new OfflineFileFormatException($"Machine file certificate JSON is malformed: {ex.Message}");
        }

        if (cert is null)
        {
            throw new OfflineFileFormatException("Machine file certificate JSON was null.");
        }

        // `required` only rejects an ABSENT member; an explicit JSON null still binds into these
        // non-nullable strings on net8.0 and would surface later as an untyped exception.
        if (cert.Enc is null || cert.Sig is null || cert.Alg is null)
        {
            throw new OfflineFileFormatException("Machine file certificate is missing 'enc', 'sig' or 'alg'.");
        }

        // The format gate, before any key or signature is known (audit D17). Result discarded: the
        // same parser decides plain-vs-encrypted later, from the same string.
        _ = ParseIsEncrypted(cert.Alg);

        return new MachineFile(cert);
    }

    /// <summary>Client-side validation mirroring the server's <c>422 TTL_INVALID</c> check — fails fast before a checkout request is even sent.</summary>
    public static void ValidateTtl(int ttl)
    {
        if (ttl <= 0 || ttl > MaxTtlSeconds)
        {
            throw new TtlInvalidException(new TamgaApiError
            {
                Status = 422,
                Code = "TTL_INVALID",
                Detail = $"ttl must be > 0 and <= {MaxTtlSeconds} (365 days); got {ttl}.",
            });
        }
    }

    /// <summary>
    /// Verifies the ML-DSA-87 signature, under the machine-file context string, against the account's
    /// public key (SubjectPublicKeyInfo DER, 2614 bytes). Any other key encoding answers
    /// <see langword="false"/>.
    /// </summary>
    /// <remarks>
    /// SIGNATURE ONLY. This answers "were these bytes signed by that key", which is a true
    /// statement whatever <c>alg</c> claims. It deliberately does NOT apply the <c>alg</c> gate —
    /// <see cref="Parse"/> does — and a caller who wants the whole contract enforced must go
    /// through <see cref="VerifyAndDecrypt(ReadOnlySpan{byte}, string, string)"/> rather than
    /// treating a <see langword="true"/> here as "this file is good".
    /// </remarks>
    public bool Verify(ReadOnlySpan<byte> publicKey)
    {
        if (!TryDecodeSignature(out var signature))
        {
            return false;
        }

        return MlDsa87.Verify(publicKey, SigningContext.MachineFile, Encoding.UTF8.GetBytes(Certificate.Enc), signature);
    }

    /// <summary>Base64-decodes <c>sig</c>; <see langword="false"/> (never a throw) when it is not base64, which every caller treats as a failed verification.</summary>
    private bool TryDecodeSignature(out byte[] signature)
    {
        try
        {
            signature = Convert.FromBase64String(Certificate.Sig);
            return true;
        }
        catch (FormatException)
        {
            signature = Array.Empty<byte>();
            return false;
        }
    }

    /// <summary>
    /// Full verify pipeline: verifies the ML-DSA-87 signature (fails closed), decrypts (AES-256-GCM
    /// under the HKDF-derived key — see <see cref="Hkdf"/>) or plain-decodes the <c>enc</c>
    /// payload, enforces the signed <c>exp</c> claim, and parses the embedded
    /// <c>{"data": &lt;MachineResource&gt;, "meta": &lt;claims&gt;}</c> JSON. Uses the local
    /// clock; the overload taking <c>nowUnixSeconds</c> lets a caller supply a trusted timestamp
    /// instead.
    /// </summary>
    /// <param name="publicKey">The account's ML-DSA-87 public key as SubjectPublicKeyInfo DER (2614 bytes).</param>
    /// <param name="licenseKey">The license key — HKDF input keying material for an encrypted file.</param>
    /// <param name="fingerprint">The target machine's fingerprint — HKDF <c>info</c> for an encrypted file. Decryption fails closed (AES-GCM auth failure) if this doesn't match the machine the file was issued for.</param>
    /// <exception cref="SignatureVerificationException">Signature verification failed — the file may be forged or corrupted. As its subclass <see cref="LicenseKeyMismatchException"/>: the signature verified and the encrypted payload did not open under the supplied key material.</exception>
    /// <exception cref="LicenseFileExpiredException">The signature verified but the signed <c>exp</c> claim has passed, allowing 60 seconds of clock skew.</exception>
    /// <exception cref="OfflineFileFormatException">The decrypted/decoded payload is not valid JSON in the expected shape, or carries no signed <c>meta</c> claims.</exception>
    public Machine VerifyAndDecrypt(ReadOnlySpan<byte> publicKey, string licenseKey, string fingerprint)
        => VerifyAndDecrypt(publicKey, licenseKey, fingerprint, DateTimeOffset.UtcNow.ToUnixTimeSeconds());

    /// <summary>
    /// As <see cref="VerifyAndDecrypt(ReadOnlySpan{byte}, string, string)"/>, with
    /// the current time supplied by the caller.
    /// </summary>
    /// <remarks>
    /// Two uses, mirroring <see cref="LicenseFile"/>. Tests get determinism. And an application
    /// that keeps a server-supplied timestamp — the recommended defence against a user winding the
    /// system clock back to revive an expired file — can pass that instead of trusting the local
    /// clock, which on an offline-licensing client is under the attacker's control by definition.
    /// </remarks>
    public Machine VerifyAndDecrypt(ReadOnlySpan<byte> publicKey, string licenseKey, string fingerprint, long nowUnixSeconds)
        => VerifyWithClaims(publicKey, licenseKey, fingerprint, nowUnixSeconds).Machine;

    /// <summary>
    /// As <see cref="VerifyAndDecrypt(ReadOnlySpan{byte}, string, string)"/>, also
    /// returning the signed claims. Use this for <c>jti</c> replay detection or <c>kid</c>
    /// key-rotation bookkeeping. Expiry is enforced either way — it is not opt-in.
    /// </summary>
    /// <param name="publicKey">The account's ML-DSA-87 public key as SubjectPublicKeyInfo DER (2614 bytes).</param>
    /// <param name="licenseKey">The license key — HKDF input keying material for an encrypted file.</param>
    /// <param name="fingerprint">The target machine's fingerprint — HKDF <c>info</c> for an encrypted file.</param>
    /// <param name="nowUnixSeconds">The current time, seconds since the Unix epoch, used for the <c>exp</c> check.</param>
    /// <returns>The machine carried by the file, together with the claims that were inside the signed bytes.</returns>
    public (Machine Machine, LicenseFileClaims Claims) VerifyWithClaims(
        ReadOnlySpan<byte> publicKey,
        string licenseKey,
        string fingerprint,
        long nowUnixSeconds)
    {
        var verified = VerifyCore(publicKey, licenseKey, fingerprint, new MachineVerifyOptions(), nowUnixSeconds);
        return (verified.Machine, verified.Claims);
    }

    /// <summary>
    /// Verifies the file against one public key and the application's <paramref name="options"/>,
    /// in this order: signature, encryption requirement, decode, payload shape, plain-file
    /// fingerprint compare, <c>exp</c>/<c>iat</c>, license/policy. The clock comes from
    /// <see cref="MachineVerifyOptions.TimeProvider"/>.
    /// </summary>
    public VerifiedMachineFile VerifyWithClaims(
        ReadOnlySpan<byte> publicKey,
        string licenseKey,
        string fingerprint,
        MachineVerifyOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        return VerifyCore(publicKey, licenseKey, fingerprint, options, options.NowUnixSeconds());
    }

    /// <summary>As <see cref="VerifyWithClaims(ReadOnlySpan{byte}, string, string, MachineVerifyOptions)"/>, returning only the machine.</summary>
    public Machine VerifyAndDecrypt(ReadOnlySpan<byte> publicKey, string licenseKey, string fingerprint, MachineVerifyOptions options)
        => VerifyWithClaims(publicKey, licenseKey, fingerprint, options).Machine;

    private VerifiedMachineFile VerifyCore(
        ReadOnlySpan<byte> publicKey,
        string licenseKey,
        string fingerprint,
        MachineVerifyOptions options,
        long nowUnixSeconds)
    {
        if (!Verify(publicKey))
        {
            throw new SignatureVerificationException("Machine file signature verification failed — the file may be forged or corrupted.");
        }

        // Only now is `enc` known to be authentic, so only now may any of it be decoded.
        return Finish(licenseKey, fingerprint, options, nowUnixSeconds, key: null);
    }

    /// <summary>
    /// Verifies a <c>.machine</c> file against a <see cref="SigningKeySet"/>, trying every trusted
    /// key against the signature so a file that predates a key rotation still verifies.
    /// </summary>
    /// <remarks>
    /// Identical in contract to <see cref="LicenseFile.VerifyWithKeySet(SigningKeySet, string, long)"/>,
    /// including the order of work: the signature is checked against every usable key over
    /// <c>enc</c>'s string bytes before anything is split, decoded or decrypted, and nothing is
    /// decoded at all when no key verifies. After a verified signature an AES-GCM
    /// failure is <see cref="LicenseKeyMismatchException"/>: wrong license key or wrong fingerprint,
    /// not a forgery. No <see cref="Machine"/> is ever produced from an unverified payload.
    /// </remarks>
    /// <param name="signingKeys">The trusted key set.</param>
    /// <param name="licenseKey">The license key — HKDF input keying material for an encrypted file.</param>
    /// <param name="fingerprint">The target machine's fingerprint — HKDF <c>info</c> for an encrypted file.</param>
    /// <param name="nowUnixSeconds">The current time, seconds since the Unix epoch, used for the <c>exp</c> check.</param>
    /// <returns>The machine, the signed claims, and the key that verified the signature.</returns>
    /// <exception cref="SignatureVerificationException">No key in <paramref name="signingKeys"/> verified the signature; the message lists the held <c>kid</c>s.</exception>
    /// <exception cref="LicenseKeyMismatchException">A key verified; the AES-256-GCM payload did not open under <paramref name="licenseKey"/> and <paramref name="fingerprint"/>.</exception>
    /// <exception cref="LicenseFileExpiredException">The signed <c>exp</c> claim has passed, allowing 60 seconds of clock skew.</exception>
    public (Machine Machine, LicenseFileClaims Claims, SigningKey Key) VerifyWithKeySet(
        SigningKeySet signingKeys,
        string licenseKey,
        string fingerprint,
        long nowUnixSeconds)
    {
        var verified = VerifyWithKeySetCore(signingKeys, licenseKey, fingerprint, new MachineVerifyOptions(), nowUnixSeconds);
        return (verified.Machine, verified.Claims, verified.Key!);
    }

    /// <summary>
    /// As the key-set overload above, applying the application's <paramref name="options"/> in the
    /// documented order (see <see cref="VerifyWithClaims(ReadOnlySpan{byte}, string, string, MachineVerifyOptions)"/>).
    /// </summary>
    public VerifiedMachineFile VerifyWithKeySet(
        SigningKeySet signingKeys,
        string licenseKey,
        string fingerprint,
        MachineVerifyOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        return VerifyWithKeySetCore(signingKeys, licenseKey, fingerprint, options, options.NowUnixSeconds());
    }

    private VerifiedMachineFile VerifyWithKeySetCore(
        SigningKeySet signingKeys,
        string licenseKey,
        string fingerprint,
        MachineVerifyOptions options,
        long nowUnixSeconds)
    {
        ArgumentNullException.ThrowIfNull(signingKeys);

        // Signature first, against every usable key, over `enc`'s STRING bytes — before the
        // encrypted halves are split, decoded or decrypted. (alg's grammar was gated by Parse.)
        SigningKey? verifiedKey = null;
        if (TryDecodeSignature(out var signature))
        {
            var message = Encoding.UTF8.GetBytes(Certificate.Enc);
            verifiedKey = signingKeys.FindVerifyingKey(publicKey => MlDsa87.Verify(publicKey, SigningContext.MachineFile, message, signature));
        }

        if (verifiedKey is null)
        {
            throw signingKeys.NoKeyVerified("Machine file");
        }

        // Only now is `enc` known to be authentic, so only now may any of it be decoded.
        return Finish(licenseKey, fingerprint, options, nowUnixSeconds, verifiedKey);
    }

    /// <summary>
    /// As <see cref="VerifyWithKeySet(SigningKeySet, string, string, long)"/>, using the local clock and returning just the machine.
    /// </summary>
    /// <param name="signingKeys">The trusted key set.</param>
    /// <param name="licenseKey">The license key — HKDF input keying material for an encrypted file.</param>
    /// <param name="fingerprint">The target machine's fingerprint — HKDF <c>info</c> for an encrypted file.</param>
    public Machine VerifyAndDecrypt(SigningKeySet signingKeys, string licenseKey, string fingerprint)
        => VerifyAndDecrypt(signingKeys, licenseKey, fingerprint, DateTimeOffset.UtcNow.ToUnixTimeSeconds());

    /// <summary>
    /// As <see cref="VerifyAndDecrypt(SigningKeySet, string, string)"/>, with the
    /// current time supplied by the caller.
    /// </summary>
    /// <param name="signingKeys">The trusted key set.</param>
    /// <param name="licenseKey">The license key — HKDF input keying material for an encrypted file.</param>
    /// <param name="fingerprint">The target machine's fingerprint — HKDF <c>info</c> for an encrypted file.</param>
    /// <param name="nowUnixSeconds">The current time, seconds since the Unix epoch.</param>
    public Machine VerifyAndDecrypt(SigningKeySet signingKeys, string licenseKey, string fingerprint, long nowUnixSeconds)
        => VerifyWithKeySet(signingKeys, licenseKey, fingerprint, nowUnixSeconds).Machine;

    /// <summary>
    /// Enforces the <c>alg</c> gate and returns the payload JSON bytes, decrypting when <c>alg</c>
    /// says so.
    /// </summary>
    /// <remarks>
    /// Extracted so the single-key and key-set paths share one implementation. Two copies would
    /// drift, and a drift in <see cref="ParseIsEncrypted"/>'s check is an algorithm-confusion bug.
    /// </remarks>
    private byte[] DecodePayloadJson(string licenseKey, string fingerprint)
    {
        var isEncrypted = ParseIsEncrypted(Certificate.Alg);

        return isEncrypted
            ? DecryptPayload(Certificate.Enc, licenseKey, fingerprint)
            : DecodePlainPayload(Certificate.Enc);
    }

    /// <summary>Deserializes the payload JSON and rejects a payload carrying no signed claims.</summary>
    private static MachineFilePayload ParsePayload(byte[] jsonBytes)
    {
        MachineFilePayload? payload;
        try
        {
            StrictJson.Validate(jsonBytes);
            payload = JsonSerializer.Deserialize<MachineFilePayload>(jsonBytes, TamgaJsonOptions.Default);
        }
        catch (Exception ex) when (StrictJson.IsInputFailure(ex))
        {
            throw new OfflineFileFormatException($"Machine file payload JSON is malformed: {ex.Message}");
        }

        if (payload is null)
        {
            throw new OfflineFileFormatException("Machine file payload was empty.");
        }

        // Second line behind the alg gate: a file must not reach the expiry check with nothing
        // to check.
        if (payload.Meta is null)
        {
            throw new OfflineFileFormatException(
                "Machine file payload is missing the signed 'meta' claims.");
        }

        // An explicit `"data": null` binds despite `required`; only the server's key can sign one.
        if (payload.Data is null)
        {
            throw new OfflineFileFormatException("Machine file payload is missing its 'data' resource.");
        }

        return payload;
    }

    /// <summary>
    /// Everything after the signature: encryption requirement, decode, shape, plain-file
    /// fingerprint compare, time, license/policy. Runs only on a file whose signature verified.
    /// </summary>
    private VerifiedMachineFile Finish(
        string licenseKey,
        string fingerprint,
        MachineVerifyOptions options,
        long nowUnixSeconds,
        SigningKey? key)
    {
        if (nowUnixSeconds < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(nowUnixSeconds), nowUnixSeconds, "The clock is before the Unix epoch; refusing to verify against it.");
        }

        var isEncrypted = ParseIsEncrypted(Certificate.Alg);
        if (options.RequireEncrypted && !isEncrypted)
        {
            throw new FileEncryptionRequiredException("Machine file");
        }

        var jsonBytes = DecodePayloadJson(licenseKey, fingerprint);
        var payload = ParsePayload(jsonBytes);
        var meta = payload.Meta!;
        var machine = Machine.FromResource(payload.Data);

        // Payload shape: the server signs license_id and policy_id into every machine file it has
        // issued since 2026-09-06 (tamga-api MachineResource). A file without them is malformed, never
        // a pass — an older cached file must be checked out again.
        RequireSignedId(machine.LicenseId, "license_id");
        RequireSignedId(machine.PolicyId, "policy_id");

        // An encrypted file already proved the fingerprint by opening: the AES key is derived from
        // it. A plain one never touched it, so without this a plain .machine copies to any number
        // of machines.
        if (!isEncrypted && !string.Equals(machine.Fingerprint, fingerprint, StringComparison.Ordinal))
        {
            throw new FingerprintMismatchException();
        }

        if (options.RequireExpiry && meta.ExpiresAt is null)
        {
            throw new ExpiryRequiredException("Machine file");
        }

        // The signature proves the file is authentic. It does not prove it is still valid — that
        // is this check, and skipping it is what made every checked-out machine file permanent.
        // A file checked out with no `ttl` carries no `exp` and never expires unless the caller
        // sets RequireExpiry. Tolerance is shared with the license-file path on purpose.
        if (meta.IssuedAt - LicenseFile.ClockSkewToleranceSeconds > nowUnixSeconds)
        {
            throw new FileNotYetValidException(meta.IssuedAt);
        }

        if (meta.ExpiresAt is { } exp && nowUnixSeconds - LicenseFile.ClockSkewToleranceSeconds > exp)
        {
            throw new LicenseFileExpiredException(exp, license: null, claims: meta);
        }

        if (options.ExpectedLicenseId is { } expectedLicense)
        {
            if (machine.LicenseId != expectedLicense)
            {
                throw new LicenseMismatchException("The machine file was issued for a different license than the expected one.");
            }
        }

        if (options.ExpectedPolicyIds is { } policies)
        {
            if (!policies.Contains(machine.PolicyId!.Value))
            {
                throw new PolicyMismatchException(machine.PolicyId, $"The machine file's policy {machine.PolicyId} is not one of the accepted policies.");
            }
        }

        using var document = JsonDocument.Parse(jsonBytes);
        return new VerifiedMachineFile(machine, meta, document.RootElement.Clone(), key);
    }

    private static void RequireSignedId(Guid? value, string name)
    {
        if (value is null)
        {
            throw new OfflineFileFormatException($"Machine file payload is missing the signed '{name}' attribute.");
        }
    }

    /// <summary>
    /// Returns whether the payload is encrypted from <c>alg</c>, which must be EXACTLY one of the
    /// two ML-DSA-87 values — an ordinal comparison, no prefix or suffix sniffing.
    /// </summary>
    /// <remarks>
    /// One definition with <see cref="LicenseFile"/>: the two file types share their <c>alg</c>
    /// grammar, and two copies would drift. <c>alg</c> is attacker-malleable (it is outside the
    /// signature), so it only ever chooses between plain and AES-256-GCM decoding — never a
    /// verifier.
    /// </remarks>
    private static bool ParseIsEncrypted(string alg) => alg switch
    {
        LicenseFile.PlainAlg => false,
        LicenseFile.EncryptedAlg => true,
        _ => throw new UnsupportedAlgorithmException(
            $"Unsupported machine file algorithm: '{alg}'. Expected exactly '{LicenseFile.PlainAlg}' or '{LicenseFile.EncryptedAlg}'; " +
            "a file carrying any other alg (including the '+v2' suffix) was issued by a server from before the ML-DSA-87 migration and no longer verifies."),
    };

    private static byte[] DecodePlainPayload(string enc)
    {
        try
        {
            return Convert.FromBase64String(enc);
        }
        catch (FormatException ex)
        {
            throw new OfflineFileFormatException($"Machine file 'enc' is not valid base64: {ex.Message}");
        }
    }

    /// <summary>
    /// Splits an encrypted <c>enc</c> into its two base64 halves, decodes each independently, and
    /// opens the AES-256-GCM box under the HKDF-derived key.
    /// </summary>
    /// <remarks>
    /// The halves are separately encoded, so the whole string is NOT valid base64 and decoding it
    /// as one blob throws before anything useful happens. The ciphertext half already carries the
    /// 16-byte GCM tag appended by the server's <c>seal_in_place_append_tag</c>.
    /// </remarks>
    private static byte[] DecryptPayload(string enc, string licenseKey, string fingerprint)
    {
        var separator = enc.IndexOf(EncryptedPartSeparator);
        if (separator < 0)
        {
            throw new OfflineFileFormatException(
                $"Encrypted machine file 'enc' is missing its '{EncryptedPartSeparator}' separator: expected '<nonce_b64>{EncryptedPartSeparator}<ciphertext_b64>'.");
        }

        // Standard base64 has no '.', so a second one cannot come from the server's encoder.
        if (enc.IndexOf(EncryptedPartSeparator, separator + 1) >= 0)
        {
            throw new OfflineFileFormatException(
                $"Encrypted machine file 'enc' has more than one '{EncryptedPartSeparator}' separator.");
        }

        var nonce = DecodeHalf(enc[..separator], "nonce");
        var ciphertextAndTag = DecodeHalf(enc[(separator + 1)..], "ciphertext");

        if (nonce.Length != AesGcmCipher.NonceLength)
        {
            throw new OfflineFileFormatException(
                $"Encrypted machine file nonce is {nonce.Length} bytes; expected {AesGcmCipher.NonceLength}.");
        }

        if (ciphertextAndTag.Length < AesGcmCipher.TagLength)
        {
            throw new OfflineFileFormatException(
                $"Encrypted machine file ciphertext is {ciphertextAndTag.Length} bytes; expected at least the {AesGcmCipher.TagLength}-byte GCM tag.");
        }

        var ciphertext = ciphertextAndTag.AsSpan(0, ciphertextAndTag.Length - AesGcmCipher.TagLength);
        var tag = ciphertextAndTag.AsSpan(ciphertextAndTag.Length - AesGcmCipher.TagLength);

        var key = Hkdf.DeriveMachineFileKey(licenseKey, fingerprint);

        try
        {
            return AesGcmCipher.Open(key, nonce, ciphertext, tag);
        }
        catch (AuthenticationTagMismatchException ex)
        {
            // Every caller has verified the signature before reaching here. The ciphertext is the
            // server's; the HKDF inputs — license key, fingerprint — are what can be wrong.
            throw new LicenseKeyMismatchException(
                "Machine file decryption failed authentication: the signature verified, so the payload is the server's, " +
                "and the AES-256-GCM key derived from the supplied license key and fingerprint does not open it — " +
                "the license key is wrong, or this file was issued for a different machine.",
                ex);
        }
        catch (CryptographicException ex)
        {
            throw new LicenseKeyMismatchException($"Machine file decryption failed after a verified signature: {ex.Message}", ex);
        }
    }

    private static byte[] DecodeHalf(string half, string what)
    {
        try
        {
            return Convert.FromBase64String(half);
        }
        catch (FormatException ex)
        {
            throw new OfflineFileFormatException($"Encrypted machine file {what} is not valid base64: {ex.Message}");
        }
    }
}

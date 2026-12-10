using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Tamga.Sdk.Crypto;
using Tamga.Sdk.Models;

namespace Tamga.Sdk.Checkout;

/// <summary>
/// The inner <c>{enc, sig, alg}</c> JSON structure carried inside a <c>.lic</c> file's PEM
/// envelope. Field order (<c>enc, sig, alg</c>) is guaranteed on serialize since this is a real
/// C# type, not a dictionary.
/// </summary>
public sealed record LicenseFileCertificate
{
    /// <summary>
    /// Base64-encoded license payload — either AES-256-GCM ciphertext (encrypted license) or plain
    /// JSON (unencrypted), depending on <see cref="Alg"/>.
    /// </summary>
    [JsonPropertyName("enc")]
    public required string Enc { get; init; }

    /// <summary>
    /// Base64-encoded ML-DSA-87 signature (4627 bytes, context string <c>tamga/license-file/v1</c>), computed
    /// over the ASCII/UTF-8 bytes of <see cref="Enc"/>'s base64 string itself, not the decoded
    /// payload bytes.
    /// </summary>
    [JsonPropertyName("sig")]
    public required string Sig { get; init; }

    /// <summary>Algorithm identifier — exactly <c>"base64+ml-dsa-87"</c> (plain) or <c>"aes-256-gcm+ml-dsa-87"</c> (encrypted).</summary>
    [JsonPropertyName("alg")]
    public required string Alg { get; init; }
}

/// <summary>
/// Parses, verifies, and decrypts an offline <c>.lic</c> license file:
/// <code>
/// -----BEGIN LICENSE FILE-----
/// &lt;base64 of JSON: { "enc": "&lt;base64&gt;", "sig": "&lt;base64 ML-DSA-87 sig&gt;", "alg": "..." }&gt;
/// -----END LICENSE FILE-----
/// </code>
/// </summary>
/// <remarks>
/// <c>alg</c> is exactly <c>"base64+ml-dsa-87"</c> (plain) or
/// <c>"aes-256-gcm+ml-dsa-87"</c> (encrypted); any other value — every file a pre-ML-DSA server
/// issued, and the old <c>+v2</c> suffix — is refused with
/// <see cref="UnsupportedAlgorithmException"/>. There is no per-license scheme and no fallback.
///
/// CRITICAL — the single most consequential correctness trap in this SDK: the signature covers
/// <c>enc</c>'s ASCII/UTF-8 bytes of the BASE64 STRING ITSELF, NOT the base64-decoded bytes. Get the
/// byte source wrong and every <c>.lic</c> file either fails verification (safe but broken) or,
/// worse, a bug that skips verification silently accepts forged files. See the
/// <c>// CRITICAL:</c> comment at the call site in <see cref="Verify"/>.
///
/// The public key is the account's <c>SubjectPublicKeyInfo</c> DER (2614 bytes, the
/// <c>mlDsa87PublicKey</c> attribute after base64 decoding), not the raw key, and the payload must
/// carry the signed <c>meta</c> claims (<c>iat</c>/<c>exp</c>/<c>jti</c>/<c>kid</c>, see
/// <see cref="LicenseFileClaims"/>).
///
/// CONTEXT AND LABEL. The caller chose this type, so the file must be a licence file: <see cref="Parse"/>
/// requires the <c>-----BEGIN LICENSE FILE-----</c> label (a machine file, or anything else, is an
/// <see cref="OfflineFileFormatException"/>) and the signature is always checked under
/// <see cref="SigningContext.LicenseFile"/> (<c>tamga/license-file/v1</c>). The label is outside the
/// signed bytes, so it only gates; it never picks the context. A machine file relabelled as a licence
/// file still fails, because its signature was made under the machine-file context.
///
/// GOTCHA: <c>includes</c> is always <c>[]</c> server-side — this SDK does not model an
/// "embedded relationships via checkout" feature. GOTCHA: checkout <c>id</c> is a fresh UUIDv7 per
/// call, not idempotent. GOTCHA: the <c>ttl</c>/<c>expiry</c> fields returned alongside the
/// certificate in the JSON:API checkout response are envelope metadata only — they are not signed
/// and not re-checked server-side on later validation. The expiry that actually binds is the
/// <c>exp</c> claim inside the signed payload, which this type enforces on every verify. GOTCHA:
/// the server returns <c>422 LICENSE_NOT_ENCRYPTED</c> when the license has no <c>key</c> set and
/// <c>encrypt=true</c> is requested.
/// </remarks>
public sealed class LicenseFile
{
    private const string BeginMarker = "-----BEGIN LICENSE FILE-----";
    private const string EndMarker = "-----END LICENSE FILE-----";

    /// <summary>The <c>alg</c> of a plain (unencrypted) payload.</summary>
    internal const string PlainAlg = "base64+ml-dsa-87";

    /// <summary>The <c>alg</c> of an AES-256-GCM payload.</summary>
    internal const string EncryptedAlg = "aes-256-gcm+ml-dsa-87";

    /// <summary>The parsed, unverified <c>{enc, sig, alg}</c> certificate.</summary>
    public LicenseFileCertificate Certificate { get; }

    private LicenseFile(LicenseFileCertificate certificate)
    {
        Certificate = certificate;
    }

    /// <summary>
    /// Parses a PEM-wrapped <c>.lic</c> file and enforces its format: <c>alg</c> must be exactly
    /// <c>base64+ml-dsa-87</c> or <c>aes-256-gcm+ml-dsa-87</c>. Does NOT verify the signature —
    /// call <see cref="Verify"/> or <see cref="VerifyAndDecrypt(System.ReadOnlySpan{byte}, string)"/> separately.
    /// </summary>
    /// <remarks>
    /// The format gate lives here, ahead of every verifying entry point, so a file signed by an
    /// older server is refused with one exception type before any key or signature work — not
    /// with whichever of three exceptions the first method to run happened to hit (audit D17).
    /// <c>alg</c> is outside the signature and therefore attacker-malleable, which is why it is
    /// gated rather than trusted; nothing here reads <c>enc</c>.
    /// </remarks>
    /// <exception cref="OfflineFileFormatException">The PEM envelope or inner JSON is malformed.</exception>
    /// <exception cref="UnsupportedAlgorithmException"><c>alg</c> is not one of the two ML-DSA-87 values above — including every file a pre-ML-DSA server issued and every old <c>+v2</c> one.</exception>
    public static LicenseFile Parse(string pem)
    {
        var inner = PemEnvelope.Strip(pem, BeginMarker, EndMarker);
        byte[] jsonBytes;
        try
        {
            jsonBytes = Convert.FromBase64String(inner);
        }
        catch (FormatException ex)
        {
            throw new OfflineFileFormatException($"License file body is not valid base64: {ex.Message}");
        }

        LicenseFileCertificate? cert;
        try
        {
            StrictJson.Validate(jsonBytes);
            cert = JsonSerializer.Deserialize<LicenseFileCertificate>(jsonBytes, TamgaJsonOptions.Default);
        }
        catch (Exception ex) when (StrictJson.IsInputFailure(ex))
        {
            throw new OfflineFileFormatException($"License file certificate JSON is malformed: {ex.Message}");
        }

        if (cert is null)
        {
            throw new OfflineFileFormatException("License file certificate JSON was null.");
        }

        // `required` only rejects an ABSENT member; an explicit JSON null still binds into these
        // non-nullable strings on net8.0 and would surface later as an untyped exception.
        if (cert.Enc is null || cert.Sig is null || cert.Alg is null)
        {
            throw new OfflineFileFormatException("License file certificate is missing 'enc', 'sig' or 'alg'.");
        }

        // The format gate, before any verifier exists to run. Result discarded: the same parser
        // decides plain-vs-encrypted later, from the same string.
        _ = ParseIsEncrypted(cert.Alg);

        return new LicenseFile(cert);
    }

    /// <summary>
    /// Verifies the ML-DSA-87 signature, under the licence-file context string, against the account's public key. Returns
    /// <see langword="true"/>/<see langword="false"/> rather than throwing — callers that need a
    /// fail-closed exception should use <see cref="VerifyAndDecrypt(System.ReadOnlySpan{byte}, string)"/>.
    /// </summary>
    /// <remarks>Signature only. <c>alg</c> was already enforced by <see cref="Parse"/>, so every instance this runs on is an ML-DSA-87 file. <c>publicKey</c> is the 2614-byte SubjectPublicKeyInfo DER; anything else answers <see langword="false"/>.</remarks>
    public bool Verify(ReadOnlySpan<byte> publicKey)
    {
        if (!TryDecodeSignature(out var signature))
        {
            return false;
        }

        // CRITICAL: sign/verify over `enc`'s base64 STRING bytes (UTF-8 of the string itself), NOT
        // the base64-decoded payload bytes. This is the single most consequential correctness trap
        // in this SDK — see type-level remarks above.
        var message = Encoding.UTF8.GetBytes(Certificate.Enc);
        return MlDsa87.Verify(publicKey, SigningContext.LicenseFile, message, signature);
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
    /// Full verify pipeline: verifies the ML-DSA-87 signature (fails closed), decrypts (if <c>alg</c> indicates AES-256-GCM) or plain-decodes the
    /// <c>enc</c> payload, enforces the signed <c>exp</c> claim, and parses the embedded
    /// <c>{"data": &lt;LicenseResource&gt;, "meta": &lt;claims&gt;}</c> JSON into a
    /// <see cref="License"/>. Uses the local clock; the overload taking
    /// <c>nowUnixSeconds</c> lets a caller supply a trusted timestamp instead.
    /// </summary>
    /// <param name="publicKey">The account's ML-DSA-87 public key as SubjectPublicKeyInfo DER (2614 bytes).</param>
    /// <param name="licenseKey">
    /// The license key, used to derive the AES-256-GCM key (via
    /// <see cref="Hkdf.DeriveLicenseFileKey"/>) for an encrypted file. Ignored for a plain
    /// (unencrypted) file, but still required by this method's signature for a uniform call shape
    /// across both cases.
    /// </param>
    /// <exception cref="SignatureVerificationException">Signature verification failed — the file may be forged or corrupted. As its subclass <see cref="LicenseKeyMismatchException"/>: the signature verified and the encrypted payload did not open under the supplied key material.</exception>
    /// <exception cref="UnsupportedAlgorithmException">Cannot occur on a parsed instance — <see cref="Parse"/> refuses any <c>alg</c> that is not one of the two ML-DSA-87 values; listed so a caller catching it around Parse sees the same type here.</exception>
    /// <exception cref="LicenseFileExpiredException">The signature verified but the signed <c>exp</c> claim has passed, allowing 60 seconds of clock skew.</exception>
    /// <exception cref="OfflineFileFormatException">The decrypted/decoded payload is not valid JSON in the expected shape, or carries no signed <c>meta</c> claims.</exception>
    public License VerifyAndDecrypt(ReadOnlySpan<byte> publicKey, string licenseKey)
        => VerifyAndDecrypt(publicKey, licenseKey, DateTimeOffset.UtcNow.ToUnixTimeSeconds());

    /// <summary>
    /// As <see cref="VerifyAndDecrypt(ReadOnlySpan{byte}, string)"/>, with the current time
    /// supplied by the caller.
    /// </summary>
    /// <remarks>
    /// Two uses. Tests get determinism. And an application that keeps a server-supplied timestamp —
    /// the recommended defence against a user winding the system clock back to revive an expired
    /// file — can pass that instead of trusting the local clock.
    /// </remarks>
    public License VerifyAndDecrypt(ReadOnlySpan<byte> publicKey, string licenseKey, long nowUnixSeconds)
        => VerifyWithClaims(publicKey, licenseKey, nowUnixSeconds).License;

    /// <summary>
    /// As <see cref="VerifyAndDecrypt(ReadOnlySpan{byte}, string)"/>, also returning the signed
    /// claims. Use this for <c>jti</c> replay detection or <c>kid</c> key-rotation bookkeeping.
    /// Expiry is enforced either way — it is not opt-in.
    /// </summary>
    /// <param name="publicKey">The account's ML-DSA-87 public key as SubjectPublicKeyInfo DER (2614 bytes).</param>
    /// <param name="licenseKey">The license key, used to derive the AES-256-GCM key for an encrypted file.</param>
    /// <param name="nowUnixSeconds">The current time, seconds since the Unix epoch, used for the <c>exp</c> check.</param>
    /// <returns>The license carried by the file, together with the claims that were inside the signed bytes.</returns>
    /// <exception cref="SignatureVerificationException">Signature verification failed — the file may be forged or corrupted. As its subclass <see cref="LicenseKeyMismatchException"/>: the signature verified and the encrypted payload did not open under the supplied key material.</exception>
    /// <exception cref="UnsupportedAlgorithmException">Cannot occur on a parsed instance — <see cref="Parse"/> refuses any <c>alg</c> that is not one of the two ML-DSA-87 values; listed so a caller catching it around Parse sees the same type here.</exception>
    /// <exception cref="LicenseFileExpiredException">The signed <c>exp</c> claim has passed, allowing 60 seconds of clock skew.</exception>
    /// <exception cref="OfflineFileFormatException">The payload is malformed or carries no signed <c>meta</c> claims.</exception>
    public (License License, LicenseFileClaims Claims) VerifyWithClaims(
        ReadOnlySpan<byte> publicKey,
        string licenseKey,
        long nowUnixSeconds)
    {
        var verified = VerifyCore(publicKey, licenseKey, new LicenseVerifyOptions(), nowUnixSeconds);
        return (verified.License, verified.Claims);
    }

    /// <summary>
    /// Verifies the file against one public key and the application's <paramref name="options"/>,
    /// in this order: signature, encryption requirement, decrypt/decode, payload shape, plain-file
    /// key compare, <c>exp</c>/<c>iat</c>, product/policy, license state, entitlements. Failures in
    /// the first five never expose payload contents.
    /// </summary>
    /// <param name="publicKey">The account's ML-DSA-87 public key as SubjectPublicKeyInfo DER (2614 bytes).</param>
    /// <param name="licenseKey">The license key: derives the AES key for an encrypted file and, for a plain file that carries a key, must equal it.</param>
    /// <param name="options">What to require; the clock comes from <see cref="LicenseVerifyOptions.TimeProvider"/>.</param>
    /// <returns>The license, claims and raw verified payload.</returns>
    public VerifiedLicenseFile VerifyWithClaims(ReadOnlySpan<byte> publicKey, string licenseKey, LicenseVerifyOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        return VerifyCore(publicKey, licenseKey, options, options.NowUnixSeconds());
    }

    /// <summary>As <see cref="VerifyWithClaims(ReadOnlySpan{byte}, string, LicenseVerifyOptions)"/>, returning only the license.</summary>
    public License VerifyAndDecrypt(ReadOnlySpan<byte> publicKey, string licenseKey, LicenseVerifyOptions options)
        => VerifyWithClaims(publicKey, licenseKey, options).License;

    private VerifiedLicenseFile VerifyCore(ReadOnlySpan<byte> publicKey, string licenseKey, LicenseVerifyOptions options, long nowUnixSeconds)
    {
        if (!Verify(publicKey))
        {
            throw new SignatureVerificationException("License file signature verification failed — the file may be forged or corrupted.");
        }

        return Finish(licenseKey, options, nowUnixSeconds, key: null);
    }

    /// <summary>
    /// Verifies a <c>.lic</c> file against a <see cref="SigningKeySet"/>, trying every trusted key
    /// against the signature so a file that predates a key rotation still verifies, and returns
    /// the license, its signed claims and the key that verified it.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The outcomes, and what each asks of the caller:
    /// </para>
    /// <list type="bullet">
    /// <item><description>
    /// a held key verifies the signature → the license, its claims and that key are returned;
    /// </description></item>
    /// <item><description>
    /// no key verifies → <see cref="SignatureVerificationException"/>, whose message lists the
    /// <c>kid</c>s the set holds. Refuse the file. If the set may be stale (a rotation the
    /// application has not shipped yet), that is the next thing to check — but the SDK never reads
    /// the unverified payload to guess which key it claims;
    /// </description></item>
    /// <item><description>
    /// a key verifies but the encrypted payload will not open →
    /// <see cref="LicenseKeyMismatchException"/>. The file is authentic; the license key is wrong.
    /// </description></item>
    /// </list>
    /// <para>
    /// <b>Order of work.</b> The signature is checked first — against every usable key in
    /// <paramref name="signingKeys"/>, over <c>enc</c>'s base64 string — and nothing in <c>enc</c>
    /// is decoded until one key has verified it, exactly like the single-key overload. When no key
    /// verifies, nothing in <c>enc</c> is decoded, decrypted or parsed at all — not even to read a
    /// <c>kid</c> for the error message.
    /// </para>
    /// </remarks>
    /// <param name="signingKeys">The trusted key set — from <c>TamgaClient.GetSigningKeySetAsync</c> or <see cref="SigningKeySet.FromPublicKeys(string[])"/>.</param>
    /// <param name="licenseKey">The license key, used to derive the AES-256-GCM key for an encrypted file.</param>
    /// <param name="nowUnixSeconds">The current time, seconds since the Unix epoch, used for the <c>exp</c> check.</param>
    /// <returns>The license, the signed claims, and the key that verified the signature.</returns>
    /// <exception cref="SignatureVerificationException">No key in <paramref name="signingKeys"/> verified the signature; the message lists the held <c>kid</c>s.</exception>
    /// <exception cref="LicenseKeyMismatchException">A key verified; the AES-256-GCM payload did not open under <paramref name="licenseKey"/>.</exception>
    /// <exception cref="LicenseFileExpiredException">The signed <c>exp</c> claim has passed, allowing 60 seconds of clock skew.</exception>
    /// <exception cref="OfflineFileFormatException">The (verified) payload is malformed or carries no signed <c>meta</c> claims.</exception>
    public (License License, LicenseFileClaims Claims, SigningKey Key) VerifyWithKeySet(
        SigningKeySet signingKeys,
        string licenseKey,
        long nowUnixSeconds)
    {
        var verified = VerifyWithKeySetCore(signingKeys, licenseKey, new LicenseVerifyOptions(), nowUnixSeconds);
        return (verified.License, verified.Claims, verified.Key!);
    }

    /// <summary>
    /// As the key-set overload above, applying the application's <paramref name="options"/> in the
    /// documented order (see <see cref="VerifyWithClaims(ReadOnlySpan{byte}, string, LicenseVerifyOptions)"/>).
    /// </summary>
    public VerifiedLicenseFile VerifyWithKeySet(SigningKeySet signingKeys, string licenseKey, LicenseVerifyOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        return VerifyWithKeySetCore(signingKeys, licenseKey, options, options.NowUnixSeconds());
    }

    /// <summary>As <see cref="VerifyWithKeySet(SigningKeySet, string, LicenseVerifyOptions)"/>, returning only the license.</summary>
    public License VerifyAndDecrypt(SigningKeySet signingKeys, string licenseKey, LicenseVerifyOptions options)
        => VerifyWithKeySet(signingKeys, licenseKey, options).License;

    private VerifiedLicenseFile VerifyWithKeySetCore(SigningKeySet signingKeys, string licenseKey, LicenseVerifyOptions options, long nowUnixSeconds)
    {
        ArgumentNullException.ThrowIfNull(signingKeys);

        // Signature first, against every usable key, over `enc`'s base64 STRING bytes — before a
        // single byte of `enc` is decoded. Nothing attacker-controlled is parsed until one held
        // key has vouched for it. (alg was gated by Parse.)
        SigningKey? verifiedKey = null;
        if (TryDecodeSignature(out var signature))
        {
            var message = Encoding.UTF8.GetBytes(Certificate.Enc);
            verifiedKey = signingKeys.FindVerifyingKey(publicKey => MlDsa87.Verify(publicKey, SigningContext.LicenseFile, message, signature));
        }

        if (verifiedKey is null)
        {
            throw signingKeys.NoKeyVerified("License file");
        }

        // Only now is `enc` known to be authentic. From here an AES-GCM failure cannot be a
        // forgery — the signature just proved the ciphertext is the server's — so DecryptPayload
        // reports it as LicenseKeyMismatchException.
        return Finish(licenseKey, options, nowUnixSeconds, verifiedKey);
    }

    /// <summary>
    /// As <see cref="VerifyWithKeySet(SigningKeySet, string, long)"/>, using the local clock and returning just the license.
    /// </summary>
    /// <param name="signingKeys">The trusted key set.</param>
    /// <param name="licenseKey">The license key, used to derive the AES-256-GCM key for an encrypted file.</param>
    public License VerifyAndDecrypt(SigningKeySet signingKeys, string licenseKey)
        => VerifyAndDecrypt(signingKeys, licenseKey, DateTimeOffset.UtcNow.ToUnixTimeSeconds());

    /// <summary>
    /// As <see cref="VerifyAndDecrypt(SigningKeySet, string)"/>, with the current time supplied by
    /// the caller — see <see cref="VerifyAndDecrypt(ReadOnlySpan{byte}, string, long)"/> for why
    /// that matters.
    /// </summary>
    /// <param name="signingKeys">The trusted key set.</param>
    /// <param name="licenseKey">The license key, used to derive the AES-256-GCM key for an encrypted file.</param>
    /// <param name="nowUnixSeconds">The current time, seconds since the Unix epoch.</param>
    public License VerifyAndDecrypt(SigningKeySet signingKeys, string licenseKey, long nowUnixSeconds)
        => VerifyWithKeySet(signingKeys, licenseKey, nowUnixSeconds).License;

    /// <summary>
    /// Decodes <c>enc</c> to the payload JSON bytes: base64-decode, then decrypt or pass through
    /// by <c>alg</c>.
    /// </summary>
    /// <remarks>
    /// One implementation for the single-key and key-set paths. The <c>alg</c> parser it calls is
    /// the same one <see cref="Parse"/> ran, so the gate cannot drift between construction and use.
    /// </remarks>
    private byte[] DecodePayloadJson(string licenseKey)
    {
        var isEncrypted = ParseIsEncrypted(Certificate.Alg);

        byte[] payloadBytes;
        try
        {
            payloadBytes = Convert.FromBase64String(Certificate.Enc);
        }
        catch (FormatException ex)
        {
            throw new OfflineFileFormatException($"License file 'enc' is not valid base64: {ex.Message}");
        }

        return isEncrypted ? DecryptPayload(payloadBytes, licenseKey) : payloadBytes;
    }

    /// <summary>
    /// Returns whether the payload is encrypted from <c>alg</c>, which must be EXACTLY one of the
    /// two ML-DSA-87 values — an ordinal comparison, no prefix or suffix sniffing.
    /// </summary>
    /// <remarks>
    /// <c>alg</c> is not covered by the signature (the server signs <c>enc</c>'s bytes only), so it
    /// is attacker-malleable and is gated rather than trusted. It is read only to branch on
    /// encryption; the signature scheme itself is pinned to ML-DSA-87 regardless of what it says, so a
    /// different <c>alg</c> can never select a different verifier. Note also that the FIPS 204 context
    /// string does not cover <c>alg</c> either: it is fixed by the caller's choice of file kind.
    /// </remarks>
    private static bool ParseIsEncrypted(string alg) => alg switch
    {
        PlainAlg => false,
        EncryptedAlg => true,
        _ => throw new UnsupportedAlgorithmException(
            $"Unsupported license file algorithm: '{alg}'. Expected exactly '{PlainAlg}' or '{EncryptedAlg}'; " +
            "a file carrying any other alg (including the '+v2' suffix) was issued by a server from before the ML-DSA-87 migration and no longer verifies."),
    };

    /// <summary>Deserializes the payload JSON and rejects a payload carrying no signed claims.</summary>
    private static LicenseFilePayload ParsePayload(byte[] jsonBytes)
    {
        LicenseFilePayload? payload;
        try
        {
            StrictJson.Validate(jsonBytes);
            payload = JsonSerializer.Deserialize<LicenseFilePayload>(jsonBytes, TamgaJsonOptions.Default);
        }
        catch (Exception ex) when (StrictJson.IsInputFailure(ex))
        {
            throw new OfflineFileFormatException($"License file payload JSON is malformed: {ex.Message}");
        }

        if (payload is null)
        {
            throw new OfflineFileFormatException("License file payload was empty.");
        }

        // Second line behind the alg gate: a file must not reach the expiry check with nothing
        // to check.
        if (payload.Meta is null)
        {
            throw new OfflineFileFormatException(
                "License file payload is missing the signed 'meta' claims.");
        }

        // An explicit `"data": null` binds despite `required`; only the server's key can sign one.
        if (payload.Data is null)
        {
            throw new OfflineFileFormatException("License file payload is missing its 'data' resource.");
        }

        // The server signs both ids into every checkout payload; a verified file without them is
        // malformed, and accepting one would silently disable the product/policy checks.
        if (payload.Data.Attributes is not { PolicyId: not null, ProductId: not null })
        {
            throw new OfflineFileFormatException("License file payload is missing the signed 'policy_id' or 'product_id' attribute.");
        }

        return payload;
    }

    /// <summary>
    /// Everything after the signature: encryption requirement, decode, shape, key compare,
    /// product/policy, exp/iat, license state, entitlements — in that order. Runs only on a file whose
    /// signature has verified.
    /// </summary>
    private VerifiedLicenseFile Finish(string licenseKey, LicenseVerifyOptions options, long nowUnixSeconds, SigningKey? key)
    {
        if (nowUnixSeconds < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(nowUnixSeconds), nowUnixSeconds, "The clock is before the Unix epoch; refusing to verify against it.");
        }

        var isEncrypted = ParseIsEncrypted(Certificate.Alg);
        if (options.RequireEncrypted && !isEncrypted)
        {
            throw new FileEncryptionRequiredException("License file");
        }

        var jsonBytes = DecodePayloadJson(licenseKey);
        var payload = ParsePayload(jsonBytes);
        var meta = payload.Meta!;

        // A plain file never touched the license key, so nothing yet ties it to the caller's key.
        // An encrypted file already did: a wrong key failed AES-GCM above.
        if (!isEncrypted && payload.Data.Attributes!.Key is { } fileKey && !KeysEqual(fileKey, licenseKey))
        {
            throw new LicenseKeyMismatchException("The license file was issued for a different license key than the one supplied.");
        }

        // Product / policy come BEFORE every time and state check: an expired or suspended file of
        // another product must say PRODUCT_MISMATCH, so the errors that carry the verified license
        // (below) can only reach a grace-period handler for a license that passed this step.
        var license = License.FromResource(payload.Data);
        if (options.ExpectedProductId is { } expectedProduct && license.ProductId != expectedProduct)
        {
            throw new ProductMismatchException(expectedProduct, license.ProductId);
        }

        if (options.ExpectedPolicyIds is { } policies && (license.PolicyId is not { } policy || !policies.Contains(policy)))
        {
            throw new PolicyMismatchException(license.PolicyId, $"The verified license's policy {license.PolicyId} is not one of the accepted policies.");
        }

        if (options.RequireExpiry && meta.ExpiresAt is null)
        {
            throw new ExpiryRequiredException("License file");
        }

        // The signature proves the file is authentic. It does not prove it is still valid — that
        // is this check, and skipping it is what made v1 files permanent.
        if (meta.IssuedAt - ClockSkewToleranceSeconds > nowUnixSeconds)
        {
            throw new FileNotYetValidException(meta.IssuedAt);
        }

        if (meta.ExpiresAt is { } exp && nowUnixSeconds - ClockSkewToleranceSeconds > exp)
        {
            throw new LicenseFileExpiredException(exp, license, meta);
        }

        if (options.EnforceLicenseState)
        {
            if (license.Suspended)
            {
                throw new LicenseSuspendedException(license, meta);
            }

            if (license.Expiry is { } expiry && expiry.ToUnixTimeSeconds() + ClockSkewToleranceSeconds < nowUnixSeconds)
            {
                throw new LicenseExpiredException(license, meta);
            }
        }

        EnforceEntitlements(license, options.RequiredEntitlements);

        using var document = JsonDocument.Parse(jsonBytes);
        return new VerifiedLicenseFile(license, meta, document.RootElement.Clone(), key);
    }

    private static void EnforceEntitlements(License license, IReadOnlyCollection<string>? required)
    {
        if (required is null || required.Count == 0)
        {
            return;
        }

        if (license.Entitlements is not { } held)
        {
            throw new EntitlementsUnavailableException();
        }

        var missing = required.Where(code => !held.Contains(code, StringComparer.Ordinal)).Distinct(StringComparer.Ordinal).ToList();
        if (missing.Count > 0)
        {
            throw new EntitlementsMissingException(missing);
        }
    }

    private static bool KeysEqual(string a, string b) =>
        System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(a), Encoding.UTF8.GetBytes(b));

    /// <summary>
    /// How much clock skew is tolerated when checking <c>exp</c>, for BOTH offline file formats.
    /// </summary>
    /// <remarks>
    /// Deliberately small. The client's clock is under the attacker's control, so a generous
    /// allowance is just a free extension on every expired file; this covers ordinary NTP drift
    /// and nothing more.
    ///
    /// <see cref="MachineFile"/> reads this same constant rather than declaring its own. Two
    /// copies would drift, and the drift would be invisible: one of the two file types would
    /// silently start honouring a different grace period than the other.
    /// </remarks>
    internal const long ClockSkewToleranceSeconds = 60;

    private static byte[] DecryptPayload(byte[] payloadBytes, string licenseKey)
    {
        var minLength = AesGcmCipher.NonceLength + AesGcmCipher.TagLength;
        if (payloadBytes.Length < minLength)
        {
            throw new OfflineFileFormatException($"Encrypted license file payload too short: expected at least {minLength} bytes, got {payloadBytes.Length}.");
        }

        var nonce = payloadBytes.AsSpan(0, AesGcmCipher.NonceLength);
        var tag = payloadBytes.AsSpan(payloadBytes.Length - AesGcmCipher.TagLength, AesGcmCipher.TagLength);
        var ciphertext = payloadBytes.AsSpan(AesGcmCipher.NonceLength, payloadBytes.Length - AesGcmCipher.NonceLength - AesGcmCipher.TagLength);

        var key = Hkdf.DeriveLicenseFileKey(licenseKey);

        try
        {
            return AesGcmCipher.Open(key, nonce, ciphertext, tag);
        }
        catch (AuthenticationTagMismatchException ex)
        {
            // Every caller has verified the signature before reaching here, so the ciphertext is the
            // server's and the only thing that can be wrong is the key derived from the license key.
            throw new LicenseKeyMismatchException(
                "License file decryption failed authentication: the signature verified, so the payload is the server's, " +
                "and the AES-256-GCM key derived from the supplied license key does not open it — the license key is wrong for this file.",
                ex);
        }
        catch (CryptographicException ex)
        {
            throw new LicenseKeyMismatchException($"License file decryption failed after a verified signature: {ex.Message}", ex);
        }
    }
}

/// <summary>Shared PEM-envelope stripping for <see cref="LicenseFile"/> and <see cref="MachineFile"/>.</summary>
internal static class PemEnvelope
{
    public static string Strip(string pem, string beginMarker, string endMarker)
    {
        var trimmed = pem.Trim();
        if (!trimmed.StartsWith(beginMarker, StringComparison.Ordinal))
        {
            throw new OfflineFileFormatException($"Missing '{beginMarker}' marker.");
        }

        if (!trimmed.EndsWith(endMarker, StringComparison.Ordinal))
        {
            throw new OfflineFileFormatException($"Missing '{endMarker}' marker.");
        }

        // SECURITY: StartsWith/EndsWith only guarantee the trimmed string is at least as long as
        // each marker individually — a short, attacker-crafted string can satisfy both
        // independently while being shorter than beginMarker.Length + endMarker.Length (the two
        // markers "overlap"). Without this guard the slice below computes a negative length and
        // throws an untyped ArgumentOutOfRangeException instead of the documented
        // OfflineFileFormatException, breaking callers that only catch the latter for untrusted
        // .lic/.machine input. Found in security review.
        if (trimmed.Length < beginMarker.Length + endMarker.Length)
        {
            throw new OfflineFileFormatException($"Body between '{beginMarker}' and '{endMarker}' is malformed or too short.");
        }

        var body = trimmed[beginMarker.Length..^endMarker.Length];
        var builder = new StringBuilder(body.Length);
        foreach (var c in body)
        {
            if (!char.IsWhiteSpace(c))
            {
                builder.Append(c);
            }
        }

        return builder.ToString();
    }
}

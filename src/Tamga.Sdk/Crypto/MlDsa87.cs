using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace Tamga.Sdk.Crypto;

/// <summary>
/// The five formats one account key signs. Each is verified under its own FIPS 204 context string
/// (<see cref="MlDsa87.ContextString"/>), so a signature made for one format never verifies as
/// another, even over identical bytes.
/// </summary>
/// <remarks>
/// An enum rather than a free-form string on purpose: a caller cannot pass an empty or mistyped
/// context, and the context is always chosen by what the caller set out to verify (the method
/// that was called, a certificate's own <c>BEGIN</c> label), never by a value inside the signed
/// payload.
/// </remarks>
public enum SigningContext
{
    /// <summary>A licence file (<c>-----BEGIN LICENSE FILE-----</c>): <c>tamga/license-file/v1</c>.</summary>
    LicenseFile,

    /// <summary>A machine file (<c>-----BEGIN MACHINE FILE-----</c>): <c>tamga/machine-file/v1</c>.</summary>
    MachineFile,

    /// <summary>A <c>v3.</c> offline proof: <c>tamga/offline-proof/v3</c>.</summary>
    OfflineProof,

    /// <summary>A signed validation response (<c>meta.signed</c> envelope): <c>tamga/validation-response/v1</c>.</summary>
    ValidationResponse,

    /// <summary>An offline activation bundle (<c>-----BEGIN TAMGA OFFLINE BUNDLE-----</c>): <c>tamga/offline-bundle/v1</c>.</summary>
    OfflineBundle,
}

/// <summary>
/// ML-DSA-87 (FIPS 204, security category 5, pure mode) — the only asymmetric signature Tamga
/// produces or accepts. Verification is BouncyCastle's (<c>BouncyCastle.Cryptography</c>), the
/// same code path on every target framework and operating system.
/// </summary>
/// <remarks>
/// <para>
/// <b>Wire encodings</b> (the server contract, "Cryptography policy"): the public key is a
/// <c>SubjectPublicKeyInfo</c> DER of exactly <see cref="SpkiLength"/> bytes — the fixed 22-byte
/// prefix <c>30820a32300b060960864801650304031303820a2100</c> (OID 2.16.840.1.101.3.4.3.19,
/// <c>id-ml-dsa-87</c>) followed by the <see cref="PublicKeyLength"/>-byte raw key — and a
/// signature is the raw FIPS 204 encoding of exactly <see cref="SignatureLength"/> bytes.
/// </para>
/// <para>
/// <b>Context strings are mandatory.</b> Every Tamga signature is made with the FIPS 204 context
/// string of its format (<see cref="SigningContext"/>) and is verified with the same one. An empty
/// context, or another format's string, fails: that is the domain separation that stops a machine
/// file signature from passing as a licence file, an offline proof or a validation response.
/// </para>
/// <para>
/// <b>Why BouncyCastle and not <c>System.Security.Cryptography.MLDsa</c>.</b> The BCL type exists
/// only on .NET 10, is marked experimental there, and is not supported on macOS at all, so it
/// cannot be this SDK's only path. One implementation for every TFM and OS keeps the verification
/// result identical everywhere.
/// </para>
/// </remarks>
public static class MlDsa87
{
    /// <summary>The length of an ML-DSA-87 <c>SubjectPublicKeyInfo</c> DER, in bytes.</summary>
    public const int SpkiLength = 2614;

    /// <summary>The length of a raw ML-DSA-87 public key, in bytes (the SPKI without its prefix).</summary>
    public const int PublicKeyLength = 2592;

    /// <summary>The length of an ML-DSA-87 signature, in bytes.</summary>
    public const int SignatureLength = 4627;

    /// <summary>The number of leading SHA-384 bytes that make up a <c>kid</c> — eight, so sixteen hex characters.</summary>
    public const int KeyIdByteLength = 8;

    /// <summary>The context string of a licence file.</summary>
    public const string LicenseFileContext = "tamga/license-file/v1";

    /// <summary>The context string of a machine file.</summary>
    public const string MachineFileContext = "tamga/machine-file/v1";

    /// <summary>The context string of a <c>v3.</c> offline proof.</summary>
    public const string OfflineProofContext = "tamga/offline-proof/v3";

    /// <summary>The context string of a signed validation response.</summary>
    public const string ValidationResponseContext = "tamga/validation-response/v1";

    /// <summary>The context string of an offline activation bundle.</summary>
    public const string OfflineBundleContext = "tamga/offline-bundle/v1";

    private static readonly byte[] SpkiPrefix = Convert.FromHexString("30820a32300b060960864801650304031303820a2100");

    /// <summary>The FIPS 204 context string of <paramref name="context"/>, exactly as it is signed (ASCII, no terminator).</summary>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="context"/> is not a defined member.</exception>
    public static string ContextString(SigningContext context) => context switch
    {
        SigningContext.LicenseFile => LicenseFileContext,
        SigningContext.MachineFile => MachineFileContext,
        SigningContext.OfflineProof => OfflineProofContext,
        SigningContext.ValidationResponse => ValidationResponseContext,
        SigningContext.OfflineBundle => OfflineBundleContext,
        _ => throw new ArgumentOutOfRangeException(nameof(context), context, "Unknown signing context."),
    };

    /// <summary>
    /// Whether <paramref name="spki"/> has the exact shape of an ML-DSA-87 public key:
    /// <see cref="SpkiLength"/> bytes starting with the fixed ML-DSA-87 SPKI prefix.
    /// </summary>
    /// <remarks>
    /// The prefix pins the algorithm and the parameter set: an SPKI for ML-DSA-44/65, an elliptic
    /// curve or RSA has another OID or another length and is refused here.
    /// </remarks>
    public static bool HasSpkiShape(ReadOnlySpan<byte> spki) =>
        spki.Length == SpkiLength && spki[..SpkiPrefix.Length].SequenceEqual(SpkiPrefix);

    /// <summary>
    /// Verifies a pure ML-DSA-87 <paramref name="signature"/> over <paramref name="message"/> with
    /// the public key <paramref name="spki"/> (SubjectPublicKeyInfo DER) under the context string
    /// of <paramref name="context"/>.
    /// </summary>
    /// <returns>
    /// <see langword="false"/> (never a throw) for a key that is not an ML-DSA-87 SPKI, a signature
    /// that is not exactly <see cref="SignatureLength"/> bytes, or a signature that does not verify.
    /// Callers must fail closed on <see langword="false"/>.
    /// </returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="context"/> is not a defined member.</exception>
    public static bool Verify(ReadOnlySpan<byte> spki, SigningContext context, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)
    {
        var contextBytes = Encoding.ASCII.GetBytes(ContextString(context));
        if (signature.Length != SignatureLength || !HasSpkiShape(spki))
        {
            return false;
        }

        try
        {
            var publicKey = MLDsaPublicKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_87, spki[SpkiPrefix.Length..].ToArray());
            var verifier = new MLDsaSigner(MLDsaParameters.ml_dsa_87, deterministic: false);
            verifier.Init(forSigning: false, new ParametersWithContext(publicKey, contextBytes));
            verifier.BlockUpdate(message);
            return verifier.VerifySignature(signature.ToArray());
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or Org.BouncyCastle.Crypto.CryptoException)
        {
            // A key the library refuses is a failed verification on a signature boundary, not an
            // error to propagate.
            return false;
        }
    }

    /// <summary>
    /// The stable short id of a public key: the first eight bytes of SHA-384 over the decoded
    /// SubjectPublicKeyInfo DER, lower-case hex — sixteen characters.
    /// </summary>
    /// <param name="spkiBase64">The public key as the server publishes it: standard base64 of the SPKI DER.</param>
    /// <remarks>
    /// The hash covers the decoded 2614 DER bytes — not the base64 string and not the raw 2592-byte
    /// key. It mirrors the server's <c>key_material::key_id</c>.
    /// </remarks>
    /// <exception cref="FormatException"><paramref name="spkiBase64"/> is not valid base64.</exception>
    public static string KeyId(string spkiBase64)
    {
        ArgumentNullException.ThrowIfNull(spkiBase64);
        return KeyId(Convert.FromBase64String(spkiBase64));
    }

    /// <summary>The <c>kid</c> of an SPKI DER already decoded; see <see cref="KeyId(string)"/>.</summary>
    public static string KeyId(ReadOnlySpan<byte> spki)
    {
        Span<byte> digest = stackalloc byte[SHA384.HashSizeInBytes];
        SHA384.HashData(spki, digest);
        return Convert.ToHexString(digest[..KeyIdByteLength]).ToLowerInvariant();
    }
}

using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Tamga.Sdk.Checkout;
using Tamga.Sdk.Crypto;

namespace Tamga.Sdk;

/// <summary>
/// Opt-in verification of signed validation responses. When configured, every validation call
/// (validate-key, validate-by-id and quick-validate) sends <c>Tamga-Accept-Signature</c> with a
/// fresh nonce and verifies the answer: <c>Content-Digest</c>, <c>Signature-Input</c>,
/// <c>Signature</c> (RFC 9421 subset, Ed25519). A forged "valid" answer from a man-in-the-middle
/// or a rogue host then fails with <see cref="ResponseSignatureInvalidException"/>.
/// </summary>
/// <param name="KeySet">
/// The trust anchor: keys compiled into the application. An application installed on a customer's
/// machine must never merge keys fetched at runtime into it — see <see cref="TamgaClient.GetSigningKeySetAsync"/>.
/// </param>
/// <param name="Require">
/// <see langword="true"/> refuses an answer that carries no signature headers
/// (<see cref="ResponseSignatureMissingException"/>); <see langword="false"/> passes such an answer
/// through unverified, which is what a server that predates signing sends. Set it to
/// <see langword="true"/> for any release that talks to an up-to-date server.
/// </param>
public sealed record ResponseSigningOptions(SigningKeySet KeySet, bool Require = false);

/// <summary>Builds the request header and verifies the response triple, per the shared contract.</summary>
internal static partial class ResponseSignatureVerifier
{
    internal const string RequestHeader = "Tamga-Accept-Signature";
    private const int NonceBytes = 24;
    private const long MaxSkewSeconds = 60;

    // Two strict forms, chosen by what the SDK SENT: a request with a body is answered in the
    // 5-component form (it also signs the request-body digest), one without in the 4-component form.
    // The other form, in either direction, is a downgrade/confusion and is refused.
    [GeneratedRegex("^sig1=\\(\"@status\" \"content-digest\" \"@method\";req \"@path\";req\\);created=([0-9]{1,12});keyid=\"([0-9a-f]{16})\";alg=\"ed25519\";nonce=\"([A-Za-z0-9_-]{16,64})\"\\z", RegexOptions.CultureInvariant)]
    private static partial Regex FourComponentPattern();

    [GeneratedRegex("^sig1=\\(\"@status\" \"content-digest\" \"@method\";req \"@path\";req \"content-digest\";req\\);created=([0-9]{1,12});keyid=\"([0-9a-f]{16})\";alg=\"ed25519\";nonce=\"([A-Za-z0-9_-]{16,64})\"\\z", RegexOptions.CultureInvariant)]
    private static partial Regex FiveComponentPattern();

    /// <summary>24 CSPRNG bytes as base64url without padding — 32 characters.</summary>
    internal static string NewNonce() =>
        Convert.ToBase64String(RandomNumberGenerator.GetBytes(NonceBytes)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    internal static string RequestHeaderValue(string nonce) => $"algorithm=\"ed25519\"; nonce=\"{nonce}\"";

    /// <summary>The path the SDK requested, cut at the first <c>/v1/</c> so a path-prefixing reverse proxy still matches.</summary>
    internal static string? SignedPath(Uri requestUri)
    {
        var path = requestUri.AbsolutePath;
        var index = path.IndexOf("/v1/", StringComparison.Ordinal);
        return index < 0 ? null : path[index..];
    }

    /// <exception cref="ResponseSignatureInvalidException">Headers are present and any step fails.</exception>
    /// <exception cref="ResponseSignatureMissingException">No signature headers and <see cref="ResponseSigningOptions.Require"/>.</exception>
    internal static void Verify(
        ResponseSigningOptions options,
        string method,
        Uri requestUri,
        string nonce,
        byte[]? requestBody,
        HttpResponseMessage response,
        byte[] body)
    {
        var digestHeader = Header(response, "Content-Digest");
        var inputHeader = Header(response, "Signature-Input");
        var signatureHeader = Header(response, "Signature");

        if (digestHeader is null && inputHeader is null && signatureHeader is null)
        {
            if (options.Require)
            {
                throw new ResponseSignatureMissingException();
            }

            return;
        }

        if (digestHeader is null || inputHeader is null || signatureHeader is null)
        {
            throw new ResponseSignatureInvalidException("a signature header is missing");
        }

        // 1. Form, by what we sent. "Sent a body" means a non-empty one.
        var sentBody = requestBody is { Length: > 0 };
        var match = (sentBody ? FiveComponentPattern() : FourComponentPattern()).Match(inputHeader);
        if (!match.Success)
        {
            throw new ResponseSignatureInvalidException(sentBody
                ? "Signature-Input is not the 5-component form a request with a body requires"
                : "Signature-Input is not the 4-component form a request without a body requires");
        }

        var created = long.Parse(match.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture);
        var keyId = match.Groups[2].Value;

        if (!string.Equals(match.Groups[3].Value, nonce, StringComparison.Ordinal))
        {
            throw new ResponseSignatureInvalidException("nonce mismatch");
        }

        var expectedDigest = "sha-256=:" + Convert.ToBase64String(SHA256.HashData(body)) + ":";
        if (!string.Equals(digestHeader, expectedDigest, StringComparison.Ordinal))
        {
            throw new ResponseSignatureInvalidException("content-digest mismatch");
        }

        var path = SignedPath(requestUri) ?? throw new ResponseSignatureInvalidException("the requested path has no /v1/ segment");
        var signature = TryDecodeSignature(signatureHeader)
            ?? throw new ResponseSignatureInvalidException("Signature is not sig1=:<base64>: of 64 bytes");

        // Built from OUR request only. The request digest is recomputed from the exact bytes sent
        // and is never read from any response header.
        var signatureParams = inputHeader["sig1=".Length..];
        var lines = new List<string>(6)
        {
            $"\"@status\": {(int)response.StatusCode}",
            $"\"content-digest\": {digestHeader}",
            $"\"@method\";req: {method.ToUpperInvariant()}",
            $"\"@path\";req: {path}",
        };
        if (sentBody)
        {
            lines.Add($"\"content-digest\";req: sha-256=:{Convert.ToBase64String(SHA256.HashData(requestBody!))}:");
        }

        lines.Add($"\"@signature-params\": {signatureParams}");
        var message = Encoding.UTF8.GetBytes(string.Join('\n', lines));

        if (!VerifyWithKeySet(options.KeySet, keyId, message, signature))
        {
            throw new ResponseSignatureInvalidException("signature does not verify against the configured key set");
        }

        // `created` is covered by the signature and `meta.ts` by the digest, so the local clock is
        // deliberately not consulted: a wound-back clock can neither mask nor cause a failure here.
        if (!TryReadTimestamp(body, out var ts) || Math.Abs(created - ts) > MaxSkewSeconds)
        {
            throw new ResponseSignatureInvalidException("|created - meta.ts| exceeds 60 s or meta.ts is unreadable");
        }
    }

    private static bool VerifyWithKeySet(SigningKeySet keySet, string keyId, byte[] message, byte[] signature)
    {
        // The kid-named key first, then every other usable key — a rotation can leave the named key
        // out of an older embedded set while a retained one still verifies.
        if (keySet.Find(keyId) is { } named
            && named.TryGetPublicKeyBytes(out var namedBytes)
            && Ed25519.Verify(namedBytes, message, signature))
        {
            return true;
        }

        return keySet.FindVerifyingKey(publicKey => Ed25519.Verify(publicKey, message, signature)) is not null;
    }

    private static byte[]? TryDecodeSignature(string header)
    {
        const string prefix = "sig1=:";
        if (!header.StartsWith(prefix, StringComparison.Ordinal) || !header.EndsWith(':'))
        {
            return null;
        }

        try
        {
            var bytes = Convert.FromBase64String(header[prefix.Length..^1]);
            return bytes.Length == 64 ? bytes : null;
        }
        catch (FormatException)
        {
            return null;
        }
    }

    private static bool TryReadTimestamp(byte[] body, out long unixSeconds)
    {
        unixSeconds = 0;
        try
        {
            using var document = JsonDocument.Parse(body);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return false;
            }

            // Validate answers carry `meta.ts`; the flat quick-validate answer carries a top-level `ts`.
            var holder = root.TryGetProperty("meta", out var meta) && meta.ValueKind == JsonValueKind.Object ? meta : root;
            if (holder.TryGetProperty("ts", out var ts)
                && ts.ValueKind == JsonValueKind.String
                && ts.TryGetDateTimeOffset(out var parsed))
            {
                unixSeconds = parsed.ToUnixTimeSeconds();
                return true;
            }
        }
        catch (JsonException)
        {
            // Unreadable body: the caller reports it as a failed signature.
        }

        return false;
    }

    private static string? Header(HttpResponseMessage response, string name)
    {
        if (response.Headers.TryGetValues(name, out var values) || response.Content.Headers.TryGetValues(name, out values))
        {
            return values.FirstOrDefault();
        }

        return null;
    }
}

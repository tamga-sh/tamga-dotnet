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
/// fresh nonce, and a <c>2xx</c> answer must be the body envelope
/// <c>{"meta":{"signed":{"body","content_digest","signature_input","signature"}}}</c>: an RFC 9421
/// subset signed with ML-DSA-87 under the FIPS 204 context string <c>tamga/validation-response/v1</c>,
/// with a SHA-512 <c>content_digest</c>. The SDK verifies it and hands the caller the decoded original
/// body. A forged "valid" answer from a man-in-the-middle or a rogue host fails with
/// <see cref="ResponseSignatureInvalidException"/>.
/// </summary>
/// <param name="KeySet">
/// The trust anchor: keys compiled into the application. An application installed on a customer's
/// machine must never merge keys fetched at runtime into it — see <see cref="TamgaClient.GetSigningKeySetAsync"/>.
/// The response is verified with the key whose <c>kid</c> equals the signature's <c>keyid</c> only,
/// and only when that key is <see cref="Models.SigningKey.IsLive">live</see>: a retired key, or a
/// fetched key whose status is not exactly <c>"active"</c>, never verifies a response. Keep retired
/// keys in the set for files; remove a revoked key from it.
/// </param>
/// <param name="Require">
/// <see langword="true"/> refuses a <c>2xx</c> answer that is not the signed envelope
/// (<see cref="ResponseSignatureMissingException"/>); <see langword="false"/> passes such an answer
/// through unverified, which is what a server that predates signing sends. Set it to
/// <see langword="true"/> for any release that talks to an up-to-date server. An answer that IS an
/// envelope is verified strictly either way, and a failure is never downgraded to the unsigned body.
/// </param>
public sealed record ResponseSigningOptions(SigningKeySet KeySet, bool Require = false);

/// <summary>Builds the request header and opens and verifies the signed envelope, per the shared contract.</summary>
internal static partial class ResponseSignatureVerifier
{
    internal const string RequestHeader = "Tamga-Accept-Signature";
    private const int NonceBytes = 24;
    private const long MaxSkewSeconds = 60;

    private static readonly string[] EnvelopeMembers = ["body", "content_digest", "signature_input", "signature"];

    // Two strict forms, chosen by what the SDK SENT: a request with a body is answered in the
    // 5-component form (it also signs the request-body digest), one without in the 4-component form.
    // The other form, in either direction, is a downgrade/confusion and is refused. `\z`, not `$`
    // (which accepts a trailing newline), and `[0-9]`, not `\d` (which matches non-ASCII digits).
    [GeneratedRegex("^sig1=\\(\"@status\" \"content-digest\" \"@method\";req \"@path\";req\\);created=([0-9]{1,12});keyid=\"([0-9a-f]{16})\";alg=\"ml-dsa-87\";nonce=\"([A-Za-z0-9_-]{16,64})\"\\z", RegexOptions.CultureInvariant)]
    private static partial Regex FourComponentPattern();

    [GeneratedRegex("^sig1=\\(\"@status\" \"content-digest\" \"@method\";req \"@path\";req \"content-digest\";req\\);created=([0-9]{1,12});keyid=\"([0-9a-f]{16})\";alg=\"ml-dsa-87\";nonce=\"([A-Za-z0-9_-]{16,64})\"\\z", RegexOptions.CultureInvariant)]
    private static partial Regex FiveComponentPattern();

    [GeneratedRegex("^sig1=:([A-Za-z0-9+/]+={0,2}):\\z", RegexOptions.CultureInvariant)]
    private static partial Regex SignaturePattern();

    [GeneratedRegex("^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?\\z", RegexOptions.CultureInvariant)]
    private static partial Regex StrictBase64Pattern();

    /// <summary>24 CSPRNG bytes as base64url without padding — 32 characters.</summary>
    internal static string NewNonce() =>
        Convert.ToBase64String(RandomNumberGenerator.GetBytes(NonceBytes)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    internal static string RequestHeaderValue(string nonce) => $"algorithm=\"ml-dsa-87\"; nonce=\"{nonce}\"";

    /// <summary>The path the SDK requested, cut at the first <c>/v1/</c> so a path-prefixing reverse proxy still matches.</summary>
    internal static string? SignedPath(Uri requestUri)
    {
        var path = requestUri.AbsolutePath;
        var index = path.IndexOf("/v1/", StringComparison.Ordinal);
        return index < 0 ? null : path[index..];
    }

    /// <summary>
    /// Opens and verifies a <c>2xx</c> answer to a request that asked for a signature.
    /// </summary>
    /// <returns>
    /// The decoded original body (the bytes the endpoint would have sent unsigned) when the answer is
    /// a verified envelope; <see langword="null"/> when it is not an envelope at all and
    /// <see cref="ResponseSigningOptions.Require"/> is off, in which case the caller keeps the body as
    /// received.
    /// </returns>
    /// <exception cref="ResponseSignatureInvalidException">The answer is an envelope and any step fails.</exception>
    /// <exception cref="ResponseSignatureMissingException">The answer is not an envelope and <see cref="ResponseSigningOptions.Require"/> is on.</exception>
    internal static byte[]? Verify(
        ResponseSigningOptions options,
        string method,
        Uri requestUri,
        string nonce,
        byte[]? requestBody,
        int status,
        byte[] wireBody)
    {
        var envelope = OpenEnvelope(wireBody);
        if (envelope is null)
        {
            if (options.Require)
            {
                throw new ResponseSignatureMissingException();
            }

            return null;
        }

        var (body, contentDigest, signatureInput, signatureValue) = envelope.Value;

        // 2. Form, by what we sent. "Sent a body" means a non-empty one.
        var sentBody = requestBody is { Length: > 0 };
        var match = (sentBody ? FiveComponentPattern() : FourComponentPattern()).Match(signatureInput);
        if (!match.Success)
        {
            throw new ResponseSignatureInvalidException(sentBody
                ? "signature_input is not the 5-component form a request with a body requires"
                : "signature_input is not the 4-component form a request without a body requires");
        }

        var created = long.Parse(match.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture);
        var keyId = match.Groups[2].Value;

        // 3. Nonce.
        if (!string.Equals(match.Groups[3].Value, nonce, StringComparison.Ordinal))
        {
            throw new ResponseSignatureInvalidException("nonce mismatch");
        }

        // 4. Digest of the decoded body.
        if (!string.Equals(contentDigest, Sha512Digest(body), StringComparison.Ordinal))
        {
            throw new ResponseSignatureInvalidException("content_digest mismatch");
        }

        // 5. Signature base, built from OUR request only. The request digest is recomputed from the
        // exact bytes sent and is never read from the response.
        var path = SignedPath(requestUri) ?? throw new ResponseSignatureInvalidException("the requested path has no /v1/ segment");
        var lines = new List<string>(6)
        {
            $"\"@status\": {status}",
            $"\"content-digest\": {contentDigest}",
            $"\"@method\";req: {method.ToUpperInvariant()}",
            $"\"@path\";req: {path}",
        };
        if (sentBody)
        {
            lines.Add($"\"content-digest\";req: {Sha512Digest(requestBody!)}");
        }

        lines.Add($"\"@signature-params\": {signatureInput["sig1=".Length..]}");
        var message = Encoding.UTF8.GetBytes(string.Join('\n', lines));

        // 6. Exactly 4627 bytes, verified with the keyid-named key ONLY, and only when that key is
        // live (status exactly "active", no retired value): a response is signed by the active key
        // when it is served, while files keep retired keys in the set. Trying every key, or a retired
        // one, would let a verdict signed by an old (or leaked) key pass, and step 7 does not consult
        // the local clock, so it would pass forever.
        var signature = TryDecodeSignature(signatureValue)
            ?? throw new ResponseSignatureInvalidException($"signature is not sig1=:<base64>: of {MlDsa87.SignatureLength} bytes");
        if (options.KeySet.Find(keyId) is not { } key || !key.TryGetPublicKeyBytes(out var publicKey))
        {
            throw new ResponseSignatureInvalidException($"the configured key set holds no key with kid '{keyId}'");
        }

        if (!key.IsLive)
        {
            throw new ResponseSignatureInvalidException($"the key with kid '{keyId}' is not live (its status must be exactly 'active' with no retired value)");
        }

        if (!MlDsa87.Verify(publicKey, SigningContext.ValidationResponse, message, signature))
        {
            throw new ResponseSignatureInvalidException("signature does not verify");
        }

        // The verified body is what the caller deserializes; it must read one way only.
        try
        {
            StrictJson.Validate(body);
        }
        catch (Exception ex) when (StrictJson.IsInputFailure(ex))
        {
            throw new ResponseSignatureInvalidException($"the signed body is not strict JSON ({ex.Message})");
        }

        // 7. `created` is covered by the signature and `ts` by the digest, so the local clock is
        // deliberately not consulted: a wound-back clock can neither mask nor cause a failure here.
        if (!TryReadTimestamp(body, out var ts) || Math.Abs(created - ts) > MaxSkewSeconds)
        {
            throw new ResponseSignatureInvalidException("|created - ts| exceeds 60 s or ts is unreadable");
        }

        return body;
    }

    /// <summary>
    /// Step 1. <see langword="null"/> when the body carries no <c>meta.signed</c> member at all (an
    /// unsigned answer). Anything that does carry one must be exactly the envelope — four strings, no
    /// other member at any level, no duplicated key — or the answer is refused, so a relay cannot add
    /// an unsigned <c>data</c> or <c>meta.valid</c> beside a genuine envelope.
    /// </summary>
    private static (byte[] Body, string ContentDigest, string SignatureInput, string Signature)? OpenEnvelope(byte[] wireBody)
    {
        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(wireBody);
        }
        catch (Exception ex) when (StrictJson.IsInputFailure(ex))
        {
            return null;
        }

        using (document)
        {
            var root = document.RootElement;
            if (!CarriesSignedMember(root))
            {
                return null;
            }

            if (!HasExactlyMembers(root, "meta")
                || root.GetProperty("meta") is not { ValueKind: JsonValueKind.Object } meta
                || !HasExactlyMembers(meta, "signed")
                || meta.GetProperty("signed") is not { ValueKind: JsonValueKind.Object } signed
                || !HasExactlyMembers(signed, EnvelopeMembers))
            {
                throw new ResponseSignatureInvalidException("the body is not exactly the meta.signed envelope");
            }

            var values = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var property in signed.EnumerateObject())
            {
                if (property.Value.ValueKind != JsonValueKind.String)
                {
                    throw new ResponseSignatureInvalidException($"envelope member '{property.Name}' is not a string");
                }

                try
                {
                    values[property.Name] = property.Value.GetString()!;
                }
                catch (Exception ex) when (StrictJson.IsInputFailure(ex))
                {
                    throw new ResponseSignatureInvalidException($"envelope member '{property.Name}' is not valid UTF-8 text");
                }
            }

            var bodyBase64 = values["body"];
            if (!StrictBase64Pattern().IsMatch(bodyBase64))
            {
                throw new ResponseSignatureInvalidException("envelope body is not padded standard base64");
            }

            return (Convert.FromBase64String(bodyBase64), values["content_digest"], values["signature_input"], values["signature"]);
        }
    }

    /// <summary>
    /// Whether any <c>meta</c> member of the root (a duplicated one included) is an object with a
    /// <c>signed</c> member. <see cref="JsonElement.TryGetProperty(string, out JsonElement)"/> sees
    /// only one of two duplicated keys, so it cannot answer this.
    /// </summary>
    private static bool CarriesSignedMember(JsonElement root) =>
        root.ValueKind == JsonValueKind.Object
        && root.EnumerateObject().Any(p => p.NameEquals("meta")
            && p.Value.ValueKind == JsonValueKind.Object
            && p.Value.EnumerateObject().Any(m => m.NameEquals("signed")));

    /// <summary>
    /// Whether <paramref name="element"/> has exactly the named members, each once.
    /// <see cref="JsonElement.EnumerateObject"/> yields a duplicated key twice, which this counts.
    /// </summary>
    private static bool HasExactlyMembers(JsonElement element, params string[] names)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var property in element.EnumerateObject())
        {
            if (Array.IndexOf(names, property.Name) < 0 || !seen.Add(property.Name))
            {
                return false;
            }
        }

        return seen.Count == names.Length;
    }

    private static string Sha512Digest(byte[] bytes) => "sha-512=:" + Convert.ToBase64String(SHA512.HashData(bytes)) + ":";

    private static byte[]? TryDecodeSignature(string value)
    {
        var match = SignaturePattern().Match(value);
        if (!match.Success)
        {
            return null;
        }

        try
        {
            var bytes = Convert.FromBase64String(match.Groups[1].Value);
            return bytes.Length == MlDsa87.SignatureLength ? bytes : null;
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

            // Validate answers carry `meta.ts`; the flat quick-validate answer a top-level `ts`. Same
            // lookup order as the server: `meta.ts` first, then `ts`.
            if (TryReadTs(root.TryGetProperty("meta", out var meta) && meta.ValueKind == JsonValueKind.Object ? meta : default, out unixSeconds))
            {
                return true;
            }

            return TryReadTs(root, out unixSeconds);
        }
        catch (Exception ex) when (StrictJson.IsInputFailure(ex))
        {
            // Unreadable body: the caller reports it as a failed signature.
        }

        return false;
    }

    private static bool TryReadTs(JsonElement holder, out long unixSeconds)
    {
        unixSeconds = 0;
        if (holder.ValueKind == JsonValueKind.Object
            && holder.TryGetProperty("ts", out var ts)
            && ts.ValueKind == JsonValueKind.String
            && ts.TryGetDateTimeOffset(out var parsed))
        {
            unixSeconds = parsed.ToUnixTimeSeconds();
            return true;
        }

        return false;
    }
}

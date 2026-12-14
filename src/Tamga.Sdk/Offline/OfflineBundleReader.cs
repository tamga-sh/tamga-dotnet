using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Tamga.Sdk.Checkout;
using Tamga.Sdk.Crypto;
using Tamga.Sdk.Models;

namespace Tamga.Sdk.Offline;

/// <summary>The decoded, signature-verified payload of an offline bundle (<c>docs/sdk.md</c> section 19.3).</summary>
internal sealed record OfflineBundlePayload
{
    public required string Kind { get; init; }

    public required string AccountId { get; init; }

    public required string ProductId { get; init; }

    public required string LicenseId { get; init; }

    public required string MachineId { get; init; }

    public required string Fingerprint { get; init; }

    public required string RequestNonce { get; init; }

    public required string RequestDigest { get; init; }

    public required string LicenseFile { get; init; }

    public required string MachineFile { get; init; }

    public required long IssuedAt { get; init; }

    public long? ExpiresAt { get; init; }

    public required string Jti { get; init; }

    public string KeyId { get; init; } = string.Empty;

    /// <summary>The bundle re-armoured from what the signature covers alone: the stored form (see <see cref="OfflineBundleReader.Canonicalize"/>).</summary>
    public string Canonical { get; init; } = string.Empty;
}

/// <summary>
/// Opens an offline bundle: steps 1 and 2 of the import order (the envelope and the signature, one opaque error
/// for everything that goes wrong up to and including the signature) and then the shape rules of the signed payload.
/// </summary>
internal static class OfflineBundleReader
{
    internal const string Header = "-----BEGIN TAMGA OFFLINE BUNDLE-----";
    internal const string Footer = "-----END TAMGA OFFLINE BUNDLE-----";
    internal const string Alg = "base64+ml-dsa-87";
    internal const int MaxTextLength = 1 << 20;
    private const string DataType = "offline-bundles";
    private static readonly char[] AsciiWhitespace = [' ', '\t', '\r', '\n'];

    /// <summary>
    /// Verifies the bundle's signature and returns its payload. <paramref name="liveKeysOnly"/> is true for an
    /// import (a fresh bundle can only be signed by the account's active key) and false for a bundle that is
    /// already installed (it may predate a rotation).
    /// </summary>
    /// <exception cref="OfflineBundleInvalidException">Any failure up to and including the signature check, with one fixed message; or a validly signed payload that is not what a bundle must be.</exception>
    public static OfflineBundlePayload Open(string text, SigningKeySet keys, bool liveKeysOnly)
    {
        var (enc, signature) = ReadEnvelope(text);
        if (!SignedByTrustedKey(keys, liveKeysOnly, Encoding.UTF8.GetBytes(enc), signature))
        {
            throw new OfflineBundleInvalidException();
        }

        return ReadPayload(enc) with { Canonical = Canonicalize(enc, signature) };
    }

    /// <summary>
    /// The bundle as it is stored: the signed <c>enc</c> and the signature in a fresh envelope and armour, nothing else. Unknown
    /// members and whitespace are dropped, so bytes nobody signed can never grow the sealed state toward its size cap.
    /// </summary>
    internal static string Canonicalize(string enc, byte[] signature)
    {
        var buffer = new System.Buffers.ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping }))
        {
            writer.WriteStartObject();
            writer.WriteString("enc", enc);
            writer.WriteString("sig", Convert.ToBase64String(signature));
            writer.WriteString("alg", Alg);
            writer.WriteEndObject();
        }

        return $"{Header}\n{Convert.ToBase64String(buffer.WrittenSpan)}\n{Footer}\n";
    }

    private static (string Enc, byte[] Signature) ReadEnvelope(string text)
    {
        if (text is null || text.Length > MaxTextLength)
        {
            throw new OfflineBundleInvalidException();
        }

        var trimmed = text.Trim(AsciiWhitespace);
        if (!trimmed.StartsWith(Header, StringComparison.Ordinal) || !trimmed.EndsWith(Footer, StringComparison.Ordinal)
            || trimmed.Length < Header.Length + Footer.Length)
        {
            throw new OfflineBundleInvalidException();
        }

        var body = trimmed[Header.Length..^Footer.Length];
        var compact = new StringBuilder(body.Length);
        foreach (var c in body)
        {
            if (Array.IndexOf(AsciiWhitespace, c) < 0)
            {
                compact.Append(c);
            }
        }

        byte[] json;
        try
        {
            json = Convert.FromBase64String(compact.ToString());
            StrictJson.Validate(json);
            using var document = JsonDocument.Parse(json);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object
                || Str(root, "alg") is not { } alg || !string.Equals(alg, Alg, StringComparison.Ordinal)
                || Str(root, "enc") is not { } enc || Str(root, "sig") is not { } sig)
            {
                throw new OfflineBundleInvalidException();
            }

            if (!TryDecodeCanonical(sig, out var signature) || signature.Length != MlDsa87.SignatureLength)
            {
                throw new OfflineBundleInvalidException();
            }

            return (enc, signature);
        }
        catch (Exception ex) when (StrictJson.IsInputFailure(ex))
        {
            throw new OfflineBundleInvalidException();
        }
    }

    // Convert.FromBase64String forgives whitespace and non-zero padding bits; a value that decodes to the same bytes in two spellings
    // would let unsigned filler ride inside the record, so only the one spelling the encoder writes is accepted.
    internal static bool TryDecodeCanonical(string text, out byte[] bytes)
    {
        bytes = [];
        try
        {
            var decoded = Convert.FromBase64String(text);
            if (!string.Equals(Convert.ToBase64String(decoded), text, StringComparison.Ordinal))
            {
                return false;
            }

            bytes = decoded;
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    private static bool SignedByTrustedKey(SigningKeySet keys, bool liveKeysOnly, byte[] message, byte[] signature)
    {
        foreach (var key in keys.UsableKeys)
        {
            if (liveKeysOnly && !key.IsLive)
            {
                continue;
            }

            if (key.TryGetPublicKeyBytes(out var publicKey) && MlDsa87.Verify(publicKey, SigningContext.OfflineBundle, message, signature))
            {
                return true;
            }
        }

        return false;
    }

    // The signature held, so the payload is the account's: it is parsed leniently (an unknown member from a newer
    // server is ignored), but the shape rules the issuer applies are checked again on read.
    private static OfflineBundlePayload ReadPayload(string enc)
    {
        try
        {
            // The signature covers the text of enc, so a spelling the encoder would never write is a validly signed malformed
            // bundle: it carries a detail, like every other post-signature shape error.
            if (!TryDecodeCanonical(enc, out var raw))
            {
                throw Malformed("the signed enc is not canonical base64");
            }

            using var document = JsonDocument.Parse(raw);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("data", out var data) || data.ValueKind != JsonValueKind.Object
                || !root.TryGetProperty("meta", out var meta) || meta.ValueKind != JsonValueKind.Object
                || !data.TryGetProperty("attributes", out var attributes) || attributes.ValueKind != JsonValueKind.Object)
            {
                throw Malformed("the payload lacks data, attributes or meta");
            }

            if (!string.Equals(Str(data, "type"), DataType, StringComparison.Ordinal))
            {
                throw Malformed("the signed resource is not an offline bundle");
            }

            var jti = Str(meta, "jti");
            var id = Str(data, "id");
            if (string.IsNullOrEmpty(id) || string.IsNullOrEmpty(jti) || !CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(id), Encoding.UTF8.GetBytes(jti)))
            {
                throw Malformed("the bundle id is not its jti");
            }

            var issuedAt = Long(meta, "iat") ?? throw Malformed("meta.iat is missing");
            long? expiresAt = null;
            if (meta.TryGetProperty("exp", out var exp) && exp.ValueKind != JsonValueKind.Null)
            {
                expiresAt = exp.ValueKind == JsonValueKind.Number && exp.TryGetInt64(out var e) ? e : throw Malformed("meta.exp is not an integer");
            }

            if (issuedAt < 0 || (expiresAt is { } x && x <= issuedAt))
            {
                throw Malformed("meta.iat or meta.exp is out of range");
            }

            var kind = Str(attributes, "kind");
            if (kind is not ("activate" or "renew"))
            {
                throw Malformed("a bundle answers activate or renew");
            }

            var nonce = Required(attributes, "request_nonce");
            var digest = Required(attributes, "request_digest");
            if (!OfflineBase64Url.TryDecode(nonce, out var nonceBytes) || nonceBytes.Length != OfflineRequestBuilder.NonceBytes)
            {
                throw Malformed("request_nonce is not a canonical 43-character nonce");
            }

            if (digest.Length != 64 || !digest.All(static c => c is (>= '0' and <= '9') or (>= 'a' and <= 'f')))
            {
                throw Malformed("request_digest is not 64 lower-case hex characters");
            }

            return new OfflineBundlePayload
            {
                Kind = kind,
                AccountId = Required(attributes, "account_id"),
                ProductId = Required(attributes, "product_id"),
                LicenseId = Required(attributes, "license_id"),
                MachineId = Required(attributes, "machine_id"),
                Fingerprint = Required(attributes, "fingerprint"),
                RequestNonce = nonce,
                RequestDigest = digest,
                LicenseFile = Required(attributes, "license_file"),
                MachineFile = Required(attributes, "machine_file"),
                IssuedAt = issuedAt,
                ExpiresAt = expiresAt,
                Jti = jti,
                KeyId = Str(meta, "kid") ?? string.Empty,
            };
        }
        catch (Exception ex) when (ex is not OfflineBundleInvalidException && StrictJson.IsInputFailure(ex))
        {
            throw Malformed("the signed payload is not the expected JSON");
        }
    }

    private static string Required(JsonElement parent, string name) =>
        Str(parent, name) is { Length: > 0 } value ? value : throw Malformed($"the bundle lacks {name}");

    private static string? Str(JsonElement parent, string name) =>
        parent.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static long? Long(JsonElement parent, string name) =>
        parent.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Number && value.TryGetInt64(out var n) ? n : null;

    private static OfflineBundleInvalidException Malformed(string detail) => new(detail);
}

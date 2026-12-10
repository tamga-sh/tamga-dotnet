using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Tamga.Sdk.Checkout;
using Tamga.Sdk.Crypto;

namespace Tamga.Sdk.Tests.Support;

/// <summary>
/// Builds signed <c>.lic</c> / <c>.machine</c> PEMs in the shape the target server contract
/// signs (flat <c>policy_id</c>/<c>product_id</c>/<c>license_id</c> attributes, signed meta claims).
/// Self-generated, so these prove SDK behaviour against the contract, not the wire format — the
/// server-issued machine fixtures stay the authority for that.
/// </summary>
internal sealed class OfflineFileBuilder : IDisposable
{
    public static readonly Guid AccountId = Guid.Parse("01936f3e-0000-7000-8000-00000000a001");
    public static readonly Guid LicenseId = Guid.Parse("01936f3e-0000-7000-8000-00000000b001");
    public static readonly Guid PolicyId = Guid.Parse("01936f3e-0000-7000-8000-00000000c001");
    public static readonly Guid ProductId = Guid.Parse("01936f3e-0000-7000-8000-00000000d001");
    public static readonly Guid MachineId = Guid.Parse("01936f3e-0000-7000-8000-00000000e001");

    public const string LicenseKey = "LIC-SECURE-KEY-1";
    public const string Fingerprint = "fp-secure-machine-1";
    public const long Iat = 1_767_225_600;

    private readonly MlDsaKey _key = new();

    /// <summary>The 2614-byte ML-DSA-87 SubjectPublicKeyInfo DER.</summary>
    public byte[] PublicKey => _key.Spki;

    public string PublicKeyB64 => _key.SpkiB64;

    public string Kid => _key.Kid;

    public SigningKeySet KeySet => SigningKeySet.FromPublicKeys(PublicKeyB64);

    public JsonObject LicensePayload(Action<JsonObject>? attributes = null, Action<JsonObject>? meta = null)
    {
        var attrs = new JsonObject
        {
            ["policy_id"] = PolicyId.ToString(),
            ["product_id"] = ProductId.ToString(),
            ["key"] = LicenseKey,
            ["suspended"] = false,
            ["entitlements"] = new JsonArray("alpha", "beta"),
        };
        attributes?.Invoke(attrs);
        var m = new JsonObject { ["iat"] = Iat, ["exp"] = Iat + 3600, ["jti"] = "jti-1", ["kid"] = Kid };
        meta?.Invoke(m);
        return new JsonObject
        {
            ["data"] = new JsonObject { ["type"] = "licenses", ["id"] = LicenseId.ToString(), ["attributes"] = attrs },
            ["meta"] = m,
        };
    }

    public JsonObject MachinePayload(Action<JsonObject>? attributes = null, Action<JsonObject>? meta = null)
    {
        var attrs = new JsonObject
        {
            ["license_id"] = LicenseId.ToString(),
            ["policy_id"] = PolicyId.ToString(),
            ["fingerprint"] = Fingerprint,
            ["name"] = "m1",
        };
        attributes?.Invoke(attrs);
        var m = new JsonObject { ["iat"] = Iat, ["exp"] = Iat + 3600, ["jti"] = "jti-2", ["kid"] = Kid };
        meta?.Invoke(m);
        return new JsonObject
        {
            ["data"] = new JsonObject { ["type"] = "machines", ["id"] = MachineId.ToString(), ["attributes"] = attrs },
            ["meta"] = m,
        };
    }

    public string LicensePem(JsonObject payload, bool encrypted)
    {
        var plaintext = Encoding.UTF8.GetBytes(payload.ToJsonString());
        string enc;
        if (encrypted)
        {
            var nonce = RandomNumberGenerator.GetBytes(AesGcmCipher.NonceLength);
            var (ciphertext, tag) = AesGcmCipher.Seal(Hkdf.DeriveLicenseFileKey(LicenseKey), nonce, plaintext);
            enc = Convert.ToBase64String(nonce.Concat(ciphertext).Concat(tag).ToArray());
        }
        else
        {
            enc = Convert.ToBase64String(plaintext);
        }

        return Wrap("LICENSE", enc, encrypted ? "aes-256-gcm+ml-dsa-87" : "base64+ml-dsa-87");
    }

    public string MachinePem(JsonObject payload, bool encrypted)
    {
        var plaintext = Encoding.UTF8.GetBytes(payload.ToJsonString());
        string enc;
        if (encrypted)
        {
            var nonce = RandomNumberGenerator.GetBytes(AesGcmCipher.NonceLength);
            var (ciphertext, tag) = AesGcmCipher.Seal(Hkdf.DeriveMachineFileKey(LicenseKey, Fingerprint), nonce, plaintext);
            enc = $"{Convert.ToBase64String(nonce)}.{Convert.ToBase64String(ciphertext.Concat(tag).ToArray())}";
        }
        else
        {
            enc = Convert.ToBase64String(plaintext);
        }

        return Wrap("MACHINE", enc, encrypted ? "aes-256-gcm+ml-dsa-87" : "base64+ml-dsa-87");
    }

    /// <summary>A plain file whose payload is exactly <paramref name="payloadJson"/>, signed — for strict-JSON cases a <see cref="JsonObject"/> cannot express.</summary>
    public string PlainPemFromJson(string kind, string payloadJson) =>
        Wrap(kind, Convert.ToBase64String(Encoding.UTF8.GetBytes(payloadJson)), "base64+ml-dsa-87");

    /// <summary>A certificate whose JSON is exactly <paramref name="certificateJson"/> (unsigned outer layer).</summary>
    public static string PemFromCertificateJson(string kind, string certificateJson) =>
        $"-----BEGIN {kind} FILE-----\n{Convert.ToBase64String(Encoding.UTF8.GetBytes(certificateJson))}\n-----END {kind} FILE-----";

    /// <summary>The base64 signature over <paramref name="enc"/> under the context of <paramref name="kind"/>.</summary>
    public string SignEnc(string kind, string enc) =>
        Convert.ToBase64String(_key.Sign(kind == "LICENSE" ? SigningContext.LicenseFile : SigningContext.MachineFile, Encoding.UTF8.GetBytes(enc)));

    /// <summary>A v3 offline proof over exactly <paramref name="payloadJson"/>, signed under the offline-proof context.</summary>
    public string ProofFromJson(string payloadJson)
    {
        var payload = Base64Url(Encoding.UTF8.GetBytes(payloadJson));
        return $"v3.{payload}.{Base64Url(_key.Sign(SigningContext.OfflineProof, Encoding.ASCII.GetBytes(payload)))}";
    }

    private static string Base64Url(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private string Wrap(string kind, string enc, string alg)
    {
        var context = kind == "LICENSE" ? SigningContext.LicenseFile : SigningContext.MachineFile;
        var sig = Convert.ToBase64String(_key.Sign(context, Encoding.UTF8.GetBytes(enc)));
        var cert = JsonSerializer.Serialize(new { enc, sig, alg });
        return $"-----BEGIN {kind} FILE-----\n{Convert.ToBase64String(Encoding.UTF8.GetBytes(cert))}\n-----END {kind} FILE-----";
    }

    public void Dispose() => _key.Dispose();
}

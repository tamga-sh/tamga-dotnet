using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using NSec.Cryptography;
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

    private readonly Key _key = Key.Create(SignatureAlgorithm.Ed25519, new KeyCreationParameters { ExportPolicy = KeyExportPolicies.AllowPlaintextExport });

    public byte[] PublicKey => _key.PublicKey.Export(KeyBlobFormat.RawPublicKey);

    public string PublicKeyB64 => Convert.ToBase64String(PublicKey);

    public string Kid => Tamga.Sdk.Crypto.Ed25519.KeyId(PublicKeyB64);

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

        return Wrap("LICENSE", enc, encrypted ? "aes-256-gcm+ed25519+v2" : "base64+ed25519+v2");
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

        return Wrap("MACHINE", enc, encrypted ? "aes-256-gcm+ed25519+v2" : "base64+ed25519+v2");
    }

    private string Wrap(string kind, string enc, string alg)
    {
        var sig = Convert.ToBase64String(SignatureAlgorithm.Ed25519.Sign(_key, Encoding.UTF8.GetBytes(enc)));
        var cert = JsonSerializer.Serialize(new { enc, sig, alg });
        return $"-----BEGIN {kind} FILE-----\n{Convert.ToBase64String(Encoding.UTF8.GetBytes(cert))}\n-----END {kind} FILE-----";
    }

    public void Dispose() => _key.Dispose();
}

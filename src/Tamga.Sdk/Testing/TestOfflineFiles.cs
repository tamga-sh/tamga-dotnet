using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Tamga.Sdk.Checkout;
using Tamga.Sdk.Crypto;

namespace Tamga.Sdk.Testing;

/// <summary>
/// Builds signed licence files (<c>-----BEGIN LICENSE FILE-----</c>) and machine files
/// (<c>-----BEGIN MACHINE FILE-----</c>) in the exact format the server issues, signed by a
/// <see cref="TestSigningKey"/>, so <see cref="Checkout.LicenseFile"/>, <see cref="Checkout.MachineFile"/> and
/// <see cref="OfflineFiles"/> accept them in an application's tests.
/// </summary>
/// <remarks>
/// <b>TEST ONLY.</b> The files are signed by a throwaway key: never use these builders, or a key
/// from <see cref="TestSigningKey"/>, with real licence keys or customer data, and never pin a test
/// public key in a shipped build. The output of every builder is the PEM string the server would
/// return in the checkout response's certificate attribute.
/// </remarks>
public static class TestOfflineFiles
{
    private const string PlainAlg = "base64+ml-dsa-87";
    private const string EncryptedAlg = "aes-256-gcm+ml-dsa-87";

    /// <summary>
    /// The JSON payload of a licence file: a <c>licenses</c> resource (<c>data</c>) and the signed
    /// claims (<c>meta</c>: <c>iat</c>, <c>exp</c>, <c>jti</c>, <c>kid</c>).
    /// </summary>
    /// <param name="key">The signing key; its id is the default <c>kid</c> claim.</param>
    /// <param name="options">What to put in the payload; all defaults when <see langword="null"/>.</param>
    /// <returns>The payload JSON, ready for <see cref="LicenseFile(TestSigningKey, string)"/> or the encrypted variant.</returns>
    public static string LicensePayload(TestSigningKey key, TestLicenseOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(key);
        options ??= new TestLicenseOptions();

        var attributes = new JsonObject
        {
            ["policy_id"] = options.PolicyId.ToString(),
            ["product_id"] = options.ProductId.ToString(),
            ["key"] = options.LicenseKey,
            ["suspended"] = options.Suspended,
            ["entitlements"] = new JsonArray([.. options.Entitlements.Select(code => (JsonNode?)JsonValue.Create(code))]),
        };
        if (options.Name is not null)
        {
            attributes["name"] = options.Name;
        }

        if (options.Expiry is { } expiry)
        {
            attributes["expiry"] = TestJson.Rfc3339(expiry);
        }

        var root = new JsonObject
        {
            ["data"] = new JsonObject { ["type"] = "licenses", ["id"] = options.LicenseId.ToString(), ["attributes"] = attributes },
            ["meta"] = TestJson.Claims(key, options),
        };
        options.Customize?.Invoke(root);
        return root.ToJsonString();
    }

    /// <summary>
    /// The JSON payload of a machine file: a <c>machines</c> resource (<c>data</c>) and the signed
    /// claims (<c>meta</c>).
    /// </summary>
    /// <param name="key">The signing key; its id is the default <c>kid</c> claim.</param>
    /// <param name="options">What to put in the payload; all defaults when <see langword="null"/>.</param>
    /// <returns>The payload JSON, ready for <see cref="MachineFile(TestSigningKey, string)"/> or the encrypted variant.</returns>
    public static string MachinePayload(TestSigningKey key, TestMachineOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(key);
        options ??= new TestMachineOptions();

        var root = new JsonObject
        {
            ["data"] = new JsonObject
            {
                ["type"] = "machines",
                ["id"] = options.MachineId.ToString(),
                ["attributes"] = new JsonObject
                {
                    ["license_id"] = options.LicenseId.ToString(),
                    ["policy_id"] = options.PolicyId.ToString(),
                    ["fingerprint"] = options.Fingerprint,
                    ["name"] = options.Name,
                },
            },
            ["meta"] = TestJson.Claims(key, options),
        };
        options.Customize?.Invoke(root);
        return root.ToJsonString();
    }

    /// <summary>A plain licence file (<c>alg</c> = <c>base64+ml-dsa-87</c>) with a payload built from <paramref name="options"/>.</summary>
    /// <param name="key">The signing key.</param>
    /// <param name="options">The payload contents; all defaults when <see langword="null"/>.</param>
    /// <returns>The PEM string.</returns>
    public static string LicenseFile(TestSigningKey key, TestLicenseOptions? options = null) =>
        LicenseFile(key, LicensePayload(key, options));

    /// <summary>A plain licence file whose payload is exactly <paramref name="payloadJson"/>, signed as given.</summary>
    /// <param name="key">The signing key.</param>
    /// <param name="payloadJson">The payload JSON, taken as is: use it for shapes the typed options cannot express.</param>
    /// <returns>The PEM string.</returns>
    public static string LicenseFile(TestSigningKey key, string payloadJson)
    {
        ArgumentNullException.ThrowIfNull(payloadJson);
        return Wrap("LICENSE", SigningContext.LicenseFile, key, Convert.ToBase64String(Encoding.UTF8.GetBytes(payloadJson)), PlainAlg);
    }

    /// <summary>
    /// An encrypted licence file (<c>alg</c> = <c>aes-256-gcm+ml-dsa-87</c>) with a payload built from
    /// <paramref name="options"/>, encrypted under the key derived from <see cref="TestFileOptions.LicenseKey"/>.
    /// </summary>
    /// <param name="key">The signing key.</param>
    /// <param name="options">The payload contents; all defaults when <see langword="null"/>.</param>
    /// <returns>The PEM string.</returns>
    public static string EncryptedLicenseFile(TestSigningKey key, TestLicenseOptions? options = null)
    {
        options ??= new TestLicenseOptions();
        return EncryptedLicenseFile(key, LicensePayload(key, options), options.LicenseKey);
    }

    /// <summary>An encrypted licence file whose payload is exactly <paramref name="payloadJson"/>, sealed under the key derived from <paramref name="licenseKey"/>.</summary>
    /// <param name="key">The signing key.</param>
    /// <param name="payloadJson">The payload JSON, taken as is.</param>
    /// <param name="licenseKey">The licence key the AES-256-GCM key is derived from.</param>
    /// <returns>The PEM string.</returns>
    public static string EncryptedLicenseFile(TestSigningKey key, string payloadJson, string licenseKey)
    {
        ArgumentNullException.ThrowIfNull(payloadJson);
        ArgumentNullException.ThrowIfNull(licenseKey);

        var nonce = RandomNumberGenerator.GetBytes(AesGcmCipher.NonceLength);
        var (ciphertext, tag) = AesGcmCipher.Seal(Hkdf.DeriveLicenseFileKey(licenseKey), nonce, Encoding.UTF8.GetBytes(payloadJson));
        var enc = Convert.ToBase64String([.. nonce, .. ciphertext, .. tag]);
        return Wrap("LICENSE", SigningContext.LicenseFile, key, enc, EncryptedAlg);
    }

    /// <summary>A plain machine file (<c>alg</c> = <c>base64+ml-dsa-87</c>) with a payload built from <paramref name="options"/>.</summary>
    /// <param name="key">The signing key.</param>
    /// <param name="options">The payload contents; all defaults when <see langword="null"/>.</param>
    /// <returns>The PEM string.</returns>
    public static string MachineFile(TestSigningKey key, TestMachineOptions? options = null) =>
        MachineFile(key, MachinePayload(key, options));

    /// <summary>A plain machine file whose payload is exactly <paramref name="payloadJson"/>, signed as given.</summary>
    /// <param name="key">The signing key.</param>
    /// <param name="payloadJson">The payload JSON, taken as is.</param>
    /// <returns>The PEM string.</returns>
    public static string MachineFile(TestSigningKey key, string payloadJson)
    {
        ArgumentNullException.ThrowIfNull(payloadJson);
        return Wrap("MACHINE", SigningContext.MachineFile, key, Convert.ToBase64String(Encoding.UTF8.GetBytes(payloadJson)), PlainAlg);
    }

    /// <summary>
    /// An encrypted machine file (<c>alg</c> = <c>aes-256-gcm+ml-dsa-87</c>) with a payload built from
    /// <paramref name="options"/>, encrypted under the key derived from its licence key and fingerprint.
    /// </summary>
    /// <param name="key">The signing key.</param>
    /// <param name="options">The payload contents; all defaults when <see langword="null"/>.</param>
    /// <returns>The PEM string.</returns>
    public static string EncryptedMachineFile(TestSigningKey key, TestMachineOptions? options = null)
    {
        options ??= new TestMachineOptions();
        return EncryptedMachineFile(key, MachinePayload(key, options), options.LicenseKey, options.Fingerprint);
    }

    /// <summary>
    /// An encrypted machine file whose payload is exactly <paramref name="payloadJson"/>. Its
    /// <c>enc</c> is <c>&lt;nonce b64&gt;.&lt;ciphertext‖tag b64&gt;</c>, not the single blob a licence file uses.
    /// </summary>
    /// <param name="key">The signing key.</param>
    /// <param name="payloadJson">The payload JSON, taken as is.</param>
    /// <param name="licenseKey">The licence key (HKDF input key material).</param>
    /// <param name="fingerprint">The machine fingerprint (HKDF <c>info</c>).</param>
    /// <returns>The PEM string.</returns>
    public static string EncryptedMachineFile(TestSigningKey key, string payloadJson, string licenseKey, string fingerprint)
    {
        ArgumentNullException.ThrowIfNull(payloadJson);
        ArgumentNullException.ThrowIfNull(licenseKey);
        ArgumentNullException.ThrowIfNull(fingerprint);

        var nonce = RandomNumberGenerator.GetBytes(AesGcmCipher.NonceLength);
        var (ciphertext, tag) = AesGcmCipher.Seal(Hkdf.DeriveMachineFileKey(licenseKey, fingerprint), nonce, Encoding.UTF8.GetBytes(payloadJson));
        var enc = $"{Convert.ToBase64String(nonce)}.{Convert.ToBase64String([.. ciphertext, .. tag])}";
        return Wrap("MACHINE", SigningContext.MachineFile, key, enc, EncryptedAlg);
    }

    private static string Wrap(string kind, SigningContext context, TestSigningKey key, string enc, string alg)
    {
        ArgumentNullException.ThrowIfNull(key);

        var signature = Convert.ToBase64String(key.Sign(Encoding.UTF8.GetBytes(enc), context));
        var certificate = new JsonObject { ["enc"] = enc, ["sig"] = signature, ["alg"] = alg }.ToJsonString();
        return $"-----BEGIN {kind} FILE-----\n{Convert.ToBase64String(Encoding.UTF8.GetBytes(certificate))}\n-----END {kind} FILE-----";
    }
}

internal static class TestJson
{
    internal static JsonObject Claims(TestSigningKey key, TestFileOptions options)
    {
        var issuedAt = options.IssuedAt ?? DateTimeOffset.UtcNow;
        var claims = new JsonObject { ["iat"] = issuedAt.ToUnixTimeSeconds() };
        if (!options.NeverExpires)
        {
            claims["exp"] = (options.ExpiresAt ?? issuedAt + options.Ttl).ToUnixTimeSeconds();
        }

        claims["jti"] = options.Jti ?? Guid.NewGuid().ToString();
        claims["kid"] = options.KeyId ?? key.KeyId;
        return claims;
    }

    /// <summary>RFC 3339 with millisecond precision and a <c>Z</c> offset, the server's spelling.</summary>
    internal static string Rfc3339(DateTimeOffset value) =>
        value.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", System.Globalization.CultureInfo.InvariantCulture);

    internal static string Base64Url(ReadOnlySpan<byte> bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}

using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Tamga.Sdk.Crypto;
using Tamga.Sdk.Offline;

namespace Tamga.Sdk.Testing;

/// <summary>What a bundle built by <see cref="TestOfflineBundles"/> carries. Everything not named here comes from the request.</summary>
/// <remarks><b>TEST ONLY.</b> See <see cref="TestSigningKey"/>: never ship a test public key or use it with real data.</remarks>
public sealed record TestOfflineBundleOptions
{
    // The generated ToString would print the licence key (and the inner files); a test log is still a log.
    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("LicenseKey = ***, LicenseId = ").Append(LicenseId).Append(", MachineId = ").Append(MachineId).Append(", Jti = ").Append(Jti);
        return true;
    }

    /// <summary>The licence key the inner files are encrypted under. Default <see cref="TestDefaults.LicenseKey"/>.</summary>
    public string LicenseKey { get; init; } = TestDefaults.LicenseKey;

    /// <summary>The licence the bundle is for.</summary>
    public Guid LicenseId { get; init; } = TestDefaults.LicenseId;

    /// <summary>The machine (seat) the bundle is for.</summary>
    public Guid MachineId { get; init; } = TestDefaults.MachineId;

    /// <summary>The policy of the inner files.</summary>
    public Guid PolicyId { get; init; } = TestDefaults.PolicyId;

    /// <summary>The bundle's <c>iat</c> (and the inner files'). Default: now.</summary>
    public DateTimeOffset? IssuedAt { get; init; }

    /// <summary>How long after <see cref="IssuedAt"/> the bundle expires. Default one hour.</summary>
    public TimeSpan Ttl { get; init; } = TestDefaults.Ttl;

    /// <summary>Issue a bundle with no <c>exp</c>.</summary>
    public bool NeverExpires { get; init; }

    /// <summary>The bundle's <c>jti</c>. Default: a fresh GUID.</summary>
    public string? Jti { get; init; }

    /// <summary>Overrides the <c>kid</c> in the bundle's <c>meta</c>.</summary>
    public string? KeyId { get; init; }

    /// <summary>The key the inner files are signed with. Default: the key that signs the bundle.</summary>
    public TestSigningKey? FilesKey { get; init; }

    /// <summary>Use this licence file instead of building one.</summary>
    public string? LicenseFile { get; init; }

    /// <summary>Use this machine file instead of building one.</summary>
    public string? MachineFile { get; init; }

    /// <summary>Overrides the <c>request_nonce</c> the bundle echoes (default: the request's).</summary>
    public string? RequestNonce { get; init; }

    /// <summary>Overrides the <c>request_digest</c> the bundle echoes (default: the SHA-256 of the request text).</summary>
    public string? RequestDigest { get; init; }

    /// <summary>Overrides the <c>kind</c> the bundle answers with (default: the request's).</summary>
    public string? Kind { get; init; }

    /// <summary>Edits the signed payload (<c>{data, meta}</c>) just before it is signed.</summary>
    public Action<JsonObject>? Customize { get; init; }
}

/// <summary>
/// Builds <c>.tamga</c> offline bundles the way the server does, for unit tests of an application that uses
/// <see cref="OfflineActivator"/>: a bundle is signed with ML-DSA-87 under the offline-bundle context, and carries an encrypted
/// licence file and machine file.
/// </summary>
/// <remarks><b>TEST ONLY.</b> A key made by <see cref="TestSigningKey"/> must never be pinned in a build that ships.</remarks>
public static class TestOfflineBundles
{
    /// <summary>
    /// Answers <paramref name="requestText"/> (the <c>tor1.</c> text of <see cref="OfflineRequest.Text"/>) with a bundle signed by
    /// <paramref name="key"/>: account, product, fingerprint, nonce and digest are copied from the request.
    /// </summary>
    /// <exception cref="ArgumentException">The text is not an activate or renew request.</exception>
    public static string Bundle(TestSigningKey key, string requestText, TestOfflineBundleOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(requestText);
        options ??= new TestOfflineBundleOptions();

        var request = ParseRequest(requestText);
        var kind = options.Kind ?? request.Kind;
        var issuedAt = options.IssuedAt ?? DateTimeOffset.UtcNow;
        var jti = options.Jti ?? Guid.NewGuid().ToString("D");
        var filesKey = options.FilesKey ?? key;

        var license = options.LicenseFile ?? TestOfflineFiles.EncryptedLicenseFile(filesKey, new TestLicenseOptions
        {
            LicenseKey = options.LicenseKey,
            LicenseId = options.LicenseId,
            PolicyId = options.PolicyId,
            ProductId = Guid.Parse(request.ProductId),
            IssuedAt = issuedAt,
            Ttl = options.Ttl,
            NeverExpires = options.NeverExpires,
        });
        var machine = options.MachineFile ?? TestOfflineFiles.EncryptedMachineFile(filesKey, new TestMachineOptions
        {
            LicenseKey = options.LicenseKey,
            LicenseId = options.LicenseId,
            MachineId = options.MachineId,
            PolicyId = options.PolicyId,
            Fingerprint = request.Fingerprint,
            IssuedAt = issuedAt,
            Ttl = options.Ttl,
            NeverExpires = options.NeverExpires,
        });

        var meta = new JsonObject { ["iat"] = issuedAt.ToUnixTimeSeconds() };
        if (!options.NeverExpires)
        {
            meta["exp"] = (issuedAt + options.Ttl).ToUnixTimeSeconds();
        }

        meta["jti"] = jti;
        meta["kid"] = options.KeyId ?? key.KeyId;
        var root = new JsonObject
        {
            ["data"] = new JsonObject
            {
                ["type"] = "offline-bundles",
                ["id"] = jti,
                ["attributes"] = new JsonObject
                {
                    ["kind"] = kind,
                    ["account_id"] = request.AccountId,
                    ["product_id"] = request.ProductId,
                    ["license_id"] = options.LicenseId.ToString("D"),
                    ["machine_id"] = options.MachineId.ToString("D"),
                    ["fingerprint"] = request.Fingerprint,
                    ["request_nonce"] = options.RequestNonce ?? request.Nonce,
                    ["request_digest"] = options.RequestDigest ?? Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes(requestText))).ToLowerInvariant(),
                    ["license_file"] = license,
                    ["machine_file"] = machine,
                },
            },
            ["meta"] = meta,
        };
        options.Customize?.Invoke(root);
        return Armour(key, root.ToJsonString());
    }

    /// <summary>Signs an arbitrary payload JSON into a bundle envelope, for tests of a malformed but validly signed bundle.</summary>
    public static string Sign(TestSigningKey key, string payloadJson)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(payloadJson);
        return Armour(key, payloadJson);
    }

    private static string Armour(TestSigningKey key, string payloadJson)
    {
        var enc = Convert.ToBase64String(Encoding.UTF8.GetBytes(payloadJson));
        var signature = Convert.ToBase64String(key.Sign(Encoding.UTF8.GetBytes(enc), SigningContext.OfflineBundle));
        var envelope = new JsonObject { ["enc"] = enc, ["sig"] = signature, ["alg"] = "base64+ml-dsa-87" }.ToJsonString();
        return $"-----BEGIN TAMGA OFFLINE BUNDLE-----\n{Convert.ToBase64String(Encoding.UTF8.GetBytes(envelope))}\n-----END TAMGA OFFLINE BUNDLE-----\n";
    }

    private static (string Kind, string AccountId, string ProductId, string Fingerprint, string Nonce) ParseRequest(string text)
    {
        const string Prefix = "tor1.";
        if (!text.StartsWith(Prefix, StringComparison.Ordinal) || !OfflineBase64Url.TryDecode(text[Prefix.Length..], out var bytes))
        {
            throw new ArgumentException("The text is not a tor1 offline request.", nameof(text));
        }

        var payload = JsonNode.Parse(bytes)?.AsObject() ?? throw new ArgumentException("The request payload is not an object.", nameof(text));
        var kind = (string?)payload["kind"];
        if (kind is not ("activate" or "renew"))
        {
            throw new ArgumentException("Only an activate or renew request is answered with a bundle.", nameof(text));
        }

        return (kind, (string)payload["account_id"]!, (string)payload["product_id"]!, (string)payload["fingerprint"]!, (string)payload["nonce"]!);
    }
}

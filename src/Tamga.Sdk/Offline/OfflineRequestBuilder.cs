using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Tamga.Sdk.Offline;

/// <summary>The members of a <c>tor1</c> payload before encoding; ids are text so that a malformed one can be refused.</summary>
internal sealed record OfflineRequestFields
{
    public required OfflineRequestKind Kind { get; init; }

    public required string AccountId { get; init; }

    public required string ProductId { get; init; }

    public string? LicenseId { get; init; }

    public string? MachineId { get; init; }

    public required string Fingerprint { get; init; }

    public required string Scheme { get; init; }

    public string? Source { get; init; }

    public OfflineMachineInfo Machine { get; init; } = new();

    public required string Nonce { get; init; }

    public required long Iat { get; init; }

    public required string Sdk { get; init; }
}

internal readonly record struct BuiltOfflineRequest(string Text, string Digest);

/// <summary>
/// Builds the <c>tor1</c> request text of <c>docs/sdk.md</c> section 19.2. The payload JSON is written by hand,
/// member by member in wire order, for two reasons: the order is part of the contract (a serializer that sorts
/// or reorders would change the text, and its SHA-256 is the digest the bundle echoes), and the escaping must
/// match the server's (<c>serde_json</c>: only the quote, the backslash and C0 controls are escaped, everything
/// else is raw UTF-8). It also keeps the type free of reflection.
/// </summary>
internal static class OfflineRequestBuilder
{
    internal const string Prefix = "tor1.";
    internal const int MaxTextBytes = 1536;
    internal const int NonceBytes = 32;
    internal const int MaxFingerprintBytes = 255;
    internal const int MaxTextMemberBytes = 255;
    internal const int MaxLabelBytes = 64;
    internal const int MaxSdkBytes = 64;

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    public static BuiltOfflineRequest Build(OfflineRequestFields fields)
    {
        Validate(fields);

        var json = new StringBuilder(512);
        json.Append("{\"v\":1");
        Member(json, "kind", KindName(fields.Kind));
        Member(json, "account_id", fields.AccountId);
        Member(json, "product_id", fields.ProductId);
        NullableMember(json, "license_id", fields.LicenseId);
        NullableMember(json, "machine_id", fields.MachineId);
        Member(json, "fingerprint", fields.Fingerprint);

        json.Append(",\"fingerprint_meta\":{\"scheme\":");
        AppendString(json, fields.Scheme);
        if (fields.Source is not null)
        {
            json.Append(",\"source\":");
            AppendString(json, fields.Source);
        }

        json.Append('}');
        AppendMachine(json, fields.Machine);
        Member(json, "nonce", fields.Nonce);
        json.Append(",\"iat\":").Append(fields.Iat.ToString(CultureInfo.InvariantCulture));
        Member(json, "sdk", fields.Sdk);
        json.Append('}');

        var text = Prefix + OfflineBase64Url.Encode(StrictUtf8.GetBytes(json.ToString()));
        if (text.Length > MaxTextBytes)
        {
            throw new OfflineRequestTooLargeException(text.Length);
        }

        return new BuiltOfflineRequest(text, Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes(text))).ToLowerInvariant());
    }

    public static string KindName(OfflineRequestKind kind) => kind switch
    {
        OfflineRequestKind.Activate => "activate",
        OfflineRequestKind.Renew => "renew",
        OfflineRequestKind.Deactivate => "deactivate",
        _ => throw new OfflineConfigurationException($"Unknown offline request kind {(int)kind}."),
    };

    public static string NewNonce() => OfflineBase64Url.Encode(RandomNumberGenerator.GetBytes(NonceBytes));

    public static string FileName(OfflineRequestKind kind, string fingerprint) =>
        $"tamga-{KindName(kind)}-{Convert.ToHexString(SHA256.HashData(StrictUtf8.GetBytes(fingerprint)).AsSpan(0, 4)).ToLowerInvariant()}.req";

    public static bool IsCanonicalUuid(string? value)
    {
        if (value is null || value.Length != 36)
        {
            return false;
        }

        for (var i = 0; i < value.Length; i++)
        {
            var c = value[i];
            var isDash = i is 8 or 13 or 18 or 23;
            if (isDash ? c != '-' : !(c is (>= '0' and <= '9') or (>= 'a' and <= 'f')))
            {
                return false;
            }
        }

        return true;
    }

    private static void Validate(OfflineRequestFields f)
    {
        switch (f.Kind)
        {
            case OfflineRequestKind.Activate:
                if (f.MachineId is not null)
                {
                    throw Invalid("an activate request carries no machine_id");
                }

                break;
            case OfflineRequestKind.Renew:
            case OfflineRequestKind.Deactivate:
                if (f.LicenseId is null || f.MachineId is null)
                {
                    throw Invalid($"a {KindName(f.Kind)} request needs license_id and machine_id");
                }

                break;
            default:
                throw Invalid($"unknown request kind {(int)f.Kind}");
        }

        RequireUuid("account_id", f.AccountId);
        RequireUuid("product_id", f.ProductId);
        if (f.LicenseId is not null)
        {
            RequireUuid("license_id", f.LicenseId);
        }

        if (f.MachineId is not null)
        {
            RequireUuid("machine_id", f.MachineId);
        }

        CheckFingerprint(f.Fingerprint, f.Scheme, f.Source);

        if (!IsCanonicalNonce(f.Nonce))
        {
            throw Invalid("the nonce must be 32 bytes, canonical base64url without padding");
        }

        CheckSdk(f.Sdk);

        var m = f.Machine;
        CheckText("machine.name", m.Name, MaxTextMemberBytes, optional: true);
        CheckText("machine.hostname", m.Hostname, MaxTextMemberBytes, optional: true);
        CheckText("machine.platform", m.Platform, MaxTextMemberBytes, optional: true);
        if (m.Cores is < 0 || m.Memory is < 0 || m.Disk is < 0)
        {
            throw Invalid("machine cores, memory and disk cannot be negative");
        }
    }

    /// <summary>The fingerprint rule (1 to 255 UTF-8 bytes, no U+0000) and the free-text rule for its scheme and source.</summary>
    internal static void CheckFingerprint(string fingerprint, string scheme, string? source)
    {
        var fingerprintBytes = Utf8Length(fingerprint, "the fingerprint");
        if (fingerprintBytes is < 1 or > MaxFingerprintBytes || fingerprint.Contains('\0'))
        {
            throw Invalid($"the fingerprint must be 1 to {MaxFingerprintBytes} bytes of UTF-8 without U+0000");
        }

        CheckText("fingerprint_meta.scheme", scheme, MaxLabelBytes, optional: false);
        if (source is not null)
        {
            CheckText("fingerprint_meta.source", source, MaxLabelBytes, optional: false);
        }
    }

    private static void CheckSdk(string sdk)
    {
        CheckText("sdk", sdk, MaxSdkBytes, optional: false);
        var slash = sdk.IndexOf('/', StringComparison.Ordinal);
        if (slash < 0 || IsBlank(sdk[..slash]) || IsBlank(sdk[(slash + 1)..]))
        {
            throw Invalid("the sdk member must be <name>/<version> with a non-whitespace character in both parts");
        }
    }

    // The free-text rule of the request format: valid text of 1 to `maxBytes` bytes that is not whitespace only
    // and holds no character of the Unicode general categories Cc, Cf, Zl or Zp.
    private static void CheckText(string name, string? value, int maxBytes, bool optional)
    {
        if (value is null)
        {
            if (optional)
            {
                return;
            }

            throw Invalid($"{name} is required");
        }

        var bytes = Utf8Length(value, name);
        if (bytes < 1 || bytes > maxBytes)
        {
            throw Invalid($"{name} must be 1 to {maxBytes} bytes");
        }

        foreach (var rune in value.EnumerateRunes())
        {
            if (Rune.GetUnicodeCategory(rune) is UnicodeCategory.Control or UnicodeCategory.Format
                or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator)
            {
                throw Invalid($"{name} must not contain control, format or separator characters");
            }
        }

        if (IsBlank(value))
        {
            throw Invalid($"{name} must not be whitespace only");
        }
    }

    private static bool IsBlank(string value)
    {
        foreach (var rune in value.EnumerateRunes())
        {
            if (!Rune.IsWhiteSpace(rune))
            {
                return false;
            }
        }

        return true;
    }

    private static int Utf8Length(string value, string name)
    {
        try
        {
            return StrictUtf8.GetByteCount(value);
        }
        catch (EncoderFallbackException)
        {
            throw Invalid($"{name} is not valid Unicode text");
        }
    }

    private static bool IsCanonicalNonce(string nonce) =>
        OfflineBase64Url.TryDecode(nonce, out var raw) && raw.Length == NonceBytes;

    private static void RequireUuid(string name, string value)
    {
        if (!IsCanonicalUuid(value))
        {
            throw Invalid($"{name} must be a lower-case canonical UUID");
        }
    }

    private static OfflineConfigurationException Invalid(string detail) => new($"The offline request cannot be built: {detail}.");

    private static void Member(StringBuilder json, string name, string value)
    {
        json.Append(",\"").Append(name).Append("\":");
        AppendString(json, value);
    }

    private static void NullableMember(StringBuilder json, string name, string? value)
    {
        if (value is null)
        {
            json.Append(",\"").Append(name).Append("\":null");
            return;
        }

        Member(json, name, value);
    }

    private static void AppendMachine(StringBuilder json, OfflineMachineInfo machine)
    {
        json.Append(",\"machine\":{");
        var first = true;

        void Separator()
        {
            if (!first)
            {
                json.Append(',');
            }

            first = false;
        }

        void Text(string name, string? value)
        {
            if (value is null)
            {
                return;
            }

            Separator();
            json.Append('"').Append(name).Append("\":");
            AppendString(json, value);
        }

        void Number(string name, long? value)
        {
            if (value is null)
            {
                return;
            }

            Separator();
            json.Append('"').Append(name).Append("\":").Append(value.Value.ToString(CultureInfo.InvariantCulture));
        }

        Text("name", machine.Name);
        Text("hostname", machine.Hostname);
        Text("platform", machine.Platform);
        Number("cores", machine.Cores);
        Number("memory", machine.Memory);
        Number("disk", machine.Disk);
        json.Append('}');
    }

    // serde_json's escaping: the quote, the backslash and the C0 controls; every other character is written raw. The fingerprint
    // may hold control characters (only U+0000 is refused), so every case here is reachable.
    private static void AppendString(StringBuilder json, string value)
    {
        json.Append('"');
        foreach (var c in value)
        {
            switch (c)
            {
                case '"': json.Append("\\\""); break;
                case '\\': json.Append("\\\\"); break;
                case '\n': json.Append("\\n"); break;
                case '\r': json.Append("\\r"); break;
                case '\t': json.Append("\\t"); break;
                case '\b': json.Append("\\b"); break;
                case '\f': json.Append("\\f"); break;
                case < ' ': json.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture)); break;
                default: json.Append(c); break;
            }
        }

        json.Append('"');
    }
}

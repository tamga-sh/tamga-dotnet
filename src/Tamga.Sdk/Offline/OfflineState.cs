using System.Buffers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Tamga.Sdk.Crypto;

namespace Tamga.Sdk.Offline;

/// <summary>An activation or renewal request waiting for its bundle; <see cref="Text"/> is kept so it can be shown again after a restart.</summary>
internal sealed record PendingOfflineRequest(OfflineRequestKind Kind, string Nonce, string Digest, string Text, long Created);

/// <summary>A deactivation request that still has to reach the server, keyed by the <c>jti</c> of the bundle it released.</summary>
internal sealed record StoredOfflineReceipt(string Jti, string Text, string LicenseId, string MachineId, long Created);

/// <summary>The bundle in force, kept as its signed text so every start verifies it again instead of trusting a stored verdict.</summary>
internal sealed record InstalledOfflineBundle(string Bundle, string Jti, string LicenseId, string MachineId, long Iat, long Exp);

/// <summary>
/// The plaintext of the sealed state record. Its layout is private to this SDK: every SDK seals its own and nothing
/// reads it across languages.
/// </summary>
internal sealed record OfflineStateRecord
{
    internal const int Version = 1;
    internal const int MaxTombstones = 16;
    internal const int MaxReceipts = 16;
    internal const long PendingMaxAgeSeconds = 30L * 24 * 3600;
    internal const long PendingFutureSlackSeconds = 300;
    internal const long ReceiptMaxAgeSeconds = 7L * 24 * 3600;

    public PendingOfflineRequest? Pending { get; init; }

    public IReadOnlyList<StoredOfflineReceipt> Receipts { get; init; } = [];

    public InstalledOfflineBundle? Installed { get; init; }

    public IReadOnlyList<string> Tombstones { get; init; } = [];

    public long HighWater { get; init; }

    public ulong Writes { get; init; }

    /// <summary>
    /// The pending request, unless it has waited longer than the server accepts one for (30 days) or was made more than
    /// 300 seconds ahead of <paramref name="now"/> (a clock that ran ahead must not leave a request that blocks every later import).
    /// </summary>
    public PendingOfflineRequest? LivePending(long now) =>
        Pending is { } pending && now - pending.Created <= PendingMaxAgeSeconds && pending.Created - now <= PendingFutureSlackSeconds ? pending : null;

    public OfflineStateRecord WithTombstone(string jti)
    {
        var tombstones = new List<string>(Tombstones) { jti };
        if (tombstones.Count > MaxTombstones)
        {
            tombstones.RemoveRange(0, tombstones.Count - MaxTombstones);
        }

        return this with { Tombstones = tombstones };
    }

    public bool HasTombstone(string jti) => Tombstones.Any(t => OfflineText.ConstantTimeEquals(t, jti));
}

/// <summary>
/// Seals and opens the record with AES-256-GCM under a key derived from the licence key (<c>docs/sdk.md</c> section
/// 19.5), so the file is useless without it and cannot be edited, nor moved to another account, product or machine.
/// </summary>
internal sealed class OfflineStateSealer(string licenseKey, string accountId, string productId, string fingerprint)
{
    private const int NonceLength = AesGcmCipher.NonceLength;
    private static readonly byte[] Aad = Encoding.ASCII.GetBytes("tamga-offline-state/v1");

    public byte[] Seal(OfflineStateRecord state)
    {
        var plain = OfflineStateJson.Write(state);
        var key = Hkdf.DeriveOfflineStateKey(licenseKey, accountId, productId, fingerprint);
        try
        {
            var nonce = RandomNumberGenerator.GetBytes(NonceLength);
            var (ciphertext, tag) = AesGcmCipher.Seal(key, nonce, plain, Aad);
            return [.. nonce, .. ciphertext, .. tag];
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    /// <summary>Opens a record. Every failure is <see cref="StateTamperedException"/>: a damaged file and a forged one are the same thing to the caller.</summary>
    public OfflineStateRecord Open(byte[] blob)
    {
        if (blob.Length < NonceLength + AesGcmCipher.TagLength)
        {
            throw new StateTamperedException("the record is too short");
        }

        var key = Hkdf.DeriveOfflineStateKey(licenseKey, accountId, productId, fingerprint);
        byte[] plain;
        try
        {
            var ciphertext = blob.AsSpan(NonceLength, blob.Length - NonceLength - AesGcmCipher.TagLength);
            plain = AesGcmCipher.Open(key, blob.AsSpan(0, NonceLength), ciphertext, blob.AsSpan(blob.Length - AesGcmCipher.TagLength), Aad);
        }
        catch (CryptographicException)
        {
            throw new StateTamperedException("the record does not open");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }

        try
        {
            return OfflineStateJson.Read(plain);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }
}

/// <summary>Hand-written, reflection-free JSON for <see cref="OfflineStateRecord"/>: strict on read (no unknown or duplicate member, no wrong type).</summary>
internal static class OfflineStateJson
{
    public static byte[] Write(OfflineStateRecord state)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using (var w = new Utf8JsonWriter(buffer))
        {
            w.WriteStartObject();
            w.WriteNumber("v", OfflineStateRecord.Version);
            if (state.Pending is { } p)
            {
                w.WriteStartObject("pending");
                w.WriteString("kind", OfflineRequestBuilder.KindName(p.Kind));
                w.WriteString("nonce", p.Nonce);
                w.WriteString("digest", p.Digest);
                w.WriteString("text", p.Text);
                w.WriteNumber("created", p.Created);
                w.WriteEndObject();
            }

            w.WriteStartArray("receipts");
            foreach (var r in state.Receipts)
            {
                w.WriteStartObject();
                w.WriteString("jti", r.Jti);
                w.WriteString("text", r.Text);
                w.WriteString("license_id", r.LicenseId);
                w.WriteString("machine_id", r.MachineId);
                w.WriteNumber("created", r.Created);
                w.WriteEndObject();
            }

            w.WriteEndArray();
            if (state.Installed is { } i)
            {
                w.WriteStartObject("installed");
                w.WriteString("bundle", i.Bundle);
                w.WriteString("jti", i.Jti);
                w.WriteString("license_id", i.LicenseId);
                w.WriteString("machine_id", i.MachineId);
                w.WriteNumber("iat", i.Iat);
                w.WriteNumber("exp", i.Exp);
                w.WriteEndObject();
            }

            w.WriteStartArray("tombstones");
            foreach (var t in state.Tombstones)
            {
                w.WriteStringValue(t);
            }

            w.WriteEndArray();
            w.WriteNumber("high_water", state.HighWater);
            w.WriteNumber("writes", state.Writes);
            w.WriteEndObject();
        }

        return buffer.WrittenSpan.ToArray();
    }

    public static OfflineStateRecord Read(ReadOnlySpan<byte> json)
    {
        try
        {
            StrictJson.Validate(json);
            using var document = JsonDocument.Parse(json.ToArray());
            return Parse(document.RootElement);
        }
        catch (Exception ex) when (StrictJson.IsInputFailure(ex) || ex is KeyNotFoundException)
        {
            throw new StateTamperedException("the record is malformed");
        }
    }

    private static OfflineStateRecord Parse(JsonElement root)
    {
        Require(root.ValueKind == JsonValueKind.Object);
        var state = new OfflineStateRecord();
        var seenVersion = false;
        foreach (var member in root.EnumerateObject())
        {
            switch (member.Name)
            {
                case "v":
                    Require(member.Value.ValueKind == JsonValueKind.Number && member.Value.TryGetInt32(out var version) && version == OfflineStateRecord.Version);
                    seenVersion = true;
                    break;
                case "pending":
                    state = state with { Pending = member.Value.ValueKind == JsonValueKind.Null ? null : ParsePending(member.Value) };
                    break;
                case "receipts":
                    state = state with { Receipts = ParseReceipts(member.Value) };
                    break;
                case "installed":
                    state = state with { Installed = member.Value.ValueKind == JsonValueKind.Null ? null : ParseInstalled(member.Value) };
                    break;
                case "tombstones":
                    state = state with { Tombstones = ParseStrings(member.Value) };
                    break;
                case "high_water":
                    state = state with { HighWater = Int64(member.Value) };
                    break;
                case "writes":
                    Require(member.Value.ValueKind == JsonValueKind.Number);
                    state = state with { Writes = member.Value.TryGetUInt64(out var writes) ? writes : throw new JsonException("writes is not a count") };
                    break;
                default:
                    throw new JsonException("unknown member");
            }
        }

        Require(seenVersion && state.Receipts.Count <= OfflineStateRecord.MaxReceipts && state.Tombstones.Count <= OfflineStateRecord.MaxTombstones);
        return state;
    }

    private static PendingOfflineRequest ParsePending(JsonElement e)
    {
        var o = Members(e, "kind", "nonce", "digest", "text", "created");
        var kind = Text(o["kind"]) switch
        {
            "activate" => OfflineRequestKind.Activate,
            "renew" => OfflineRequestKind.Renew,
            _ => throw new JsonException("unknown pending kind"),
        };
        return new PendingOfflineRequest(kind, Text(o["nonce"]), Text(o["digest"]), Text(o["text"]), Int64(o["created"]));
    }

    private static List<StoredOfflineReceipt> ParseReceipts(JsonElement e)
    {
        Require(e.ValueKind == JsonValueKind.Array);
        var list = new List<StoredOfflineReceipt>();
        foreach (var item in e.EnumerateArray())
        {
            var o = Members(item, "jti", "text", "license_id", "machine_id", "created");
            list.Add(new StoredOfflineReceipt(Text(o["jti"]), Text(o["text"]), Text(o["license_id"]), Text(o["machine_id"]), Int64(o["created"])));
        }

        return list;
    }

    private static InstalledOfflineBundle ParseInstalled(JsonElement e)
    {
        var o = Members(e, "bundle", "jti", "license_id", "machine_id", "iat", "exp");
        return new InstalledOfflineBundle(Text(o["bundle"]), Text(o["jti"]), Text(o["license_id"]), Text(o["machine_id"]), Int64(o["iat"]), Int64(o["exp"]));
    }

    private static List<string> ParseStrings(JsonElement e)
    {
        Require(e.ValueKind == JsonValueKind.Array);
        return [.. e.EnumerateArray().Select(Text)];
    }

    // An object holding exactly the named members, each once.
    private static Dictionary<string, JsonElement> Members(JsonElement e, params string[] names)
    {
        Require(e.ValueKind == JsonValueKind.Object);
        var found = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        foreach (var member in e.EnumerateObject())
        {
            Require(Array.IndexOf(names, member.Name) >= 0);
            found[member.Name] = member.Value;
        }

        Require(found.Count == names.Length);
        return found;
    }

    private static string Text(JsonElement e)
    {
        Require(e.ValueKind == JsonValueKind.String);
        return e.GetString()!;
    }

    private static long Int64(JsonElement e)
    {
        Require(e.ValueKind == JsonValueKind.Number && e.TryGetInt64(out _));
        return e.GetInt64();
    }

    private static void Require(bool condition)
    {
        if (!condition)
        {
            throw new JsonException("malformed state record");
        }
    }
}

/// <summary>Small text helpers for the offline module.</summary>
internal static class OfflineText
{
    public static bool ConstantTimeEquals(string? a, string? b) =>
        a is not null && b is not null && CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(a), Encoding.UTF8.GetBytes(b));
}

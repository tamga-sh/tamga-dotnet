using System.Buffers;
using System.Text.Json;
using Tamga.Sdk.Models;

namespace Tamga.Sdk;

/// <summary>
/// Builds the <c>metadata.fingerprint</c> object an activation records (§3.9) and merges it into
/// the caller's own metadata. The key is reserved: a caller who already set it gets a usage error,
/// never an overwrite and never a silent drop.
/// </summary>
internal static class FingerprintMetadata
{
    /// <summary>The reserved metadata key.</summary>
    internal const string Key = "fingerprint";

    /// <summary>The request to send for a caller-chosen (<c>custom</c>) fingerprint string.</summary>
    /// <exception cref="ArgumentException">The caller's metadata already holds <see cref="Key"/>.</exception>
    internal static CreateMachineRequest ForCustom(CreateMachineRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        return request with { Metadata = Merge(request.Metadata, Custom()) };
    }

    /// <summary>The request to send for a detected fingerprint: its value is checked against the request's, and the source and strength are recorded.</summary>
    /// <exception cref="ArgumentException">The request's <c>Fingerprint</c> is not the detected value, or the caller's metadata already holds <see cref="Key"/>.</exception>
    internal static CreateMachineRequest ForDetected(CreateMachineRequest request, HardwareFingerprint fingerprint)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(fingerprint);

        // A silent override would let a request that names one string activate under another.
        if (!string.Equals(request.Fingerprint, fingerprint.Value, StringComparison.Ordinal))
        {
            throw new ArgumentException(
                "CreateMachineRequest.Fingerprint must be the detected HardwareFingerprint.Value; the activation records the detected source and strength for exactly that value.",
                nameof(request));
        }

        return request with { Metadata = Merge(request.Metadata, Detected(fingerprint)) };
    }

    /// <summary><c>{"scheme":"tamga-hw-v1","source":"…","strength":"…"}</c>.</summary>
    internal static JsonElement Detected(HardwareFingerprint fingerprint) =>
        Build(HardwareFingerprintWire.Scheme, fingerprint.SourceLabel, fingerprint.StrengthLabel);

    /// <summary>The request to send for an installation identity; its fingerprint must be the identity's.</summary>
    /// <exception cref="ArgumentException">The request's <c>Fingerprint</c> differs, or the caller's metadata already holds <see cref="Key"/>.</exception>
    internal static CreateMachineRequest ForInstallation(CreateMachineRequest request, InstallationIdentity identity)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(identity);
        if (!string.Equals(request.Fingerprint, identity.Fingerprint, StringComparison.Ordinal))
        {
            throw new ArgumentException("CreateMachineRequest.Fingerprint must be InstallationIdentity.Fingerprint.", nameof(request));
        }

        return request with { Metadata = Merge(request.Metadata, Build(InstallationIdentity.SchemeName, InstallationIdentity.SourceName, null)) };
    }

    /// <summary><c>{"scheme":"custom"}</c>.</summary>
    internal static JsonElement Custom() => Build(HardwareFingerprintWire.CustomScheme, null, null);

    private static Dictionary<string, JsonElement> Merge(Dictionary<string, JsonElement>? caller, JsonElement fingerprint)
    {
        // Compared with StringComparer.Ordinal while iterating, never with the caller's own comparer: only
        // the exact key `fingerprint` is reserved, so a dictionary built case-insensitively that holds
        // `Fingerprint` is not refused.
        if (caller is not null && caller.Keys.Any(static k => string.Equals(k, Key, StringComparison.Ordinal)))
        {
            throw new ArgumentException(
                $"The metadata key '{Key}' is reserved: the SDK records the fingerprint's scheme, source and strength there. Use another key.",
                "request");
        }

        // A new dictionary: the caller's is never mutated.
        var merged = caller is null
            ? new Dictionary<string, JsonElement>(StringComparer.Ordinal)
            : new Dictionary<string, JsonElement>(caller, StringComparer.Ordinal);
        merged[Key] = fingerprint;
        return merged;
    }

    // Utf8JsonWriter + JsonDocument.Parse rather than JsonSerializer: no reflection, so it is
    // trimming- and AOT-safe.
    private static JsonElement Build(string scheme, string? source, string? strength)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteString("scheme", scheme);
            if (source is not null)
            {
                writer.WriteString("source", source);
            }

            if (strength is not null)
            {
                writer.WriteString("strength", strength);
            }

            writer.WriteEndObject();
        }

        using var document = JsonDocument.Parse(buffer.WrittenMemory);
        return document.RootElement.Clone();
    }
}

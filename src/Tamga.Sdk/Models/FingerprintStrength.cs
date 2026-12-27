using System.Text.Json;
using System.Text.Json.Serialization;

namespace Tamga.Sdk.Models;

/// <summary>
/// How far a machine's fingerprint can be trusted to identify the hardware, as the <b>server</b>
/// rates it: <c>fingerprint_strength</c> on a machine, <c>fingerprint_min_strength</c> on a policy
/// and <c>filter[fingerprint_strength]</c> on the machine list.
/// </summary>
/// <remarks>
/// <para>
/// Distinct from <see cref="HardwareFingerprintStrength"/>, which is what this SDK
/// <em>claims</em> in <c>metadata.fingerprint</c> when it activates a detected fingerprint. The
/// server does not trust that claim: it rates the machine from the source label alone, in the
/// spelling below. Do not merge the two.
/// </para>
/// <para>
/// This is a value type over the wire string, not an <c>enum</c>, so a level the server adds later
/// keeps its string (<see cref="Value"/>, <see cref="IsKnown"/> is <see langword="false"/>) and
/// never makes a whole <see cref="Machine"/> or <see cref="Policy"/> undecodable. The default value
/// is <see cref="Unreported"/>.
/// </para>
/// <para>
/// There is deliberately no ordering here. Whether a machine is below its policy's minimum is the
/// server's verdict, <see cref="Machine.FingerprintBelowMinimum"/>; a client-side re-derivation
/// would have to guess where an unknown level ranks.
/// </para>
/// </remarks>
[JsonConverter(typeof(FingerprintStrengthConverter))]
public readonly struct FingerprintStrength : IEquatable<FingerprintStrength>
{
    private const string HardwareWire = "HARDWARE";
    private const string HardwareWeakWire = "HARDWARE_WEAK";
    private const string OsInstallWire = "OS_INSTALL";
    private const string InstallationWire = "INSTALLATION";
    private const string CustomWire = "CUSTOM";
    private const string UnreportedWire = "UNREPORTED";

    private readonly string? _value;

    /// <summary>Creates a strength from its wire string. Any string is accepted, so an unrecognised level survives.</summary>
    /// <param name="value">The wire spelling, for example <c>"HARDWARE_WEAK"</c>.</param>
    /// <exception cref="ArgumentNullException"><paramref name="value"/> is <see langword="null"/>.</exception>
    public FingerprintStrength(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        _value = value;
    }

    /// <summary>Wire value <c>HARDWARE</c>: read from firmware or the boot disk (<c>smbios-system-uuid</c>, <c>smbios-serial</c>, <c>platform-uuid</c>, <c>boot-disk-serial</c>).</summary>
    public static FingerprintStrength Hardware => new(HardwareWire);

    /// <summary>Wire value <c>HARDWARE_WEAK</c>: real hardware, but easy to change (<c>permanent-mac</c>).</summary>
    public static FingerprintStrength HardwareWeak => new(HardwareWeakWire);

    /// <summary>Wire value <c>OS_INSTALL</c>: an id the operating system generated at install time (<c>os-machine-id</c>); it survives neither a reinstall nor a cloned disk.</summary>
    public static FingerprintStrength OsInstall => new(OsInstallWire);

    /// <summary>Wire value <c>INSTALLATION</c>: an <see cref="InstallationIdentity"/>; it identifies the installation's data, not the hardware.</summary>
    public static FingerprintStrength Installation => new(InstallationWire);

    /// <summary>Wire value <c>CUSTOM</c>: a fingerprint the vendor chose. The server can say nothing about it.</summary>
    public static FingerprintStrength Custom => new(CustomWire);

    /// <summary>
    /// Wire value <c>UNREPORTED</c>: the activation reported no provenance, or the machine predates
    /// it. Also what a response that lacks the attribute reads as, and the value of
    /// <c>default(FingerprintStrength)</c>.
    /// </summary>
    public static FingerprintStrength Unreported => new(UnreportedWire);

    /// <summary>
    /// The wire spelling (<c>"HARDWARE"</c>, <c>"HARDWARE_WEAK"</c>, <c>"OS_INSTALL"</c>, <c>"INSTALLATION"</c>,
    /// <c>"CUSTOM"</c>, <c>"UNREPORTED"</c>), or the unrecognised string itself. This is what
    /// <c>filter[fingerprint_strength]</c> takes.
    /// </summary>
    public string Value => _value ?? UnreportedWire;

    /// <summary><see langword="true"/> when this is one of the six levels this SDK knows; <see langword="false"/> for a level a newer server added.</summary>
    public bool IsKnown => Value is HardwareWire or HardwareWeakWire or OsInstallWire or InstallationWire or CustomWire or UnreportedWire;

    /// <inheritdoc />
    public bool Equals(FingerprintStrength other) => string.Equals(Value, other.Value, StringComparison.Ordinal);

    /// <inheritdoc />
    public override bool Equals(object? obj) => obj is FingerprintStrength other && Equals(other);

    /// <inheritdoc />
    public override int GetHashCode() => StringComparer.Ordinal.GetHashCode(Value);

    /// <summary>Returns <see cref="Value"/>.</summary>
    public override string ToString() => Value;

    /// <summary>Ordinal equality of the wire strings.</summary>
    public static bool operator ==(FingerprintStrength left, FingerprintStrength right) => left.Equals(right);

    /// <summary>Ordinal inequality of the wire strings.</summary>
    public static bool operator !=(FingerprintStrength left, FingerprintStrength right) => !left.Equals(right);
}

/// <summary>
/// Converts <see cref="FingerprintStrength"/> to and from its wire string. Lenient on VALUES (any
/// string decodes, keeping its spelling); a JSON <c>null</c> reads as
/// <see cref="FingerprintStrength.Unreported"/>, and a non-string token is a <see cref="JsonException"/>.
/// </summary>
public sealed class FingerprintStrengthConverter : JsonConverter<FingerprintStrength>
{
    /// <summary>Whether a JSON <c>null</c> reaches <see cref="Read"/>: it does, so it can read as <see cref="FingerprintStrength.Unreported"/>.</summary>
    public override bool HandleNull => true;

    /// <summary>Deserializes the wire string into a <see cref="FingerprintStrength"/>.</summary>
    public override FingerprintStrength Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        return reader.TokenType switch
        {
            JsonTokenType.String => new FingerprintStrength(reader.GetString()!),
            JsonTokenType.Null => FingerprintStrength.Unreported,
            _ => throw new JsonException($"A fingerprint strength must be a JSON string, not {reader.TokenType}."),
        };
    }

    /// <summary>Serializes the <see cref="FingerprintStrength"/> as its wire string.</summary>
    public override void Write(Utf8JsonWriter writer, FingerprintStrength value, JsonSerializerOptions options)
        => writer.WriteStringValue(value.Value);
}

using System.Text;

namespace Tamga.Sdk;

/// <summary>Where a hardware fingerprint's value was read from. One source per fingerprint, never a hash of several.</summary>
/// <remarks>The wire label of each member is stable and is what <see cref="HardwareFingerprintWire.Label(HardwareFingerprintSource)"/> returns.</remarks>
public enum HardwareFingerprintSource
{
    /// <summary><c>smbios-system-uuid</c> — the SMBIOS system UUID. Windows by default; on Linux only when pinned (root-only file).</summary>
    SmbiosSystemUuid,

    /// <summary><c>smbios-serial</c> — the SMBIOS system serial, then the baseboard serial (Windows); <c>IOPlatformSerialNumber</c> (macOS); pinned only on Linux.</summary>
    SmbiosSerial,

    /// <summary><c>platform-uuid</c> — macOS <c>IOPlatformUUID</c>.</summary>
    PlatformUuid,

    /// <summary><c>boot-disk-serial</c> — the serial of the physical disk behind the system volume (Linux, Windows).</summary>
    BootDiskSerial,

    /// <summary><c>permanent-mac</c> — the lowest-sorting permanent hardware MAC address (Linux, Windows). Weak: it changes with the NIC.</summary>
    PermanentMac,

    /// <summary><c>os-machine-id</c> — an OS-install id (<c>/etc/machine-id</c>, <c>MachineGuid</c>). Copied with a disk image; refused unless the caller opts in.</summary>
    OsMachineId,
}

/// <summary>How strongly a source ties a fingerprint to physical hardware.</summary>
public enum HardwareFingerprintStrength
{
    /// <summary><c>hardware</c> — a platform or firmware identifier.</summary>
    Hardware,

    /// <summary><c>hardware-weak</c> — a hardware identifier that routinely changes (a NIC address).</summary>
    HardwareWeak,

    /// <summary><c>os-install</c> — an identifier the operating system wrote at install time; a disk image copies it.</summary>
    OsInstall,
}

/// <summary>Why one source could not produce a value. The wire strings are stable.</summary>
public enum HardwareFingerprintUnavailableReason
{
    /// <summary><c>not-on-this-platform</c> — the source does not exist on this OS.</summary>
    NotOnThisPlatform,

    /// <summary><c>permission-denied</c> — the OS refused the read.</summary>
    PermissionDenied,

    /// <summary><c>missing</c> — the source exists, but this machine has no value.</summary>
    Missing,

    /// <summary><c>placeholder</c> — the value is a known filler such as <c>To be filled by O.E.M.</c>.</summary>
    Placeholder,

    /// <summary><c>io-error</c> — any other OS error; <see cref="HardwareFingerprintUnavailable.OsErrorCode"/> carries its code.</summary>
    IoError,
}

/// <summary>The stable wire strings of <see cref="HardwareFingerprintSource"/>, <see cref="HardwareFingerprintStrength"/> and <see cref="HardwareFingerprintUnavailableReason"/>.</summary>
public static class HardwareFingerprintWire
{
    /// <summary>The scheme string written into activation metadata and into the hash input.</summary>
    public const string Scheme = "tamga-hw-v1";

    /// <summary>The scheme string written into activation metadata for a caller-chosen (<see cref="MachineFingerprint.Compute(IEnumerable{KeyValuePair{string, string}})"/>) fingerprint.</summary>
    public const string CustomScheme = "custom";

    /// <summary>The wire label of <paramref name="source"/>, e.g. <c>boot-disk-serial</c>.</summary>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="source"/> is not a defined member.</exception>
    public static string Label(HardwareFingerprintSource source) => source switch
    {
        HardwareFingerprintSource.SmbiosSystemUuid => "smbios-system-uuid",
        HardwareFingerprintSource.SmbiosSerial => "smbios-serial",
        HardwareFingerprintSource.PlatformUuid => "platform-uuid",
        HardwareFingerprintSource.BootDiskSerial => "boot-disk-serial",
        HardwareFingerprintSource.PermanentMac => "permanent-mac",
        HardwareFingerprintSource.OsMachineId => "os-machine-id",
        _ => throw new ArgumentOutOfRangeException(nameof(source), "Not a defined hardware fingerprint source."),
    };

    /// <summary>The wire string of <paramref name="strength"/>.</summary>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="strength"/> is not a defined member.</exception>
    public static string Label(HardwareFingerprintStrength strength) => strength switch
    {
        HardwareFingerprintStrength.Hardware => "hardware",
        HardwareFingerprintStrength.HardwareWeak => "hardware-weak",
        HardwareFingerprintStrength.OsInstall => "os-install",
        _ => throw new ArgumentOutOfRangeException(nameof(strength), "Not a defined hardware fingerprint strength."),
    };

    /// <summary>The wire string of <paramref name="reason"/>.</summary>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="reason"/> is not a defined member.</exception>
    public static string Label(HardwareFingerprintUnavailableReason reason) => reason switch
    {
        HardwareFingerprintUnavailableReason.NotOnThisPlatform => "not-on-this-platform",
        HardwareFingerprintUnavailableReason.PermissionDenied => "permission-denied",
        HardwareFingerprintUnavailableReason.Missing => "missing",
        HardwareFingerprintUnavailableReason.Placeholder => "placeholder",
        HardwareFingerprintUnavailableReason.IoError => "io-error",
        _ => throw new ArgumentOutOfRangeException(nameof(reason), "Not a defined hardware fingerprint unavailable reason."),
    };

    /// <summary>The strength a value read from <paramref name="source"/> carries.</summary>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="source"/> is not a defined member.</exception>
    public static HardwareFingerprintStrength StrengthOf(HardwareFingerprintSource source) => source switch
    {
        HardwareFingerprintSource.SmbiosSystemUuid or
        HardwareFingerprintSource.SmbiosSerial or
        HardwareFingerprintSource.PlatformUuid or
        HardwareFingerprintSource.BootDiskSerial => HardwareFingerprintStrength.Hardware,
        HardwareFingerprintSource.PermanentMac => HardwareFingerprintStrength.HardwareWeak,
        HardwareFingerprintSource.OsMachineId => HardwareFingerprintStrength.OsInstall,
        _ => throw new ArgumentOutOfRangeException(nameof(source), "Not a defined hardware fingerprint source."),
    };
}

/// <summary>How <see cref="MachineFingerprint.Detect(Guid, HardwareFingerprintOptions?)"/> chooses among sources.</summary>
public sealed record HardwareFingerprintOptions
{
    /// <summary>
    /// Pins the sources: only these are tried, in this order, replacing the platform default order.
    /// <see langword="null"/> (the default) uses the default order.
    /// </summary>
    /// <remarks>
    /// This is how a root Linux service picks <see cref="HardwareFingerprintSource.SmbiosSystemUuid"/>,
    /// which the Linux default order never uses because it is readable by root only. The recommended
    /// practice is to store the first activation's <see cref="HardwareFingerprint.Source"/> and pin
    /// to it from then on, so a disk that later gains a serial cannot silently change the fingerprint.
    /// </remarks>
    public IReadOnlyList<HardwareFingerprintSource>? Sources { get; init; }

    /// <summary>
    /// Allows <see cref="HardwareFingerprintSource.OsMachineId"/>. Default <see langword="false"/>:
    /// an OS-install id is copied by a plain disk image, so two clones would share one fingerprint.
    /// </summary>
    public bool AllowOsInstallIds { get; init; }
}

/// <summary>One source that was tried and could not produce a value, and why.</summary>
/// <param name="Source">The source that was tried.</param>
/// <param name="Reason">Why it produced nothing.</param>
/// <param name="OsErrorCode">The OS error code for <see cref="HardwareFingerprintUnavailableReason.IoError"/>; never a value read from the machine.</param>
public sealed record HardwareFingerprintUnavailable(
    HardwareFingerprintSource Source,
    HardwareFingerprintUnavailableReason Reason,
    int? OsErrorCode = null)
{
    /// <summary>The <c>source: reason</c> form used in exception messages and by the example program, e.g. <c>boot-disk-serial: missing</c>.</summary>
    public override string ToString() =>
        OsErrorCode is { } code
            ? $"{HardwareFingerprintWire.Label(Source)}: {HardwareFingerprintWire.Label(Reason)} (os error {code})"
            : $"{HardwareFingerprintWire.Label(Source)}: {HardwareFingerprintWire.Label(Reason)}";
}

/// <summary>
/// A detected hardware fingerprint: a 64-character namespaced SHA-256, and the source and strength
/// it was derived from.
/// </summary>
/// <remarks>
/// The raw identifier (serial, UUID, MAC) never leaves the detecting code: it is not stored on this
/// type, not logged, and not in <see cref="object.ToString"/> or any exception message. Only the
/// namespaced hash does, and the formatted form below omits even that — it shows the source and
/// strength only.
/// </remarks>
public sealed record HardwareFingerprint
{
    /// <summary>Constructs a result. Internal: only <see cref="MachineFingerprint.Detect(Guid, HardwareFingerprintOptions?)"/> mints one.</summary>
    internal HardwareFingerprint(string value, HardwareFingerprintSource source)
    {
        Value = value;
        Source = source;
        Strength = HardwareFingerprintWire.StrengthOf(source);
    }

    /// <summary>The fingerprint to send as <see cref="Models.CreateMachineRequest.Fingerprint"/>: 64 lowercase hex characters.</summary>
    public string Value { get; }

    /// <summary>The source the value was read from. Store its wire label on first activation and pin to it afterwards.</summary>
    public HardwareFingerprintSource Source { get; }

    /// <summary>How strongly <see cref="Source"/> ties the value to hardware.</summary>
    public HardwareFingerprintStrength Strength { get; }

    /// <summary>The wire label of <see cref="Source"/>, e.g. <c>boot-disk-serial</c>.</summary>
    public string SourceLabel => HardwareFingerprintWire.Label(Source);

    /// <summary>The wire string of <see cref="Strength"/>, e.g. <c>hardware-weak</c>.</summary>
    public string StrengthLabel => HardwareFingerprintWire.Label(Strength);

    /// <summary>
    /// The activation metadata for this fingerprint: <c>{"fingerprint":{"scheme":"tamga-hw-v1","source":"…","strength":"…"}}</c>,
    /// a new dictionary on every call, ready to assign to <see cref="Models.CreateMachineRequest.Metadata"/>.
    /// </summary>
    /// <remarks>
    /// The activation helpers add this themselves, so setting it by hand is only needed when you build
    /// the request elsewhere. The key <c>fingerprint</c> is reserved.
    /// </remarks>
    public Dictionary<string, System.Text.Json.JsonElement> ToMetadata() =>
        new(StringComparer.Ordinal) { [FingerprintMetadata.Key] = FingerprintMetadata.Detected(this) };

    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("Source = ").Append(SourceLabel).Append(", Strength = ").Append(StrengthLabel);
        return true;
    }
}

/// <summary>Base type of the client-side failures of hardware fingerprint detection. None carries a raw value read from the machine.</summary>
public abstract class HardwareFingerprintException : Exception
{
    /// <summary>The stable, cross-SDK error code: <c>no-usable-source</c>, <c>invalid-namespace</c> or <c>invalid-options</c>.</summary>
    public string Code { get; }

    /// <summary>Constructs the exception.</summary>
    protected HardwareFingerprintException(string code, string message)
        : base(message) => Code = code;
}

/// <summary>No source produced a usable value. <see cref="Tried"/> lists every source that was tried, with its reason.</summary>
public sealed class NoUsableFingerprintSourceException : HardwareFingerprintException
{
    /// <summary>Constructs the exception.</summary>
    internal NoUsableFingerprintSourceException(IReadOnlyList<HardwareFingerprintUnavailable> tried, string? hint)
        : base("no-usable-source", BuildMessage(tried, hint)) => Tried = tried;

    /// <summary>Every source that was tried, in the order tried, each with the reason it failed. Empty when nothing was tried because the platform has no hardware source.</summary>
    public IReadOnlyList<HardwareFingerprintUnavailable> Tried { get; }

    /// <summary>
    /// <see cref="HardwareFingerprintUnavailableReason.NotOnThisPlatform"/> when <see cref="Tried"/> is
    /// empty (nothing exists to try on this platform); <see langword="null"/> otherwise, because each
    /// entry of <see cref="Tried"/> then carries its own reason.
    /// </summary>
    public HardwareFingerprintUnavailableReason? Reason =>
        Tried.Count == 0 ? HardwareFingerprintUnavailableReason.NotOnThisPlatform : null;

    private static string BuildMessage(IReadOnlyList<HardwareFingerprintUnavailable> tried, string? hint)
    {
        var message = tried.Count == 0
            ? "No hardware fingerprint source is available on this platform (not-on-this-platform)."
            : "No hardware fingerprint source produced a usable value: " + string.Join("; ", tried) + ".";
        return hint is null ? message : message + " " + hint;
    }
}

/// <summary>The namespace is not a UUID in lowercase hyphenated form. A slug is refused: one app using the slug and another the UUID would split one machine into two seats.</summary>
public sealed class InvalidFingerprintNamespaceException : HardwareFingerprintException
{
    /// <summary>Constructs the exception.</summary>
    internal InvalidFingerprintNamespaceException(string message)
        : base("invalid-namespace", message)
    {
    }
}

/// <summary>
/// The options are invalid: a pinned source list that is empty, repeats a source, names an undefined
/// source, or pins <c>os-machine-id</c> without <see cref="HardwareFingerprintOptions.AllowOsInstallIds"/>.
/// Raised before any source is read; never a per-source reason.
/// </summary>
public sealed class InvalidFingerprintOptionsException : HardwareFingerprintException
{
    /// <summary>Constructs the exception.</summary>
    internal InvalidFingerprintOptionsException(string message)
        : base("invalid-options", message)
    {
    }
}

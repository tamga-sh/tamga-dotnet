using System.Diagnostics.CodeAnalysis;

namespace Tamga.Sdk;

/// <summary>The operating-system family the default source order is chosen for.</summary>
internal enum HardwarePlatform
{
    Other,
    Windows,
    MacOs,
    Linux,
    Ios,
    Android,
}

/// <summary>
/// The outcome of reading ONE source: either a normalised value or a reason. The value is the raw
/// identifier, so this type never prints it and never leaves the assembly.
/// </summary>
internal readonly struct SourceRead
{
    private SourceRead(string? value, HardwareFingerprintUnavailableReason reason, int? osErrorCode)
    {
        Value = value;
        Reason = reason;
        OsErrorCode = osErrorCode;
    }

    /// <summary>The normalised, placeholder-checked raw value, or <see langword="null"/> when the read failed.</summary>
    public string? Value { get; }

    /// <summary>Why <see cref="Value"/> is null. Meaningless when it is not.</summary>
    public HardwareFingerprintUnavailableReason Reason { get; }

    /// <summary>The OS error code accompanying <see cref="HardwareFingerprintUnavailableReason.IoError"/>.</summary>
    public int? OsErrorCode { get; }

    [MemberNotNullWhen(true, nameof(Value))]
    public bool IsUsable => Value is not null;

    public static SourceRead Ok(string value) => new(value, default, null);

    public static SourceRead Fail(HardwareFingerprintUnavailableReason reason, int? osErrorCode = null) => new(null, reason, osErrorCode);

    // Deliberately no raw value: a struct's default ToString would be the type name, and this
    // override pins that it can never become the member dump a record would give.
    public override string ToString() => IsUsable ? "SourceRead { usable }" : $"SourceRead {{ {HardwareFingerprintWire.Label(Reason)} }}";
}

/// <summary>Reads one source on the current platform. Implementations never spawn a process and never print a raw value.</summary>
internal interface IHardwareSourceReader
{
    public SourceRead Read(HardwareFingerprintSource source);
}

/// <summary>
/// Chooses and walks the sources: the default order per platform, pinning, the OS-install opt-in,
/// and the first-usable-wins rule. Pure orchestration — no I/O of its own, so it is tested with a
/// fake reader.
/// </summary>
internal static class HardwareDetector
{
    private const string NoSourcesHint =
        "Use MachineFingerprint.Compute with a deployment-chosen id for this environment.";

    private const string OsInstallHint =
        "OS-install ids are refused by default because a disk image copies them; set HardwareFingerprintOptions.AllowOsInstallIds to opt in.";

    /// <summary>The platform this process runs on, as far as the source tables are concerned.</summary>
    public static HardwarePlatform CurrentPlatform =>
        OperatingSystem.IsWindows() ? HardwarePlatform.Windows :
        OperatingSystem.IsMacOS() ? HardwarePlatform.MacOs :
        OperatingSystem.IsLinux() ? HardwarePlatform.Linux :
        OperatingSystem.IsIOS() ? HardwarePlatform.Ios :
        OperatingSystem.IsAndroid() ? HardwarePlatform.Android :
        HardwarePlatform.Other;

    /// <summary>The default order for <paramref name="platform"/>, excluding the OS-install tier (which is appended only on opt-in).</summary>
    public static IReadOnlyList<HardwareFingerprintSource> DefaultOrder(HardwarePlatform platform) => platform switch
    {
        HardwarePlatform.Windows =>
        [
            HardwareFingerprintSource.SmbiosSystemUuid,
            HardwareFingerprintSource.SmbiosSerial,
            HardwareFingerprintSource.BootDiskSerial,
            HardwareFingerprintSource.PermanentMac,
        ],
        HardwarePlatform.MacOs =>
        [
            HardwareFingerprintSource.PlatformUuid,
            HardwareFingerprintSource.SmbiosSerial,
        ],
        HardwarePlatform.Linux =>
        [
            HardwareFingerprintSource.BootDiskSerial,
            HardwareFingerprintSource.PermanentMac,
        ],
        _ => [],
    };

    /// <summary>
    /// Whether <paramref name="source"/> exists on <paramref name="platform"/> at all (contract 3.2). A
    /// source outside this list is <c>not-on-this-platform</c> without ever being read.
    /// </summary>
    public static bool IsImplemented(HardwarePlatform platform, HardwareFingerprintSource source) => platform switch
    {
        HardwarePlatform.Windows => source != HardwareFingerprintSource.PlatformUuid,
        HardwarePlatform.MacOs => source is HardwareFingerprintSource.PlatformUuid or HardwareFingerprintSource.SmbiosSerial,
        HardwarePlatform.Linux => source != HardwareFingerprintSource.PlatformUuid,
        HardwarePlatform.Ios or HardwarePlatform.Android => source == HardwareFingerprintSource.OsMachineId,
        _ => false,
    };

    /// <summary>Runs detection for <paramref name="namespaceUuid"/> and returns the first usable source, or throws.</summary>
    /// <exception cref="InvalidFingerprintNamespaceException"><paramref name="namespaceUuid"/> is not a lowercase hyphenated UUID. Checked first, before the options and before any read.</exception>
    /// <exception cref="InvalidFingerprintOptionsException">A pinned source list is empty, repeats a source, names an undefined source, or pins <c>os-machine-id</c> without opting in. Checked before any read.</exception>
    /// <exception cref="NoUsableFingerprintSourceException">Every source failed.</exception>
    public static HardwareFingerprint Detect(
        string namespaceUuid,
        HardwareFingerprintOptions? options,
        HardwarePlatform platform,
        IHardwareSourceReader reader)
    {
        ArgumentNullException.ThrowIfNull(reader);
        HardwareFingerprintHash.ValidateNamespace(namespaceUuid);

        var allowOsInstall = options?.AllowOsInstallIds ?? false;
        var order = ResolveOrder(options, platform, allowOsInstall);

        var tried = new List<HardwareFingerprintUnavailable>(order.Count);
        foreach (var source in order)
        {
            var read = IsImplemented(platform, source)
                ? ReadGuarded(reader, source)
                : SourceRead.Fail(HardwareFingerprintUnavailableReason.NotOnThisPlatform);
            if (read.IsUsable)
            {
                return new HardwareFingerprint(HardwareFingerprintHash.Compute(namespaceUuid, source, read.Value), source);
            }

            tried.Add(new HardwareFingerprintUnavailable(source, read.Reason, read.OsErrorCode));
        }

        var hint = order.Count == 0 ? NoSourcesHint : allowOsInstall ? null : OsInstallHint;
        throw new NoUsableFingerprintSourceException(tried, hint);
    }

    /// <summary>
    /// One source read, with anything a reader should never throw turned into an <c>io-error</c> attempt: a
    /// missing native library, a missing entry point, or an unexpected exception from the OS layer. The
    /// exception's message is dropped on purpose, so nothing it might carry can reach the result; the
    /// attempt is still listed in <see cref="NoUsableFingerprintSourceException.Tried"/>, never swallowed.
    /// </summary>
    private static SourceRead ReadGuarded(IHardwareSourceReader reader, HardwareFingerprintSource source)
    {
        try
        {
            return reader.Read(source);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return SourceRead.Fail(HardwareFingerprintUnavailableReason.IoError);
        }
    }

    private static List<HardwareFingerprintSource> ResolveOrder(HardwareFingerprintOptions? options, HardwarePlatform platform, bool allowOsInstall)
    {
        if (options?.Sources is { } pinned)
        {
            return ValidatePinned(pinned, allowOsInstall);
        }

        var order = new List<HardwareFingerprintSource>(DefaultOrder(platform));
        if (allowOsInstall && platform != HardwarePlatform.Other)
        {
            order.Add(HardwareFingerprintSource.OsMachineId);
        }

        return order;
    }

    private static List<HardwareFingerprintSource> ValidatePinned(IReadOnlyList<HardwareFingerprintSource> pinned, bool allowOsInstall)
    {
        if (pinned.Count == 0)
        {
            throw new InvalidFingerprintOptionsException("A pinned source list must name at least one source; use null for the default order.");
        }

        var seen = new HashSet<HardwareFingerprintSource>();
        foreach (var source in pinned)
        {
            if (!Enum.IsDefined(source))
            {
                throw new InvalidFingerprintOptionsException("A pinned source is not one of the six defined hardware fingerprint sources.");
            }

            if (!seen.Add(source))
            {
                throw new InvalidFingerprintOptionsException($"Source '{HardwareFingerprintWire.Label(source)}' is pinned more than once.");
            }

            if (source == HardwareFingerprintSource.OsMachineId && !allowOsInstall)
            {
                throw new InvalidFingerprintOptionsException(
                    "Pinning 'os-machine-id' requires HardwareFingerprintOptions.AllowOsInstallIds = true. " + OsInstallHint);
            }
        }

        return [.. pinned];
    }
}

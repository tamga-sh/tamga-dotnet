namespace Tamga.Sdk;

public static partial class MachineFingerprint
{
    /// <summary>
    /// Reads this machine's hardware and returns a fingerprint derived from exactly ONE source, so a
    /// harmless hardware change does not cost a seat. Local only: no network, no process, no cache on disk.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The result is <c>Compute(("scheme","tamga-hw-v1"), ("ns", accountId), ("source", label), ("value", value))</c>:
    /// namespaced by the account UUID, so one machine has the same fingerprint across all of one
    /// vendor's products and a different one for every other vendor. Only that hash leaves this
    /// method; the raw serial, UUID or MAC is not stored, logged or put in any exception message.
    /// </para>
    /// <para>
    /// <b>Default order</b> (first usable source wins): Windows <c>smbios-system-uuid</c>, <c>smbios-serial</c>,
    /// <c>boot-disk-serial</c>, <c>permanent-mac</c>; macOS <c>platform-uuid</c>, <c>smbios-serial</c>;
    /// Linux <c>boot-disk-serial</c>, <c>permanent-mac</c>. <c>os-machine-id</c> (copied by a disk image)
    /// is used only with <see cref="HardwareFingerprintOptions.AllowOsInstallIds"/>. Linux never reads the
    /// SMBIOS UUID by default, because only root can: a root run and a user run must agree. A root
    /// service pins it with <see cref="HardwareFingerprintOptions.Sources"/>.
    /// </para>
    /// <para>
    /// <b>Blocking.</b> Typically a few milliseconds. On a UI thread or in a request path run it with
    /// <c>Task.Run</c>.
    /// </para>
    /// </remarks>
    /// <param name="accountId">The Tamga account UUID — the namespace of the hash.</param>
    /// <param name="options">Source pinning and the OS-install opt-in; <see langword="null"/> for the defaults.</param>
    /// <returns>The fingerprint with its source and strength.</returns>
    /// <exception cref="NoUsableFingerprintSourceException">Every source failed; <see cref="NoUsableFingerprintSourceException.Tried"/> says why, one reason per source.</exception>
    /// <exception cref="InvalidFingerprintOptionsException">A pinned source list is empty, repeats a source, names an undefined source, or pins <c>os-machine-id</c> without the opt-in. Raised before any read.</exception>
    public static HardwareFingerprint Detect(Guid accountId, HardwareFingerprintOptions? options = null) =>
        HardwareFingerprintDetection.Detect(HardwareFingerprintHash.NamespaceOf(accountId), options);
}

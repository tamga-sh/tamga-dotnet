namespace Tamga.Sdk;

// WAITING_FOR_VECTORS: temporary placeholder. The SMBIOS walker, the normalisers and the
// placeholder list are driven by the frozen shared vectors and are written only after they exist.
// This file is replaced, not edited, when they do.
internal static class HardwareValueRules
{
    private const string Pending = "Value rules are written after the shared vectors are frozen.";

    internal static SourceRead Uuid(string text) => throw new NotImplementedException(Pending);

    internal static SourceRead Serial(string text) => throw new NotImplementedException(Pending);

    internal static SourceRead SerialBytes(ReadOnlySpan<byte> raw) => throw new NotImplementedException(Pending);

    internal static SourceRead Mac(ReadOnlySpan<byte> sixBytes) => throw new NotImplementedException(Pending);

    internal static SourceRead MachineId(string text) => throw new NotImplementedException(Pending);

    internal static SourceRead SmbiosSystemUuid(ReadOnlySpan<byte> rawSmbiosData) => throw new NotImplementedException(Pending);

    internal static SourceRead SmbiosSerial(ReadOnlySpan<byte> rawSmbiosData) => throw new NotImplementedException(Pending);
}

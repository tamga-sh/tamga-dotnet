namespace Tamga.Sdk;

/// <summary>
/// Reads <c>E:KEY=value</c> lines out of a udev data file. The file is never decoded as a whole:
/// lines end at LF only (a lone CR, VT, FF, NEL or U+2028 does not end one), a line counts only if it
/// starts exactly with <c>E:</c>, keys match exactly, the value is everything after the first
/// <c>=</c>, and for a repeated key the first line wins. Only the chosen value is judged, byte by byte.
/// </summary>
internal static class UdevParser
{
    private static readonly byte[] Prefix = "E:"u8.ToArray();
    internal static readonly byte[] SerialShortKey = "ID_SERIAL_SHORT"u8.ToArray();
    internal static readonly byte[] ScsiSerialKey = "ID_SCSI_SERIAL"u8.ToArray();

    /// <summary>The value of the first <c>E:<paramref name="key"/>=…</c> line, or <see langword="false"/> if no line has that key.</summary>
    internal static bool TryGetValue(ReadOnlySpan<byte> text, ReadOnlySpan<byte> key, out ReadOnlySpan<byte> value)
    {
        value = default;
        while (!text.IsEmpty)
        {
            var lineEnd = text.IndexOf((byte)'\n');
            var line = lineEnd < 0 ? text : text[..lineEnd];
            text = lineEnd < 0 ? default : text[(lineEnd + 1)..];

            if (line.Length > Prefix.Length + key.Length
                && line.StartsWith(Prefix)
                && line[Prefix.Length..].StartsWith(key)
                && line[Prefix.Length + key.Length] == (byte)'=')
            {
                value = line[(Prefix.Length + key.Length + 1)..];
                return true;
            }
        }

        return false;
    }

    /// <summary>One udev candidate: <see langword="null"/> when the key is absent, otherwise the value through the serial pipeline.</summary>
    internal static SourceRead? Candidate(ReadOnlySpan<byte> text, ReadOnlySpan<byte> key) =>
        TryGetValue(text, key, out var value) ? HardwareValueRules.Serial(value) : null;

    /// <summary>The disk serial a udev file carries: <c>ID_SERIAL_SHORT</c>, then <c>ID_SCSI_SERIAL</c>, by the ordered-fallback rule.</summary>
    internal static SourceRead Serial(byte[] text) => OrderedFallback.Resolve(
    [
        () => Candidate(text, SerialShortKey),
        () => Candidate(text, ScsiSerialKey),
    ]);
}

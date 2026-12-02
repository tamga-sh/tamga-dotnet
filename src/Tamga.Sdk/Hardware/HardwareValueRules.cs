using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace Tamga.Sdk;

/// <summary>
/// The normalisation and placeholder rules of contract section 3.4 and 3.5. Everything here is
/// ASCII-only and byte-based: no <c>string.Trim()</c>, no culture-aware case folding, no
/// <c>char.IsDigit</c> and no regular expression, all of which can be Unicode- or locale-aware
/// (a Turkish locale lowercases <c>I</c> to a dotless i). A value is judged byte by byte, so invalid
/// UTF-8 or a NUL in a serial is a plain <c>missing</c>, never an exception.
/// </summary>
internal static class HardwareValueRules
{
    private const int UuidTextLength = 36;
    private const int UuidByteLength = 16;
    private const int MacTextLength = 17;
    private const int MacByteLength = 6;
    private const byte MinPrintable = 0x20;
    private const byte MaxPrintable = 0x7E;

    private static readonly string[] PlaceholderUuids =
    [
        "00000000-0000-0000-0000-000000000000",
        "ffffffff-ffff-ffff-ffff-ffffffffffff",
        "03000200-0400-0500-0006-000700080009",
        "00020003-0004-0005-0006-000700080009",
    ];

    private static readonly string[] PlaceholderStrings =
    [
        "none",
        "not specified",
        "not settable",
        "not applicable",
        "n/a",
        "default string",
        "to be filled by o.e.m.",
        "system serial number",
        "chassis serial number",
        "base board serial number",
        "0",
        "123456789",
        "0123456789",
    ];

    // ---- normalisation: null means "missing" ----

    /// <summary>Sysfs/IOKit UUID text: trim, exactly <c>8-4-4-4-12</c> ASCII hex digits, re-emitted lowercase.</summary>
    internal static string? NormaliseUuidText(ReadOnlySpan<byte> text)
    {
        text = TrimAscii(text);
        if (text.Length != UuidTextLength)
        {
            return null;
        }

        Span<char> result = stackalloc char[UuidTextLength];
        try
        {
            for (var i = 0; i < UuidTextLength; i++)
            {
                var b = text[i];
                if (i is 8 or 13 or 18 or 23)
                {
                    if (b != (byte)'-')
                    {
                        return null;
                    }

                    result[i] = '-';
                }
                else if (!TryLowerHexDigit(b, out var digit))
                {
                    return null;
                }
                else
                {
                    result[i] = digit;
                }
            }

            return new string(result);
        }
        finally
        {
            Wipe(result);
        }
    }

    /// <summary>
    /// Raw SMBIOS UUID bytes. From SMBIOS 2.6 on (compared as a tuple, so 3.0 swaps) the first three
    /// fields are little-endian and are swapped, as the Linux kernel's <c>dmi_scan.c</c> does.
    /// </summary>
    internal static string? NormaliseUuidBytes(int major, int minor, ReadOnlySpan<byte> raw)
    {
        if (raw.Length != UuidByteLength)
        {
            return null;
        }

        Span<byte> ordered = stackalloc byte[UuidByteLength];
        raw.CopyTo(ordered);
        if (major > 2 || (major == 2 && minor >= 6))
        {
            ordered[..4].Reverse();
            ordered.Slice(4, 2).Reverse();
            ordered.Slice(6, 2).Reverse();
        }

        Span<char> result = stackalloc char[UuidTextLength];
        try
        {
            var at = 0;
            for (var i = 0; i < UuidByteLength; i++)
            {
                if (i is 4 or 6 or 8 or 10)
                {
                    result[at++] = '-';
                }

                result[at++] = LowerHex[ordered[i] >> 4];
                result[at++] = LowerHex[ordered[i] & 0xF];
            }

            return new string(result);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ordered);
            Wipe(result);
        }
    }

    /// <summary>A serial: ASCII-trimmed, case preserved; empty or any byte outside <c>0x20-0x7E</c> is missing.</summary>
    internal static string? NormaliseSerial(ReadOnlySpan<byte> raw) => NormalisePrintable(raw, lowercase: false);

    /// <summary>A machine-id or GUID: as a serial, lowercased with an ASCII-only fold. Its format is not validated.</summary>
    internal static string? NormaliseMachineId(ReadOnlySpan<byte> raw) => NormalisePrintable(raw, lowercase: true);

    /// <summary>Sysfs MAC text: trim, six groups of two ASCII hex digits separated by <c>:</c>, re-emitted lowercase.</summary>
    internal static string? NormaliseMacText(ReadOnlySpan<byte> text)
    {
        text = TrimAscii(text);
        if (text.Length != MacTextLength)
        {
            return null;
        }

        Span<char> result = stackalloc char[MacTextLength];
        try
        {
            for (var i = 0; i < MacTextLength; i++)
            {
                var b = text[i];
                if (i % 3 == 2)
                {
                    if (b != (byte)':')
                    {
                        return null;
                    }

                    result[i] = ':';
                }
                else if (!TryLowerHexDigit(b, out var digit))
                {
                    return null;
                }
                else
                {
                    result[i] = digit;
                }
            }

            return new string(result);
        }
        finally
        {
            Wipe(result);
        }
    }

    /// <summary>Exactly six bytes as <c>aa:bb:cc:dd:ee:ff</c>.</summary>
    internal static string? NormaliseMacBytes(ReadOnlySpan<byte> raw)
    {
        if (raw.Length != MacByteLength)
        {
            return null;
        }

        Span<char> result = stackalloc char[MacTextLength];
        try
        {
            for (var i = 0; i < MacByteLength; i++)
            {
                var at = i * 3;
                result[at] = LowerHex[raw[i] >> 4];
                result[at + 1] = LowerHex[raw[i] & 0xF];
                if (i < MacByteLength - 1)
                {
                    result[at + 2] = ':';
                }
            }

            return new string(result);
        }
        finally
        {
            Wipe(result);
        }
    }

    // ---- placeholder gate ----

    /// <summary>One of the four listed filler UUIDs. Applies to a normalised UUID.</summary>
    internal static bool IsPlaceholderUuid(string value) =>
        Array.IndexOf(PlaceholderUuids, value) >= 0 || IsRepeatedCharacter(value);

    /// <summary>
    /// A listed filler string (the whole value, ASCII case-insensitively, no substring or punctuation
    /// tolerance) or a value of one repeated character (case-sensitive; a single character counts).
    /// </summary>
    internal static bool IsPlaceholderString(string value)
    {
        foreach (var candidate in PlaceholderStrings)
        {
            if (string.Equals(value, candidate, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return IsRepeatedCharacter(value);
    }

    // ---- the full pipeline: normalise, then the gate ----

    internal static SourceRead Uuid(ReadOnlySpan<byte> text) => GateUuid(NormaliseUuidText(text));

    internal static SourceRead UuidFromSmbios(int major, int minor, ReadOnlySpan<byte> raw) =>
        GateUuid(NormaliseUuidBytes(major, minor, raw));

    internal static SourceRead Serial(ReadOnlySpan<byte> raw) => GateString(NormaliseSerial(raw));

    internal static SourceRead MachineId(ReadOnlySpan<byte> raw) => GateString(NormaliseMachineId(raw));

    private static SourceRead GateUuid(string? normalised) =>
        normalised is null ? SourceRead.Fail(HardwareFingerprintUnavailableReason.Missing)
        : IsPlaceholderUuid(normalised) ? SourceRead.Fail(HardwareFingerprintUnavailableReason.Placeholder)
        : SourceRead.Ok(normalised);

    private static SourceRead GateString(string? normalised) =>
        normalised is null ? SourceRead.Fail(HardwareFingerprintUnavailableReason.Missing)
        : IsPlaceholderString(normalised) ? SourceRead.Fail(HardwareFingerprintUnavailableReason.Placeholder)
        : SourceRead.Ok(normalised);

    // ---- helpers ----

    private const string LowerHex = "0123456789abcdef";

    /// <summary>Trims space, tab, CR, LF, VT and FF from both ends and nothing else.</summary>
    internal static ReadOnlySpan<byte> TrimAscii(ReadOnlySpan<byte> value)
    {
        var start = 0;
        var end = value.Length;
        while (start < end && IsAsciiWhitespace(value[start]))
        {
            start++;
        }

        while (end > start && IsAsciiWhitespace(value[end - 1]))
        {
            end--;
        }

        return value[start..end];
    }

    private static bool IsAsciiWhitespace(byte b) => b is 0x20 or 0x09 or 0x0A or 0x0B or 0x0C or 0x0D;

    private static string? NormalisePrintable(ReadOnlySpan<byte> raw, bool lowercase)
    {
        raw = TrimAscii(raw);
        if (raw.IsEmpty)
        {
            return null;
        }

        Span<char> result = raw.Length <= 256 ? stackalloc char[raw.Length] : new char[raw.Length];
        try
        {
            for (var i = 0; i < raw.Length; i++)
            {
                var b = raw[i];
                if (b is < MinPrintable or > MaxPrintable)
                {
                    return null;
                }

                result[i] = lowercase && b is >= (byte)'A' and <= (byte)'Z' ? (char)(b + 32) : (char)b;
            }

            return new string(result);
        }
        finally
        {
            Wipe(result);
        }
    }

    private static bool TryLowerHexDigit(byte b, out char digit)
    {
        switch (b)
        {
            case >= (byte)'0' and <= (byte)'9':
                digit = (char)b;
                return true;
            case >= (byte)'a' and <= (byte)'f':
                digit = (char)b;
                return true;
            case >= (byte)'A' and <= (byte)'F':
                digit = (char)(b + 32);
                return true;
            default:
                digit = '\0';
                return false;
        }
    }

    private static bool IsRepeatedCharacter(string value)
    {
        if (value.Length == 0)
        {
            return false;
        }

        foreach (var c in value)
        {
            if (c != value[0])
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Zeroes a scratch char buffer. BEST EFFORT, and said so on purpose: the callers pass a
    /// <c>stackalloc</c> buffer that no test can observe after the method returns, so only this helper is
    /// tested (that it zeroes what it is given), not that every call site reaches it. The immutable
    /// <see cref="string"/> built from the buffer cannot be wiped at all, which is why the contract asks only
    /// that raw buffers be zeroed "where the language allows".
    /// </summary>
    internal static void Wipe(Span<char> buffer) => CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(buffer));

    /// <summary>The UTF-8 bytes of <paramref name="text"/>, for callers that hold a string and need the byte rules.</summary>
    internal static byte[] Utf8(string text) => Encoding.UTF8.GetBytes(text);
}

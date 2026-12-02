using System.Buffers.Binary;

namespace Tamga.Sdk;

/// <summary>The three results of walking an SMBIOS table: full pipeline (walk, normalise, placeholder gate).</summary>
internal readonly record struct SmbiosFields(SourceRead SystemUuid, SourceRead SystemSerial, SourceRead BoardSerial)
{
    internal static SmbiosFields AllMissing { get; } = new(Missing, Missing, Missing);

    private static SourceRead Missing => SourceRead.Fail(HardwareFingerprintUnavailableReason.Missing);
}

/// <summary>
/// The SMBIOS structure walker. The table comes from firmware, so nothing in it is trusted: every
/// offset and length is checked against the bytes present before it is read, and a malformed table
/// ends the walk with the fields found so far, never an exception.
/// </summary>
internal static class SmbiosParser
{
    private const int RawHeaderLength = 8;
    private const int StructureHeaderLength = 4;
    private const int EndOfTableType = 127;
    private const int SystemInformationType = 1;
    private const int BaseboardType = 2;
    private const int SerialIndexOffset = 0x07;
    private const int SerialIndexMinimumLength = 0x08;
    private const int UuidOffset = 0x08;
    private const int UuidMinimumLength = 0x18;
    private const int UuidLength = 16;

    /// <summary>
    /// <paramref name="raw"/> is what <c>GetSystemFirmwareTable('RSMB')</c> returns: byte 1 the major
    /// and byte 2 the minor version (bytes 0 and 3 are ignored), bytes 4-7 the table length as a
    /// little-endian u32, then the table. Nothing past that length is read, and a length beyond the end
    /// is clamped to the bytes present. A buffer under 8 bytes is missing for every field.
    /// </summary>
    internal static SmbiosFields ParseRaw(ReadOnlySpan<byte> raw)
    {
        if (raw.Length < RawHeaderLength)
        {
            return SmbiosFields.AllMissing;
        }

        var declared = BinaryPrimitives.ReadUInt32LittleEndian(raw[4..]);
        var present = (uint)(raw.Length - RawHeaderLength);
        var length = (int)Math.Min(declared, present);
        return Parse(raw.Slice(RawHeaderLength, length), raw[1], raw[2]);
    }

    /// <summary>Walks <paramref name="table"/> (the structures only, no header) read as SMBIOS <paramref name="major"/>.<paramref name="minor"/>.</summary>
    internal static SmbiosFields Parse(ReadOnlySpan<byte> table, int major, int minor)
    {
        var fields = SmbiosFields.AllMissing;
        var seenSystem = false;
        var seenBaseboard = false;
        var position = 0;

        while (table.Length - position >= StructureHeaderLength)
        {
            int type = table[position];
            int length = table[position + 1];
            if (type == EndOfTableType || length < StructureHeaderLength)
            {
                break;
            }

            var areaEnd = position + length;
            if (areaEnd > table.Length || !TryFindStringSetEnd(table, areaEnd, out var stringsEnd, out var stringsLength))
            {
                // A truncated structure stops the walk and all of its fields stay missing.
                break;
            }

            var area = table.Slice(position, length);
            var strings = table.Slice(areaEnd, stringsLength);

            // The first structure of each type is the one used, usable or not: no fall-through.
            if (type == SystemInformationType && !seenSystem)
            {
                seenSystem = true;
                fields = fields with
                {
                    SystemUuid = area.Length >= UuidMinimumLength
                        ? HardwareValueRules.UuidFromSmbios(major, minor, area.Slice(UuidOffset, UuidLength))
                        : fields.SystemUuid,
                    SystemSerial = SerialOf(area, strings),
                };
            }
            else if (type == BaseboardType && !seenBaseboard)
            {
                seenBaseboard = true;
                fields = fields with { BoardSerial = SerialOf(area, strings) };
            }

            position = stringsEnd;
        }

        return fields;
    }

    private static SourceRead SerialOf(ReadOnlySpan<byte> area, ReadOnlySpan<byte> strings)
    {
        if (area.Length < SerialIndexMinimumLength)
        {
            return SourceRead.Fail(HardwareFingerprintUnavailableReason.Missing);
        }

        var index = area[SerialIndexOffset];
        return TryGetString(strings, index, out var text)
            ? HardwareValueRules.Serial(text)
            : SourceRead.Fail(HardwareFingerprintUnavailableReason.Missing);
    }

    /// <summary>
    /// Finds the end of the string set that starts at <paramref name="start"/>: the first pair of
    /// consecutive NULs (an empty set is two NULs). <paramref name="stringsLength"/> is the length of the
    /// strings themselves, without the terminating NUL of the last one or the set's final NUL.
    /// </summary>
    private static bool TryFindStringSetEnd(ReadOnlySpan<byte> table, int start, out int end, out int stringsLength)
    {
        for (var i = start; i + 1 < table.Length; i++)
        {
            if (table[i] == 0 && table[i + 1] == 0)
            {
                end = i + 2;
                stringsLength = i - start;
                return true;
            }
        }

        end = 0;
        stringsLength = 0;
        return false;
    }

    /// <summary>String <paramref name="index"/> (1-based) of a set; 0 or past the last string is absent.</summary>
    private static bool TryGetString(ReadOnlySpan<byte> strings, int index, out ReadOnlySpan<byte> text)
    {
        text = default;
        if (index == 0 || strings.IsEmpty)
        {
            return false;
        }

        var current = 1;
        var start = 0;
        for (var i = 0; i <= strings.Length; i++)
        {
            if (i < strings.Length && strings[i] != 0)
            {
                continue;
            }

            if (current == index)
            {
                text = strings[start..i];
                return true;
            }

            current++;
            start = i + 1;
        }

        return false;
    }
}

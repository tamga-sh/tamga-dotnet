namespace Tamga.Sdk;

/// <summary>Reads the device of the root mount out of <c>/proc/self/mountinfo</c>.</summary>
internal static class MountInfo
{
    private const int DeviceField = 2;
    private const int MountPointField = 4;
    private const int MaxDeviceNumberDigits = 10;

    /// <summary>
    /// The <c>maj:min</c> (field 3) of the LAST line whose mount point (field 5) is exactly <c>/</c>,
    /// so an initramfs <c>rootfs</c> line does not win over the real root. Lines end at LF and fields at
    /// a single space (the kernel escapes a space inside a path as <c>\040</c>). Returns
    /// <see langword="null"/> when there is no such line or its device is not <c>digits:digits</c>.
    /// </summary>
    internal static string? RootDevice(ReadOnlySpan<byte> mountInfo)
    {
        ReadOnlySpan<byte> chosen = default;
        var found = false;

        while (!mountInfo.IsEmpty)
        {
            var lineEnd = mountInfo.IndexOf((byte)'\n');
            var line = lineEnd < 0 ? mountInfo : mountInfo[..lineEnd];
            mountInfo = lineEnd < 0 ? default : mountInfo[(lineEnd + 1)..];

            if (TryGetField(line, MountPointField, out var mountPoint)
                && mountPoint.SequenceEqual("/"u8)
                && TryGetField(line, DeviceField, out var device))
            {
                chosen = device;
                found = true;
            }
        }

        return found && IsDeviceNumber(chosen) ? System.Text.Encoding.ASCII.GetString(chosen) : null;
    }

    private static bool TryGetField(ReadOnlySpan<byte> line, int index, out ReadOnlySpan<byte> field)
    {
        field = default;
        for (var i = 0; i <= index; i++)
        {
            var space = line.IndexOf((byte)' ');
            var current = space < 0 ? line : line[..space];
            if (i == index)
            {
                field = current;
                return true;
            }

            if (space < 0)
            {
                return false;
            }

            line = line[(space + 1)..];
        }

        return false;
    }

    /// <summary><c>digits:digits</c>, ASCII digits only, each part 1 to 10 long.</summary>
    internal static bool IsDeviceNumber(ReadOnlySpan<byte> value)
    {
        var colon = value.IndexOf((byte)':');
        return colon > 0 && colon < value.Length - 1
            && IsDigits(value[..colon]) && IsDigits(value[(colon + 1)..]);
    }

    private static bool IsDigits(ReadOnlySpan<byte> part)
    {
        if (part.IsEmpty || part.Length > MaxDeviceNumberDigits)
        {
            return false;
        }

        foreach (var b in part)
        {
            if (b is < (byte)'0' or > (byte)'9')
            {
                return false;
            }
        }

        return true;
    }
}

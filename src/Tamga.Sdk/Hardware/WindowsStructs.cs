using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Tamga.Sdk;

/// <summary>
/// Pure byte-level decoders for the Win32 structures the Windows reader receives. They hold no
/// native calls (those live in <c>WindowsNative.cs</c>), so they compile and are tested on every OS,
/// and every offset they read is checked against the buffer length first: the buffers come back
/// from drivers and firmware and their length fields are not trusted.
/// </summary>
internal static class WindowsStructs
{
    internal const int IfTypeEthernet = 6;
    internal const int IfTypeIeee80211 = 71;
    internal const int MacLength = 6;

    // VOLUME_DISK_EXTENTS { DWORD NumberOfDiskExtents; DISK_EXTENT Extents[]; } with DISK_EXTENT
    // { DWORD DiskNumber; LARGE_INTEGER StartingOffset; LARGE_INTEGER ExtentLength; } — the
    // LARGE_INTEGERs align the first extent to offset 8, and each extent is 24 bytes.
    private const int ExtentsHeaderSize = 8;
    private const int ExtentSize = 24;

    // STORAGE_DEVICE_DESCRIPTOR: Version(4) Size(4) DeviceType(1) DeviceTypeModifier(1)
    // RemovableMedia(1) CommandQueueing(1) VendorIdOffset(4) ProductIdOffset(4)
    // ProductRevisionOffset(4) SerialNumberOffset(4) BusType(4) RawPropertiesLength(4) = 36 bytes.
    // The Size field is deliberately not consulted: the length the driver returned is what bounds a read.
    private const int SerialNumberOffsetField = 24;
    private const int DescriptorHeaderSize = 36;

    /// <summary>The lowest disk number among the extents of a volume, or <see langword="null"/> when the reply has none or is truncated.</summary>
    internal static uint? LowestDiskNumber(ReadOnlySpan<byte> reply)
    {
        if (reply.Length < ExtentsHeaderSize)
        {
            return null;
        }

        var count = BinaryPrimitives.ReadUInt32LittleEndian(reply);
        if (count == 0 || count > (uint)((reply.Length - ExtentsHeaderSize) / ExtentSize))
        {
            // Zero extents, or a count the buffer cannot hold: refuse the lot rather than read a
            // prefix of it.
            return null;
        }

        var lowest = uint.MaxValue;
        for (var i = 0; i < (int)count; i++)
        {
            var disk = BinaryPrimitives.ReadUInt32LittleEndian(reply[(ExtentsHeaderSize + (i * ExtentSize))..]);
            lowest = Math.Min(lowest, disk);
        }

        return lowest;
    }

    /// <summary>
    /// The serial string of a <c>STORAGE_DEVICE_DESCRIPTOR</c> reply as raw bytes (no NUL), or
    /// <see langword="null"/> when the descriptor is shorter than its 36-byte header, the offset is 0,
    /// below 36 or not below the reply length, or the string has no NUL before the end. The bytes are exactly as the driver returned them: a
    /// byte-pair-swapped ATA serial is NOT swapped back.
    /// </summary>
    internal static byte[]? DeviceSerial(ReadOnlySpan<byte> reply)
    {
        if (reply.Length < DescriptorHeaderSize)
        {
            return null;
        }

        var offset = BinaryPrimitives.ReadUInt32LittleEndian(reply[SerialNumberOffsetField..]);
        if (offset < DescriptorHeaderSize || offset >= (uint)reply.Length)
        {
            return null;
        }

        var tail = reply[(int)offset..];
        var end = tail.IndexOf((byte)0);
        return end < 0 ? null : tail[..end].ToArray();
    }

    /// <summary>The leading fields of <c>IP_ADAPTER_ADDRESSES_LH</c> up to and including <c>IfType</c>, laid out by the CLR exactly as the C compiler lays out the original.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct AdapterHead
    {
        public uint Length;
        public uint IfIndex;
        public nint Next;
        public nint AdapterName;
        public nint FirstUnicastAddress;
        public nint FirstAnycastAddress;
        public nint FirstMulticastAddress;
        public nint FirstDnsServerAddress;
        public nint DnsSuffix;
        public nint Description;
        public nint FriendlyName;
        public MacBytes PhysicalAddress;
        public uint PhysicalAddressLength;
        public uint Flags;
        public uint Mtu;
        public uint IfType;
    }

    /// <summary><c>BYTE PhysicalAddress[8]</c>.</summary>
    [InlineArray(8)]
    internal struct MacBytes
    {
        private byte _element0;
    }

    /// <summary>One adapter as the OS listed it: its GUID name, <c>IfType</c> and physical address (as many bytes as the adapter declared, at most 8).</summary>
    internal readonly record struct Adapter(byte[] Name, uint IfType, byte[] Address)
    {
        // The address identifies a machine, so it is not printable.
        public override string ToString() => "Adapter { }";
    }

    /// <summary>
    /// The adapter the <c>permanent-mac</c> source takes: of those with <c>IfType</c> Ethernet (6) or
    /// IEEE 802.11 (71) and a six-byte address that is neither all-zero nor broadcast, the one whose
    /// <c>AdapterName</c> sorts first bytewise. Virtual Ethernet adapters report type 6 and may be selected.
    /// Never <c>IfIndex</c>: it is not stable across reboots. <see langword="null"/> when none qualifies.
    /// </summary>
    internal static byte[]? SelectPermanentMac(IEnumerable<Adapter> adapters)
    {
        byte[]? bestName = null;
        byte[]? bestAddress = null;
        foreach (var adapter in adapters)
        {
            if (adapter.IfType is not (IfTypeEthernet or IfTypeIeee80211)
                || adapter.Address.Length != MacLength
                || adapter.Address.AsSpan().IndexOfAnyExcept((byte)0x00) < 0
                || adapter.Address.AsSpan().IndexOfAnyExcept((byte)0xFF) < 0)
            {
                continue;
            }

            if (bestName is null || adapter.Name.AsSpan().SequenceCompareTo(bestName) < 0)
            {
                bestName = adapter.Name;
                bestAddress = adapter.Address;
            }
        }

        return bestAddress;
    }

    /// <summary>
    /// Lists the adapters in <paramref name="buffer"/>, which the OS filled while it lived at
    /// absolute address <paramref name="baseAddress"/>. Every <c>Next</c> and <c>AdapterName</c> pointer is
    /// converted to an offset and bounds-checked; a pointer outside the buffer ends the walk. The walk
    /// is also capped by the buffer size, so a cyclic list cannot loop forever.
    /// </summary>
    internal static List<Adapter> Adapters(ReadOnlySpan<byte> buffer, long baseAddress)
    {
        var result = new List<Adapter>();
        var headSize = Unsafe.SizeOf<AdapterHead>();
        long offset = 0;
        var maxAdapters = buffer.Length / headSize;

        for (var visited = 0; visited < maxAdapters && InBounds(offset, headSize, buffer.Length); visited++)
        {
            var head = MemoryMarshal.Read<AdapterHead>(buffer[(int)offset..]);

            if (TryReadName(buffer, baseAddress, head.AdapterName, out var name))
            {
                ReadOnlySpan<byte> address = head.PhysicalAddress;
                var declared = (int)Math.Min(head.PhysicalAddressLength, (uint)address.Length);
                result.Add(new Adapter(name, head.IfType, address[..declared].ToArray()));
            }

            var next = head.Next;
            head = default; // the stack copy held the address too
            if (next == 0)
            {
                break;
            }

            offset = next - baseAddress;
        }

        return result;
    }

    private static bool InBounds(long offset, int size, int bufferLength) =>
        offset >= 0 && size >= 0 && offset <= bufferLength - size;

    private static bool TryReadName(ReadOnlySpan<byte> buffer, long baseAddress, nint pointer, out byte[] name)
    {
        name = [];
        var offset = pointer - baseAddress;
        if (pointer == 0 || offset < 0 || offset >= buffer.Length)
        {
            return false;
        }

        var tail = buffer[(int)offset..];
        var end = tail.IndexOf((byte)0);
        if (end <= 0)
        {
            // Unterminated inside the buffer, or empty: no usable sort key.
            return false;
        }

        name = tail[..end].ToArray();
        return true;
    }
}

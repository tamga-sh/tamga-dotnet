using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using Xunit;

namespace Tamga.Sdk.Tests.Hardware;

public class WindowsStructsTests
{
    private const long Base = 0x7000_0000;

    private static byte[] Extents(params uint[] disks)
    {
        var buffer = new byte[8 + (disks.Length * 24)];
        BinaryPrimitives.WriteUInt32LittleEndian(buffer, (uint)disks.Length);
        for (var i = 0; i < disks.Length; i++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(8 + (i * 24)), disks[i]);
        }

        return buffer;
    }

    private static byte[] Descriptor(string? serial, uint? offsetOverride = null)
    {
        var buffer = new byte[64];
        var offset = serial is null ? 0u : 40u;
        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(24), offsetOverride ?? offset);
        if (serial is not null)
        {
            Encoding.ASCII.GetBytes(serial, buffer.AsSpan(40));
        }

        return buffer;
    }

    [Fact]
    public void TheLowestDiskNumber_IsTakenFromAllExtents() =>
        Assert.Equal(1u, WindowsStructs.LowestDiskNumber(Extents(3, 1, 2)));

    [Fact]
    public void ADiskNumberOfZero_IsALegitimateAnswer() =>
        Assert.Equal(0u, WindowsStructs.LowestDiskNumber(Extents(0)));

    [Fact]
    public void ZeroExtents_ATruncatedReply_OrACountThePayloadCannotHold_AreRefused()
    {
        Assert.Null(WindowsStructs.LowestDiskNumber(Extents()));
        Assert.Null(WindowsStructs.LowestDiskNumber(new byte[4]));
        var lying = Extents(5);
        BinaryPrimitives.WriteUInt32LittleEndian(lying, uint.MaxValue);
        Assert.Null(WindowsStructs.LowestDiskNumber(lying));
        Assert.Null(WindowsStructs.LowestDiskNumber(Extents(5, 6).AsSpan(0, 8 + 24 + 10)));
    }

    [Fact]
    public void TheSerial_IsReturnedExactlyAsTheDriverSentIt_PairSwapIncluded() =>
        // "SW" is what a byte-pair-swapped "WS" looks like; it must NOT be swapped back.
        Assert.Equal("SWXY"u8.ToArray(), WindowsStructs.DeviceSerial(Descriptor("SWXY")));

    [Fact]
    public void ADescriptorWithoutASerial_ATruncatedOne_OrAnOffsetOutsideTheReply_YieldsNothing()
    {
        Assert.Null(WindowsStructs.DeviceSerial(Descriptor(null)));
        Assert.Null(WindowsStructs.DeviceSerial(new byte[10]));
        Assert.Null(WindowsStructs.DeviceSerial(Descriptor("ABC", offsetOverride: 64)));
        Assert.Null(WindowsStructs.DeviceSerial(Descriptor("ABC", offsetOverride: uint.MaxValue)));
    }

    [Fact]
    public void AnUnterminatedSerial_IsReadOnlyUpToTheEndOfTheReply()
    {
        var reply = Descriptor(null);
        BinaryPrimitives.WriteUInt32LittleEndian(reply.AsSpan(24), 60);
        reply.AsSpan(60).Fill((byte)'Z');

        Assert.Equal("ZZZZ"u8.ToArray(), WindowsStructs.DeviceSerial(reply));
    }

    [Fact]
    public void RandomBytes_NeverThrow_InAnyDecoder()
    {
        var random = new Random(20261202);
        var buffer = new byte[512];
        for (var i = 0; i < 20_000; i++)
        {
            random.NextBytes(buffer);
            var span = buffer.AsSpan(0, random.Next(0, buffer.Length));
            _ = WindowsStructs.LowestDiskNumber(span);
            _ = WindowsStructs.DeviceSerial(span);
            _ = WindowsStructs.Adapters(span, Base);
        }
    }

    // ---- GetAdaptersAddresses ----

    private sealed class AdapterBuffer
    {
        private readonly int _headSize = Unsafe.SizeOf<WindowsStructs.AdapterHead>();
        private readonly List<(uint IfType, byte[] Mac, uint MacLength, string Name)> _adapters = [];

        public AdapterBuffer Add(uint ifType, string name, byte[] mac, uint? macLength = null)
        {
            _adapters.Add((ifType, mac, macLength ?? (uint)mac.Length, name));
            return this;
        }

        public byte[] Build()
        {
            var buffer = new byte[(_headSize * _adapters.Count) + (_adapters.Sum(a => a.Name.Length + 1))];
            var namesAt = _headSize * _adapters.Count;
            for (var i = 0; i < _adapters.Count; i++)
            {
                var (ifType, mac, macLength, name) = _adapters[i];
                var head = new WindowsStructs.AdapterHead
                {
                    Length = (uint)_headSize,
                    IfType = ifType,
                    PhysicalAddressLength = macLength,
                    Next = i + 1 < _adapters.Count ? (nint)(Base + ((i + 1) * _headSize)) : 0,
                    AdapterName = (nint)(Base + namesAt),
                };
                Span<byte> address = head.PhysicalAddress;
                mac.AsSpan(0, Math.Min(mac.Length, 8)).CopyTo(address);
                MemoryMarshal.Write(buffer.AsSpan(i * _headSize), in head);
                Encoding.ASCII.GetBytes(name, buffer.AsSpan(namesAt));
                namesAt += name.Length + 1;
            }

            return buffer;
        }
    }

    private static readonly byte[] MacA = [0x00, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E];
    private static readonly byte[] MacB = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];

    [Fact]
    public void EthernetAndWifiAdapters_AreKept_WithTheirNameAndSixAddressBytes()
    {
        var buffer = new AdapterBuffer()
            .Add(6, "{AAAA}", MacA)
            .Add(71, "{BBBB}", MacB)
            .Build();

        var adapters = WindowsStructs.Adapters(buffer, Base);

        Assert.Equal(2, adapters.Count);
        Assert.Equal("{AAAA}"u8.ToArray(), adapters[0].Name);
        Assert.Equal(MacA, adapters[0].Mac);
        Assert.Equal(MacB, adapters[1].Mac);
    }

    [Fact]
    public void LoopbackTunnelAndOtherTypes_AndAdaptersWithoutASixByteAddress_AreDropped()
    {
        var buffer = new AdapterBuffer()
            .Add(24, "{LOOP}", MacA)
            .Add(131, "{TUN}", MacA)
            .Add(6, "{EMPTY}", MacA, macLength: 0)
            .Add(6, "{LONG}", MacA, macLength: 8)
            .Add(6, "{GOOD}", MacB)
            .Build();

        var adapters = WindowsStructs.Adapters(buffer, Base);

        Assert.Single(adapters);
        Assert.Equal("{GOOD}"u8.ToArray(), adapters[0].Name);
    }

    [Fact]
    public void AnAllZeroOrBroadcastAddress_IsExcluded_LikeOnLinux()
    {
        var buffer = new AdapterBuffer()
            .Add(6, "{ZERO}", new byte[6])
            .Add(6, "{BCAST}", [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
            .Add(6, "{GOOD}", MacB)
            .Build();

        var adapters = WindowsStructs.Adapters(buffer, Base);

        Assert.Single(adapters);
        Assert.Equal("{GOOD}"u8.ToArray(), adapters[0].Name);
    }

    [Fact]
    public void ANextPointerOutsideTheBuffer_EndsTheWalk_WithoutReadingOutOfBounds()
    {
        var buffer = new AdapterBuffer().Add(6, "{AAAA}", MacA).Add(6, "{BBBB}", MacB).Build();
        var head = MemoryMarshal.Read<WindowsStructs.AdapterHead>(buffer);
        head.Next = (nint)(Base + buffer.Length + 4096);
        MemoryMarshal.Write(buffer, in head);

        Assert.Single(WindowsStructs.Adapters(buffer, Base));

        head.Next = (nint)(Base - 1);
        MemoryMarshal.Write(buffer, in head);
        Assert.Single(WindowsStructs.Adapters(buffer, Base));
    }

    [Fact]
    public void ACyclicList_Terminates()
    {
        var buffer = new AdapterBuffer().Add(6, "{AAAA}", MacA).Build();
        var head = MemoryMarshal.Read<WindowsStructs.AdapterHead>(buffer);
        head.Next = (nint)Base;
        MemoryMarshal.Write(buffer, in head);

        Assert.True(WindowsStructs.Adapters(buffer, Base).Count <= buffer.Length);
    }

    [Fact]
    public void AnAdapterNamePointedOutsideTheBufferOrUnterminated_IsSkipped()
    {
        var buffer = new AdapterBuffer().Add(6, "{AAAA}", MacA).Build();
        var head = MemoryMarshal.Read<WindowsStructs.AdapterHead>(buffer);

        head.AdapterName = (nint)(Base + buffer.Length + 10);
        MemoryMarshal.Write(buffer, in head);
        Assert.Empty(WindowsStructs.Adapters(buffer, Base));

        head.AdapterName = 0;
        MemoryMarshal.Write(buffer, in head);
        Assert.Empty(WindowsStructs.Adapters(buffer, Base));

        // Name running to the very end of the buffer with no terminator.
        buffer[^1] = (byte)'X';
        head.AdapterName = (nint)(Base + buffer.Length - 2);
        MemoryMarshal.Write(buffer, in head);
        Assert.Empty(WindowsStructs.Adapters(buffer, Base));
    }

    [Fact]
    public void TheAdapterFormatting_NeverShowsTheAddress() =>
        Assert.DoesNotContain("1A", new WindowsStructs.Adapter("{A}"u8.ToArray(), MacA).ToString(), StringComparison.OrdinalIgnoreCase);
}

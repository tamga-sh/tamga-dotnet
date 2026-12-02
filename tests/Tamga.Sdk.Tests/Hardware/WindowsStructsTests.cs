using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using Xunit;

namespace Tamga.Sdk.Tests.Hardware;

public class WindowsStructsTests
{
    private const long Base = 0x7000_0000;

    public static TheoryData<string> DescriptorCases { get; } = HardwareVectors.Names("windows-buffers.json", "storage_descriptors");

    public static TheoryData<string> ExtentCases { get; } = HardwareVectors.Names("windows-buffers.json", "disk_extents");

    public static TheoryData<string> AdapterCases { get; } = HardwareVectors.Names("windows-buffers.json", "adapters");

    [Theory]
    [MemberData(nameof(DescriptorCases))]
    public void TheStorageDescriptor_MatchesTheVectors(string name)
    {
        var vector = HardwareVectors.Case("windows-buffers.json", name, "storage_descriptors");
        var buffer = HardwareVectors.FromHex(vector.GetProperty("buffer_hex").GetString()!);

        var serial = WindowsStructs.DeviceSerial(buffer);
        var actual = serial is null ? SourceRead.Fail(HardwareFingerprintUnavailableReason.Missing) : HardwareValueRules.Serial(serial);

        Assert.Equal(HardwareVectors.Describe(vector.GetProperty("expect")), HardwareVectors.Describe(actual));
    }

    [Theory]
    [MemberData(nameof(ExtentCases))]
    public void TheDiskExtents_MatchTheVectors(string name)
    {
        var vector = HardwareVectors.Case("windows-buffers.json", name, "disk_extents");
        var expect = vector.GetProperty("expect");

        var actual = WindowsStructs.LowestDiskNumber(HardwareVectors.FromHex(vector.GetProperty("buffer_hex").GetString()!));

        if (expect.TryGetProperty("disk_number", out var disk))
        {
            Assert.Equal(disk.GetUInt32(), actual);
        }
        else
        {
            Assert.Equal("missing", expect.GetProperty("reason").GetString());
            Assert.Null(actual);
        }
    }

    [Theory]
    [MemberData(nameof(AdapterCases))]
    public void TheAdapterSelection_MatchesTheVectors(string name)
    {
        var vector = HardwareVectors.Case("windows-buffers.json", name, "adapters");
        var adapters = vector.GetProperty("adapters").EnumerateArray().Select(a => new WindowsStructs.Adapter(
            HardwareValueRules.Utf8(a.GetProperty("adapter_name").GetString()!),
            a.GetProperty("if_type").GetUInt32(),
            HardwareVectors.FromHex(a.GetProperty("physical_address_hex").GetString()!)));

        var mac = WindowsStructs.SelectPermanentMac(adapters);
        var text = mac is null ? null : HardwareValueRules.NormaliseMacBytes(mac);

        Assert.Equal(
            HardwareVectors.Describe(vector.GetProperty("expect")),
            text is null ? "reason:missing" : $"value:{text}");
    }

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
    public void ADescriptorWithoutASerial_ATruncatedOne_OrAnOffsetOutsideTheReply_IsMissing()
    {
        Assert.Null(WindowsStructs.DeviceSerial(Descriptor(null)));
        Assert.Null(WindowsStructs.DeviceSerial(new byte[10]));
        Assert.Null(WindowsStructs.DeviceSerial(Descriptor("ABC", offsetOverride: 64)));
        Assert.Null(WindowsStructs.DeviceSerial(Descriptor("ABC", offsetOverride: uint.MaxValue)));
    }

    [Fact]
    public void AnUnterminatedSerial_IsMissing()
    {
        var reply = Descriptor(null);
        BinaryPrimitives.WriteUInt32LittleEndian(reply.AsSpan(24), 60);
        reply.AsSpan(60).Fill((byte)'Z');

        Assert.Null(WindowsStructs.DeviceSerial(reply));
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
            _ = WindowsStructs.SelectPermanentMac(WindowsStructs.Adapters(span, Base));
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
    public void TheAdapterHeadLayout_MatchesTheWindowsHeader_NotJustOurOwnStruct()
    {
        // IP_ADAPTER_ADDRESSES_LH from iptypes.h, field by field: the buffers the other tests build use
        // OUR struct, so a wrong field order would pass them. These offsets come from the C header
        // (64-bit: PhysicalAddress at 80, PhysicalAddressLength at 88, IfType at 100; 32-bit: 44, 52, 64).
        var is64 = IntPtr.Size == 8;
        int Offset(string field) => (int)Marshal.OffsetOf<WindowsStructs.AdapterHead>(field);

        Assert.Equal(0, Offset(nameof(WindowsStructs.AdapterHead.Length)));
        Assert.Equal(4, Offset(nameof(WindowsStructs.AdapterHead.IfIndex)));
        Assert.Equal(8, Offset(nameof(WindowsStructs.AdapterHead.Next)));
        Assert.Equal(is64 ? 16 : 12, Offset(nameof(WindowsStructs.AdapterHead.AdapterName)));
        Assert.Equal(is64 ? 72 : 40, Offset(nameof(WindowsStructs.AdapterHead.FriendlyName)));
        Assert.Equal(is64 ? 80 : 44, Offset(nameof(WindowsStructs.AdapterHead.PhysicalAddress)));
        Assert.Equal(is64 ? 88 : 52, Offset(nameof(WindowsStructs.AdapterHead.PhysicalAddressLength)));
        Assert.Equal(is64 ? 92 : 56, Offset(nameof(WindowsStructs.AdapterHead.Flags)));
        Assert.Equal(is64 ? 96 : 60, Offset(nameof(WindowsStructs.AdapterHead.Mtu)));
        Assert.Equal(is64 ? 100 : 64, Offset(nameof(WindowsStructs.AdapterHead.IfType)));
    }

    [Fact]
    public void EveryListedAdapter_IsReturned_WithItsNameTypeAndDeclaredAddress()
    {
        var buffer = new AdapterBuffer()
            .Add(6, "{AAAA}", MacA)
            .Add(71, "{BBBB}", MacB)
            .Add(24, "{LOOP}", MacA)
            .Add(6, "{SHORT}", MacA, macLength: 4)
            .Build();

        var adapters = WindowsStructs.Adapters(buffer, Base);

        Assert.Equal(4, adapters.Count);
        Assert.Equal("{AAAA}"u8.ToArray(), adapters[0].Name);
        Assert.Equal(6u, adapters[0].IfType);
        Assert.Equal(MacA, adapters[0].Address);
        Assert.Equal(71u, adapters[1].IfType);
        Assert.Equal(MacA[..4], adapters[3].Address);
    }

    [Fact]
    public void TheSelection_TakesTheFirstNameBytewise_FromEthernetAndWifiOnly_WithASixByteRealAddress()
    {
        var buffer = new AdapterBuffer()
            .Add(24, "{0000}", MacA)
            .Add(131, "{0001}", MacA)
            .Add(6, "{0002}", MacA, macLength: 0)
            .Add(6, "{0003}", MacA, macLength: 8)
            .Add(6, "{0004}", new byte[6])
            .Add(6, "{0005}", [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
            .Add(71, "{BBBB}", MacB)
            .Add(6, "{CCCC}", MacA)
            .Build();

        var mac = WindowsStructs.SelectPermanentMac(WindowsStructs.Adapters(buffer, Base));

        Assert.Equal(MacB, mac);
    }

    [Fact]
    public void WithNoQualifyingAdapter_NothingIsSelected() =>
        Assert.Null(WindowsStructs.SelectPermanentMac([]));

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
        Assert.DoesNotContain("1A", new WindowsStructs.Adapter("{A}"u8.ToArray(), 6, MacA).ToString(), StringComparison.OrdinalIgnoreCase);

    [Fact]
    [SupportedOSPlatform("windows")]
    public void EveryCopiedAddress_IsWipedAfterTheSelection_WhateverTheOutcome()
    {
        var chosen = new WindowsStructs.Adapter("{A}"u8.ToArray(), 6, [1, 2, 3, 4, 5, 6]);
        var other = new WindowsStructs.Adapter("{B}"u8.ToArray(), 6, [6, 5, 4, 3, 2, 1]);
        var ignored = new WindowsStructs.Adapter("{C}"u8.ToArray(), 24, [9, 9, 9, 9, 9, 9]);

        var read = WindowsHardwareReader.SelectAndWipe([chosen, other, ignored]);

        Assert.Equal("value:01:02:03:04:05:06", HardwareVectors.Describe(read));
        foreach (var adapter in new[] { chosen, other, ignored })
        {
            Assert.All(adapter.Address, b => Assert.Equal(0, b));
        }

        var none = new WindowsStructs.Adapter("{D}"u8.ToArray(), 24, [7, 7, 7, 7, 7, 7]);
        Assert.Equal("reason:missing", HardwareVectors.Describe(WindowsHardwareReader.SelectAndWipe([none])));
        Assert.All(none.Address, b => Assert.Equal(0, b));
    }
}

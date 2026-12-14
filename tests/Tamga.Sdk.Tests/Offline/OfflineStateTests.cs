using System.Text;
using Tamga.Sdk.Offline;
using Xunit;

namespace Tamga.Sdk.Tests.Offline;

/// <summary>The sealed state record: it opens only for the licence key, account, product and fingerprint it was sealed for.</summary>
public sealed class OfflineStateTests
{
    private const string Account = "01936f3e-0000-7000-8000-00000000a001";
    private const string Product = "01936f3e-0000-7000-8000-00000000d001";

    private static OfflineStateSealer Sealer(string key = "LK-1", string account = Account, string product = Product, string fingerprint = "fp-1") =>
        new(key, account, product, fingerprint);

    private static OfflineStateRecord Full() => new()
    {
        Pending = new PendingOfflineRequest(OfflineRequestKind.Renew, "n", "d", "tor1.x", 10),
        Installed = new InstalledOfflineBundle("bundle", "jti-1", "lic", "mach", 100, 200),
        Receipts = [new StoredOfflineReceipt("jti-0", "tor1.y", "lic", "mach", 50)],
        Tombstones = ["jti-0"],
        HighWater = 1234,
        Writes = 7,
    };

    [Fact]
    public void ARecordOpensToWhatWasSealed()
    {
        var sealer = Sealer();
        var state = Full();

        var opened = sealer.Open(sealer.Seal(state));

        Assert.Equal(state.Pending, opened.Pending);
        Assert.Equal(state.Installed, opened.Installed);
        Assert.Equal(state.Receipts, opened.Receipts);
        Assert.Equal(state.Tombstones, opened.Tombstones);
        Assert.Equal(1234, opened.HighWater);
        Assert.Equal(7UL, opened.Writes);
    }

    [Fact]
    public void AnEmptyRecordRoundTrips()
    {
        var sealer = Sealer();

        var opened = sealer.Open(sealer.Seal(new OfflineStateRecord()));

        Assert.Null(opened.Pending);
        Assert.Null(opened.Installed);
        Assert.Empty(opened.Receipts);
    }

    [Fact]
    public void EachSealUsesAFreshNonce()
    {
        var sealer = Sealer();

        Assert.NotEqual(sealer.Seal(Full()), sealer.Seal(Full()));
    }

    [Fact]
    public void FlippingAnyOneByteIsTampering()
    {
        var sealer = Sealer();
        var blob = sealer.Seal(Full());

        for (var i = 0; i < blob.Length; i++)
        {
            var copy = (byte[])blob.Clone();
            copy[i] ^= 0x01;
            var ex = Assert.Throws<StateTamperedException>(() => sealer.Open(copy));
            Assert.Equal("STATE_TAMPERED", ex.Code);
        }
    }

    [Theory]
    [InlineData("LK-2", Account, Product, "fp-1")]
    [InlineData("LK-1", "01936f3e-0000-7000-8000-00000000a002", Product, "fp-1")]
    [InlineData("LK-1", Account, "01936f3e-0000-7000-8000-00000000d002", "fp-1")]
    [InlineData("LK-1", Account, Product, "fp-2")]
    public void ARecordDoesNotOpenForAnotherKeyAccountProductOrMachine(string key, string account, string product, string fingerprint)
    {
        var blob = Sealer().Seal(Full());

        Assert.Throws<StateTamperedException>(() => Sealer(key, account, product, fingerprint).Open(blob));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(11)]
    [InlineData(27)]
    public void ARecordTooShortToHoldNonceAndTagIsTampering(int length)
    {
        Assert.Throws<StateTamperedException>(() => Sealer().Open(new byte[length]));
    }

    [Theory]
    [InlineData("""{"v":2,"receipts":[],"tombstones":[],"high_water":0,"writes":0}""")]
    [InlineData("""{"receipts":[],"tombstones":[],"high_water":0,"writes":0}""")]
    [InlineData("""{"v":1,"extra":1,"receipts":[],"tombstones":[],"high_water":0,"writes":0}""")]
    [InlineData("""{"v":1,"receipts":{},"tombstones":[],"high_water":0,"writes":0}""")]
    [InlineData("""{"v":1,"receipts":[],"tombstones":[1],"high_water":0,"writes":0}""")]
    [InlineData("""{"v":1,"receipts":[],"tombstones":[],"high_water":"0","writes":0}""")]
    [InlineData("""{"v":1,"receipts":[],"tombstones":[],"high_water":0,"writes":-1}""")]
    [InlineData("""{"v":1,"pending":{"kind":"deactivate","nonce":"n","digest":"d","text":"t","created":1},"receipts":[],"tombstones":[],"high_water":0,"writes":0}""")]
    [InlineData("""{"v":1,"pending":{"kind":"renew","nonce":"n"},"receipts":[],"tombstones":[],"high_water":0,"writes":0}""")]
    [InlineData("""{"v":1,"pending":{"kind":"renew","nonce":"n","digest":"d","text":"t","created":1,"x":1},"receipts":[],"tombstones":[],"high_water":0,"writes":0}""")]
    [InlineData("""{"v":1,"v":1,"receipts":[],"tombstones":[],"high_water":0,"writes":0}""")]
    [InlineData("[]")]
    [InlineData("not json")]
    public void ASealedButMalformedRecordIsTampering(string json)
    {
        Assert.Throws<StateTamperedException>(() => OfflineStateJson.Read(Encoding.UTF8.GetBytes(json)));
    }

    [Fact]
    public void MoreReceiptsOrTombstonesThanTheLimitIsTampering()
    {
        var receipts = Enumerable.Range(0, 17).Select(i => new StoredOfflineReceipt($"j{i}", "t", "l", "m", i)).ToList();
        var tombstones = Enumerable.Range(0, 17).Select(i => $"j{i}").ToList();

        Assert.Throws<StateTamperedException>(() => OfflineStateJson.Read(OfflineStateJson.Write(new OfflineStateRecord { Receipts = receipts })));
        Assert.Throws<StateTamperedException>(() => OfflineStateJson.Read(OfflineStateJson.Write(new OfflineStateRecord { Tombstones = tombstones })));
    }

    [Fact]
    public void OnlyTheLastSixteenTombstonesAreKept()
    {
        var state = new OfflineStateRecord();

        for (var i = 0; i < 20; i++)
        {
            state = state.WithTombstone($"j{i}");
        }

        Assert.Equal(16, state.Tombstones.Count);
        Assert.False(state.HasTombstone("j3"));
        Assert.True(state.HasTombstone("j4"));
        Assert.True(state.HasTombstone("j19"));
    }

    [Fact]
    public void APendingRequestLivesThirtyDays()
    {
        var state = new OfflineStateRecord { Pending = new PendingOfflineRequest(OfflineRequestKind.Activate, "n", "d", "t", 1000) };
        const long ThirtyDays = 30L * 24 * 3600;

        Assert.NotNull(state.LivePending(1000 + ThirtyDays));
        Assert.Null(state.LivePending(1000 + ThirtyDays + 1));
        Assert.Null(new OfflineStateRecord().LivePending(0));
    }
}

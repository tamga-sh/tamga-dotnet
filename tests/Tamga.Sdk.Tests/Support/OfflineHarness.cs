using Tamga.Sdk.Checkout;
using Tamga.Sdk.Offline;
using Tamga.Sdk.Testing;

namespace Tamga.Sdk.Tests.Support;

/// <summary>A clock a test moves by hand.</summary>
internal sealed class ManualClock(long unixSeconds) : TimeProvider
{
    public long Unix { get; set; } = unixSeconds;

    public override DateTimeOffset GetUtcNow() => DateTimeOffset.FromUnixTimeSeconds(Unix);
}

/// <summary>A backend that counts its writes and can be told to fail them.</summary>
internal sealed class ProbeBackend : IOfflineStateBackend
{
    public MemoryOfflineStateBackend Inner { get; } = new();

    public int Stores { get; private set; }

    public bool FailStores { get; set; }

    /// <summary>What a failing store throws (default an <see cref="IOException"/>).</summary>
    public Exception StoreFailure { get; set; } = new IOException("the disk is full");

    /// <summary>Runs (once) just before the next lock is taken: where a test interleaves another writer.</summary>
    public Action? BeforeLock { get; set; }

    /// <summary>How many times the lock was taken.</summary>
    public int Locks { get; private set; }

    /// <summary>Makes taking the lock fail, the way a stuck lock file does.</summary>
    public bool FailLock { get; set; }

    /// <summary>What a failing lock throws (default an <see cref="IOException"/>).</summary>
    public Exception LockFailure { get; set; } = new IOException("the lock stayed taken");

    /// <summary>Makes the record read as absent, as if it vanished under the caller.</summary>
    public bool HideRecord { get; set; }

    public IDisposable AcquireLock()
    {
        if (FailLock)
        {
            throw LockFailure;
        }

        Locks++;
        var hook = BeforeLock;
        BeforeLock = null;
        hook?.Invoke();
        return Inner.AcquireLock();
    }

    public byte[]? Load() => HideRecord ? null : Inner.Load();

    public void Store(byte[] data)
    {
        if (FailStores)
        {
            throw StoreFailure;
        }

        Stores++;
        Inner.Store(data);
    }
}

/// <summary>An activator over a memory state, a manual clock and a test signing key, with the bundle signer next to it.</summary>
internal sealed class OfflineHarness
{
    public const long Start = 1_900_000_000;
    public const string LicenseKey = TestDefaults.LicenseKey;
    public const string Fingerprint = TestDefaults.Fingerprint;

    public OfflineHarness(
        long? now = null,
        TestSigningKey? key = null,
        SigningKeySet? keys = null,
        Func<OfflineConfig, OfflineConfig>? configure = null,
        string licenseKey = LicenseKey,
        string fingerprint = Fingerprint)
    {
        Clock = new ManualClock(now ?? Start);
        Key = key ?? TestSigningKey.FromSeed(new byte[32].Select((_, i) => (byte)(i + 1)).ToArray());
        Backend = new ProbeBackend();
        var config = new OfflineConfig
        {
            AccountId = TestDefaults.AccountId,
            ProductId = TestDefaults.ProductId,
            LicenseKey = licenseKey,
            Fingerprint = fingerprint,
            TrustedKeys = keys ?? TestSigningKey.CreateKeySet(Key),
            State = Backend,
            TimeProvider = Clock,
        };
        Config = configure?.Invoke(config) ?? config;
        Activator = new OfflineActivator(Config);
    }

    public ManualClock Clock { get; }

    public TestSigningKey Key { get; }

    public ProbeBackend Backend { get; }

    public OfflineConfig Config { get; }

    public OfflineActivator Activator { get; }

    /// <summary>A bundle answering <paramref name="request"/>, issued at the harness clock unless the options say otherwise.</summary>
    public string Answer(OfflineRequest request, TestOfflineBundleOptions? options = null) =>
        TestOfflineBundles.Bundle(Key, request.Text, (options ?? new TestOfflineBundleOptions()) with
        {
            LicenseKey = Config.LicenseKey,
            IssuedAt = options?.IssuedAt ?? Clock.GetUtcNow(),
        });

    /// <summary>Bundle options for a machine other than the default one: an import voids the pending receipts of its own machine only.</summary>
    public static TestOfflineBundleOptions Machine(int n) => new() { MachineId = new Guid($"01936f3e-0000-7000-8000-{0x1000 + n:x12}") };

    /// <summary>Requests and imports an activation, returning the bundle text.</summary>
    public string Activate(TestOfflineBundleOptions? options = null)
    {
        var bundle = Answer(Activator.CreateRequest(OfflineRequestKind.Activate), options);
        Activator.ImportBundle(bundle);
        return bundle;
    }

    /// <summary>Writes a record straight into the state, sealed the way the activator seals it.</summary>
    public void Seed(OfflineStateRecord state) =>
        Backend.Inner.Store(new OfflineStateSealer(Config.LicenseKey, Config.AccountId.ToString("D"), Config.ProductId.ToString("D"), Config.Fingerprint!).Seal(state));

    /// <summary>The state record, or an empty one when nothing was stored yet.</summary>
    public OfflineStateRecord Peek0() => Backend.Inner.Load() is null ? new OfflineStateRecord() : Peek();

    public OfflineStateRecord Peek() =>
        new OfflineStateSealer(Config.LicenseKey, Config.AccountId.ToString("D"), Config.ProductId.ToString("D"), Config.Fingerprint!).Open(Backend.Inner.Load()!);
}

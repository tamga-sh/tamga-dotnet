using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Tamga.Sdk.Models;
using Tamga.Sdk.Offline;
using Tamga.Sdk.Tests.Support;
using Xunit;

namespace Tamga.Sdk.Tests;

/// <summary>Installation identity, heartbeat sequence and the environment header.</summary>
public class InstallationIdentityTests
{
    private static (TamgaClient Client, MockHttpMessageHandler Handler) MakeClient(string? environment = null)
    {
        var handler = new MockHttpMessageHandler();
        var options = new TamgaClientOptions
        {
            AccountId = "acct-1",
            BaseUrl = "https://api.tamga.test",
            Auth = new AuthTransport.License("LICENCE-KEY"),
            Environment = environment,
        };
        return (new TamgaClient(options, new HttpClient(handler)), handler);
    }

    private static string MachineBody(Guid id, string? sequence = null, string? status = null)
    {
        var body = new JsonObject
        {
            ["data"] = new JsonObject
            {
                ["type"] = "machines",
                ["id"] = id.ToString(),
                ["attributes"] = new JsonObject { ["heartbeat_status"] = "ALIVE" },
            },
        };
        if (sequence is not null)
        {
            body["meta"] = new JsonObject { ["sequence"] = sequence, ["sequence_status"] = status };
        }

        return body.ToJsonString();
    }

    private static JsonElement SentMeta(MockHttpMessageHandler handler, int index) =>
        JsonDocument.Parse(handler.Requests[index].Body!).RootElement.GetProperty("meta");

    [Fact]
    public void TheSharedVector_Matches() => Assert.Equal(
        "2b573eac3c2c555872209a38c5f52d28c0d74ec4d040e8a855039484e0b4b186",
        InstallationIdentity.ComputeFingerprint("2f1e4c9a-7b3d-4e8f-9a41-5b6c7d8e9f00"));

    [Fact]
    public void LoadOrCreate_GeneratesAVersion4Id_Once()
    {
        var storage = new MemoryOfflineStateBackend();

        var first = InstallationIdentity.LoadOrCreate(storage);
        var second = InstallationIdentity.LoadOrCreate(storage);

        Assert.Matches("^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$", first.InstallationId);
        Assert.Equal(first.InstallationId, second.InstallationId);
        Assert.Equal(InstallationIdentity.ComputeFingerprint(first.InstallationId), first.Fingerprint);
    }

    [Theory]
    [InlineData("")]
    [InlineData("garbage")]
    [InlineData("[]")]
    [InlineData("{\"v\":2,\"installation_id\":\"2f1e4c9a-7b3d-4e8f-9a41-5b6c7d8e9f00\"}")]
    [InlineData("{\"v\":1}")]
    public void ADamagedRecord_IsRefused_AndNotOverwritten(string stored)
    {
        var storage = new MemoryOfflineStateBackend();
        storage.Store(Encoding.UTF8.GetBytes(stored));

        Assert.Throws<InstallationIdentityException>(() => InstallationIdentity.LoadOrCreate(storage));
        Assert.Equal(stored, Encoding.UTF8.GetString(storage.Load()!));
    }

    [Fact]
    public void TheFileBackend_DoesNotShareAFileWithTheActivator()
    {
        var directory = Directory.CreateTempSubdirectory("tamga-id-");
        try
        {
            var identity = FileOfflineStateBackend.ForInstallationIdentity(directory.FullName);

            var first = InstallationIdentity.LoadOrCreate(identity);

            Assert.Null(new FileOfflineStateBackend(directory.FullName).Load());
            Assert.Equal(first.InstallationId, InstallationIdentity.LoadOrCreate(identity).InstallationId);
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task ActivateInstallation_SendsTheProvenance()
    {
        var (client, handler) = MakeClient();
        var identity = InstallationIdentity.LoadOrCreate(new MemoryOfflineStateBackend());
        handler.Enqueue(HttpStatusCode.Conflict, "{\"errors\":[{\"status\":\"409\",\"code\":\"MACHINE_LIMIT\"}]}");

        await Assert.ThrowsAsync<TamgaApiException>(() => client.ActivateInstallationAsync(
            identity, new CreateMachineRequest { Fingerprint = identity.Fingerprint, LicenseId = Guid.NewGuid() }));

        var metadata = JsonDocument.Parse(handler.Requests[0].Body!).RootElement
            .GetProperty("data").GetProperty("attributes").GetProperty("metadata").GetProperty("fingerprint");
        Assert.Equal("{\"scheme\":\"tamga-install-v1\",\"source\":\"installation-id\"}", metadata.GetRawText());
    }

    [Fact]
    public async Task ActivateInstallation_RefusesAnotherFingerprint()
    {
        var (client, _) = MakeClient();
        var identity = InstallationIdentity.LoadOrCreate(new MemoryOfflineStateBackend());

        await Assert.ThrowsAsync<ArgumentException>(() => client.ActivateInstallationIdempotentAsync(
            identity, new CreateMachineRequest { Fingerprint = "other", LicenseId = Guid.NewGuid() }));
    }

    [Fact]
    public async Task Ping_SendsNullFirst_StoresTheAnswer_AndPresentsItNext()
    {
        var (client, handler) = MakeClient();
        var storage = new MemoryOfflineStateBackend();
        var identity = InstallationIdentity.LoadOrCreate(storage);
        var machine = Guid.NewGuid();
        handler.Enqueue(HttpStatusCode.OK, MachineBody(machine, "s1", "ENROLLED"));
        handler.Enqueue(HttpStatusCode.OK, MachineBody(machine, "s2", "OK"));

        var first = await client.PingHeartbeatWithSequenceAsync(machine, identity.HeartbeatSequence);
        Assert.Contains("\"s1\"", Encoding.UTF8.GetString(storage.Load()!), StringComparison.Ordinal);
        var second = await client.PingHeartbeatWithSequenceAsync(machine, InstallationIdentity.LoadOrCreate(storage).HeartbeatSequence);

        Assert.Equal(HeartbeatSequenceStatus.Enrolled, first.SequenceStatus);
        Assert.Equal(HeartbeatSequenceStatus.Ok, second.SequenceStatus);
        Assert.Equal(JsonValueKind.Null, SentMeta(handler, 0).GetProperty("sequence").ValueKind);
        Assert.Equal("s1", SentMeta(handler, 1).GetProperty("sequence").GetString());
        var boot = SentMeta(handler, 0).GetProperty("boot").GetString()!;
        Assert.Matches("^[A-Za-z0-9_-]{16,64}$", boot);
        Assert.Equal(boot, SentMeta(handler, 1).GetProperty("boot").GetString());
        Assert.DoesNotContain(boot, Encoding.UTF8.GetString(storage.Load()!), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Ping_ForAnotherMachine_DoesNotPresentTheOldSequence()
    {
        var (client, handler) = MakeClient();
        var identity = InstallationIdentity.LoadOrCreate(new MemoryOfflineStateBackend());
        var (first, second) = (Guid.NewGuid(), Guid.NewGuid());
        handler.Enqueue(HttpStatusCode.OK, MachineBody(first, "s1", "ENROLLED"));
        handler.Enqueue(HttpStatusCode.OK, MachineBody(second, "t1", "ENROLLED"));

        await client.PingHeartbeatWithSequenceAsync(first, identity.HeartbeatSequence);
        await client.PingHeartbeatWithSequenceAsync(second, identity.HeartbeatSequence);

        Assert.Equal(JsonValueKind.Null, SentMeta(handler, 1).GetProperty("sequence").ValueKind);
    }

    [Fact]
    public async Task Ping_AgainstAServerWithoutSequences_ReportsNoStatus()
    {
        var (client, handler) = MakeClient();
        var identity = InstallationIdentity.LoadOrCreate(new MemoryOfflineStateBackend());
        var machine = Guid.NewGuid();
        handler.Enqueue(HttpStatusCode.OK, MachineBody(machine));

        var ping = await client.PingHeartbeatWithSequenceAsync(machine, identity.HeartbeatSequence);

        Assert.Null(ping.SequenceStatus);
    }

    [Fact]
    public async Task APlainPing_SendsNoBody()
    {
        var (client, handler) = MakeClient();
        var machine = Guid.NewGuid();
        handler.Enqueue(HttpStatusCode.OK, MachineBody(machine));

        await client.PingHeartbeatAsync(machine);

        Assert.Null(handler.Requests[0].Body);
    }

    [Theory]
    [InlineData("DUPLICATE", HeartbeatSequenceStatus.Duplicate)]
    [InlineData("REGRESSED", HeartbeatSequenceStatus.Regressed)]
    [InlineData("UNKNOWN", HeartbeatSequenceStatus.Unknown)]
    [InlineData("RESET", HeartbeatSequenceStatus.Reset)]
    [InlineData("SOMETHING_NEW", HeartbeatSequenceStatus.Unrecognized)]
    public async Task TheScheduler_SurfacesANonOkStatus(string wire, HeartbeatSequenceStatus expected)
    {
        var (client, handler) = MakeClient();
        var identity = InstallationIdentity.LoadOrCreate(new MemoryOfflineStateBackend());
        var machine = Guid.NewGuid();
        handler.Enqueue(HttpStatusCode.OK, MachineBody(machine, "s1", wire));
        var seen = new TaskCompletionSource<HeartbeatPing>(TaskCreationOptions.RunContinuationsAsynchronously);

        await using var scheduler = new HeartbeatScheduler(client, machine, TimeSpan.FromSeconds(1)) { Sequence = identity.HeartbeatSequence };
        scheduler.SequenceNotOk += ping => seen.TrySetResult(ping);
        scheduler.Start();

        var result = await seen.Task.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(expected, result.SequenceStatus);
    }

    [Theory]
    [InlineData("production")]
    [InlineData("01890a5d-ac96-774b-bcce-b302099a8057")]
    public async Task TheEnvironmentOption_IsSentAsAHeader(string environment)
    {
        var (client, handler) = MakeClient(environment);
        handler.Enqueue(HttpStatusCode.OK, MachineBody(Guid.NewGuid()));

        await client.PingHeartbeatAsync(Guid.NewGuid());

        Assert.Equal(environment, Assert.Single(handler.Requests[0].Request.Headers.GetValues("Tamga-Environment")));
    }

    [Fact]
    public async Task WithoutTheOption_NoEnvironmentHeaderIsSent()
    {
        var (client, handler) = MakeClient();
        handler.Enqueue(HttpStatusCode.OK, MachineBody(Guid.NewGuid()));

        await client.PingHeartbeatAsync(Guid.NewGuid());

        Assert.False(handler.Requests[0].Request.Headers.Contains("Tamga-Environment"));
    }

    [Theory]
    [InlineData("")]
    [InlineData("a b")]
    [InlineData("a\r\nX-Evil: 1")]
    public void AnUnsafeEnvironmentValue_IsRefused(string value) =>
        Assert.Throws<ArgumentException>(() => MakeClient(value));

    [Fact]
    public async Task EachMachine_KeepsItsOwnSequence()
    {
        var (client, handler) = MakeClient();
        var storage = new MemoryOfflineStateBackend();
        var identity = InstallationIdentity.LoadOrCreate(storage);
        var (first, second) = (Guid.NewGuid(), Guid.NewGuid());
        handler.Enqueue(HttpStatusCode.OK, MachineBody(first, "s1", "ENROLLED"));
        handler.Enqueue(HttpStatusCode.OK, MachineBody(second, "t1", "ENROLLED"));
        handler.Enqueue(HttpStatusCode.OK, MachineBody(first, "s2", "OK"));
        handler.Enqueue(HttpStatusCode.OK, MachineBody(second, "t2", "OK"));

        foreach (var machine in new[] { first, second, first, second })
        {
            await client.PingHeartbeatWithSequenceAsync(machine, identity.HeartbeatSequence);
        }

        Assert.Equal("s1", SentMeta(handler, 2).GetProperty("sequence").GetString());
        Assert.Equal("t1", SentMeta(handler, 3).GetProperty("sequence").GetString());
    }

    [Fact]
    public async Task ARecordWithOnePair_IsStillRead()
    {
        var (client, handler) = MakeClient();
        var machine = Guid.NewGuid();
        var storage = new MemoryOfflineStateBackend();
        storage.Store(Encoding.UTF8.GetBytes(
            $"{{\"v\":1,\"installation_id\":\"2f1e4c9a-7b3d-4e8f-9a41-5b6c7d8e9f00\",\"machine_id\":\"{machine}\",\"sequence\":\"old\"}}"));
        handler.Enqueue(HttpStatusCode.OK, MachineBody(machine, "new", "OK"));

        await client.PingHeartbeatWithSequenceAsync(machine, InstallationIdentity.LoadOrCreate(storage).HeartbeatSequence);

        Assert.Equal("old", SentMeta(handler, 0).GetProperty("sequence").GetString());
    }

    [Fact]
    public async Task AFailedSave_PresentsTheOldValueNext_AndRecoversOnDuplicate()
    {
        var (client, handler) = MakeClient();
        var storage = new FlakyBackend();
        var identity = InstallationIdentity.LoadOrCreate(storage);
        var machine = Guid.NewGuid();
        handler.Enqueue(HttpStatusCode.OK, MachineBody(machine, "s1", "ENROLLED"));
        handler.Enqueue(HttpStatusCode.OK, MachineBody(machine, "s2", "OK"));
        handler.Enqueue(HttpStatusCode.OK, MachineBody(machine, "s2", "DUPLICATE"));
        handler.Enqueue(HttpStatusCode.OK, MachineBody(machine, "s3", "OK"));
        await client.PingHeartbeatWithSequenceAsync(machine, identity.HeartbeatSequence);

        storage.FailWrites = true;
        var failure = await Assert.ThrowsAsync<InstallationIdentityException>(
            () => client.PingHeartbeatWithSequenceAsync(machine, identity.HeartbeatSequence));
        storage.FailWrites = false;
        var recovered = await client.PingHeartbeatWithSequenceAsync(machine, identity.HeartbeatSequence);
        await client.PingHeartbeatWithSequenceAsync(machine, identity.HeartbeatSequence);

        Assert.IsType<IOException>(failure.InnerException);
        Assert.Equal(HeartbeatSequenceStatus.Duplicate, recovered.SequenceStatus);
        Assert.Equal("s1", SentMeta(handler, 2).GetProperty("sequence").GetString());
        Assert.Equal("s2", SentMeta(handler, 3).GetProperty("sequence").GetString());
    }

    [Fact]
    public async Task APing_WaitsForTheStoresLock_AndTheWaitCanBeCancelled()
    {
        var (client, handler) = MakeClient();
        var storage = new MemoryOfflineStateBackend();
        var identity = InstallationIdentity.LoadOrCreate(storage);
        var machine = Guid.NewGuid();
        handler.Enqueue(HttpStatusCode.OK, MachineBody(machine, "s1", "ENROLLED"));
        var held = storage.AcquireLock();
        using var cancel = new CancellationTokenSource(TimeSpan.FromMilliseconds(100));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => client.PingHeartbeatWithSequenceAsync(machine, identity.HeartbeatSequence, cancel.Token));
        Assert.Empty(handler.Requests);
        held.Dispose();

        // The abandoned attempt gave the lock back, so the next ping gets it.
        var ping = await client.PingHeartbeatWithSequenceAsync(machine, identity.HeartbeatSequence)
            .WaitAsync(TimeSpan.FromSeconds(30));
        Assert.Equal(HeartbeatSequenceStatus.Enrolled, ping.SequenceStatus);
    }

    [Fact]
    public void AStoreThatFails_IsReportedAsAnIdentityError()
    {
        var failure = Assert.Throws<InstallationIdentityException>(
            () => InstallationIdentity.LoadOrCreate(new FlakyBackend { FailWrites = true }));

        Assert.IsType<IOException>(failure.InnerException);
    }

    [Fact]
    public async Task TheScheduler_StillPings_WhenTheIdentityCannotBeRead()
    {
        var (client, handler) = MakeClient();
        var storage = new MemoryOfflineStateBackend();
        var identity = InstallationIdentity.LoadOrCreate(storage);
        storage.Store(Encoding.UTF8.GetBytes("damaged"));
        var machine = Guid.NewGuid();
        handler.Enqueue(HttpStatusCode.OK, MachineBody(machine));
        var events = new List<string>();
        var pinged = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var scheduler = new HeartbeatScheduler(client, machine, TimeSpan.FromSeconds(1)) { Sequence = identity.HeartbeatSequence };
        scheduler.Faulted += ex => events.Add(ex.GetType().Name);
        scheduler.Pinged += _ =>
        {
            events.Add("pinged");
            pinged.TrySetResult();
        };

        scheduler.Start();
        await pinged.Task.WaitAsync(TimeSpan.FromSeconds(30));

        Assert.Equal([nameof(InstallationIdentityException), "pinged"], events.Take(2));
        Assert.Null(handler.Requests[0].Body);
    }

    [Theory]
    [InlineData("\"machine_id\":\"2f1e4c9a-7b3d-4e8f-9a41-5b6c7d8e9f00\",\"sequence\":null")]
    [InlineData("\"machines\":{\"2f1e4c9a-7b3d-4e8f-9a41-5b6c7d8e9f00\":null}")]
    public void ARecordWithANullSequence_IsRefused(string machines)
    {
        var storage = new MemoryOfflineStateBackend();
        storage.Store(Encoding.UTF8.GetBytes($"{{\"v\":1,\"installation_id\":\"2f1e4c9a-7b3d-4e8f-9a41-5b6c7d8e9f00\",{machines}}}"));

        Assert.Throws<InstallationIdentityException>(() => InstallationIdentity.LoadOrCreate(storage));
    }

    [Fact]
    public void AnOversizedRecord_IsRefused()
    {
        var storage = new MemoryOfflineStateBackend();
        storage.Store(Encoding.UTF8.GetBytes(new string(' ', 9000)));

        Assert.Throws<InstallationIdentityException>(() => InstallationIdentity.LoadOrCreate(storage));
    }

    [Fact]
    public async Task APing_RefusesAReplacedOrVanishedRecord()
    {
        var (client, handler) = MakeClient();
        var storage = new FlakyBackend();
        var identity = InstallationIdentity.LoadOrCreate(storage);

        storage.Store(Encoding.UTF8.GetBytes("{\"v\":1,\"installation_id\":\"2f1e4c9a-7b3d-4e8f-9a41-5b6c7d8e9f00\"}"));
        var replaced = await Assert.ThrowsAsync<InstallationIdentityException>(
            () => client.PingHeartbeatWithSequenceAsync(Guid.NewGuid(), identity.HeartbeatSequence));
        storage.Vanished = true;
        var vanished = await Assert.ThrowsAsync<InstallationIdentityException>(
            () => client.PingHeartbeatWithSequenceAsync(Guid.NewGuid(), identity.HeartbeatSequence));

        Assert.Contains("replaced", replaced.Message, StringComparison.Ordinal);
        Assert.Contains("gone", vanished.Message, StringComparison.Ordinal);
        Assert.Empty(handler.Requests);
    }

    [Fact]
    public async Task ALockThatFailsAfterTheWaitWasCancelled_DoesNotReachTheNextPing()
    {
        var (client, handler) = MakeClient();
        var storage = new FlakyBackend();
        var identity = InstallationIdentity.LoadOrCreate(storage);
        var machine = Guid.NewGuid();
        handler.Enqueue(HttpStatusCode.OK, MachineBody(machine, "s1", "ENROLLED"));
        using var release = new ManualResetEventSlim();
        storage.FailNextLockAfter = release;
        using var cancel = new CancellationTokenSource(TimeSpan.FromMilliseconds(100));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => client.PingHeartbeatWithSequenceAsync(machine, identity.HeartbeatSequence, cancel.Token));
        release.Set();

        var ping = await client.PingHeartbeatWithSequenceAsync(machine, identity.HeartbeatSequence);
        Assert.Equal(HeartbeatSequenceStatus.Enrolled, ping.SequenceStatus);
    }

    [Fact]
    public async Task APingAnsweredWithoutAMachine_IsAnError()
    {
        var (client, handler) = MakeClient();
        var identity = InstallationIdentity.LoadOrCreate(new MemoryOfflineStateBackend());
        handler.Enqueue(HttpStatusCode.OK, "{\"data\":null}");

        await Assert.ThrowsAnyAsync<TamgaApiException>(
            () => client.PingHeartbeatWithSequenceAsync(Guid.NewGuid(), identity.HeartbeatSequence));
    }

    [Theory]
    [InlineData("{\"sequence\":null,\"sequence_status\":null}")]
    [InlineData("{}")]
    [InlineData("null")]
    public async Task APingWithoutUsableMeta_StoresNothing(string meta)
    {
        var (client, handler) = MakeClient();
        var storage = new MemoryOfflineStateBackend();
        var identity = InstallationIdentity.LoadOrCreate(storage);
        var before = storage.Load();
        var machine = Guid.NewGuid();
        handler.Enqueue(HttpStatusCode.OK, MachineBody(machine)[..^1] + $",\"meta\":{meta}}}");

        var ping = await client.PingHeartbeatWithSequenceAsync(machine, identity.HeartbeatSequence);

        Assert.Null(ping.SequenceStatus);
        Assert.Equal(before, storage.Load());
    }

    [Fact]
    public async Task TheScheduler_ReportsBothFailures_WhenThePlainPingFailsToo()
    {
        var (client, handler) = MakeClient();
        var storage = new MemoryOfflineStateBackend();
        var identity = InstallationIdentity.LoadOrCreate(storage);
        storage.Store(Encoding.UTF8.GetBytes("damaged"));
        handler.Enqueue(HttpStatusCode.NotFound, "{\"errors\":[{\"status\":\"404\",\"code\":\"NOT_FOUND\"}]}");
        var failures = new List<Exception>();
        var both = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var scheduler = new HeartbeatScheduler(client, Guid.NewGuid(), TimeSpan.FromSeconds(1)) { Sequence = identity.HeartbeatSequence };
        scheduler.Faulted += ex =>
        {
            failures.Add(ex);
            if (failures.Count == 2)
            {
                both.TrySetResult();
            }
        };

        scheduler.Start();
        await both.Task.WaitAsync(TimeSpan.FromSeconds(30));

        Assert.IsType<InstallationIdentityException>(failures[0]);
        Assert.IsAssignableFrom<TamgaApiException>(failures[1]);
    }

    [Fact]
    public void TheInstallationStrength_IsKnown()
    {
        Assert.Equal("INSTALLATION", FingerprintStrength.Installation.Value);
        Assert.True(FingerprintStrength.Installation.IsKnown);
    }

    private sealed class FlakyBackend : IOfflineStateBackend
    {
        private readonly MemoryOfflineStateBackend _inner = new();

        public bool FailWrites { get; set; }

        public bool Vanished { get; set; }

        public ManualResetEventSlim? FailNextLockAfter { get; set; }

        public IDisposable AcquireLock()
        {
            if (FailNextLockAfter is not { } release)
            {
                return _inner.AcquireLock();
            }

            FailNextLockAfter = null;
            release.Wait();
            throw new IOException("lock timeout");
        }

        public byte[]? Load() => Vanished ? null : _inner.Load();

        public void Store(byte[] data)
        {
            if (FailWrites)
            {
                throw new IOException("read only");
            }

            _inner.Store(data);
        }
    }
}

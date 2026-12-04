using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Tamga.Sdk.Checkout;
using Tamga.Sdk.Models;
using Tamga.Sdk.Tests.Support;
using Xunit;

namespace Tamga.Sdk.Tests;

/// <summary>
/// The server's fingerprint provenance (tamga-api 0.5.2): the four read-only machine attributes, the
/// policy minimum and the list filter. Every shape is what the server's own serializers emit, plus the
/// two shapes an SDK must keep decoding: a response from a server that predates the attributes and a
/// strength level it does not know yet.
/// </summary>
public class MachineFingerprintProvenanceTests
{
    private static (TamgaClient Client, MockHttpMessageHandler Handler) MakeClient()
    {
        var handler = new MockHttpMessageHandler();
        var httpClient = new HttpClient(handler);
        var options = new TamgaClientOptions { AccountId = "acct-1", BaseUrl = "https://api.tamga.test" };
        return (new TamgaClient(options, httpClient), handler);
    }

    private static JsonObject MachineResource(Guid id, JsonObject? provenance = null)
    {
        var attributes = new JsonObject
        {
            ["fingerprint"] = "fp-abc123",
            ["name"] = "workstation",
            ["heartbeat_status"] = "ALIVE",
            ["created"] = "2026-01-02T03:04:05Z",
            ["updated"] = "2026-01-02T03:04:06Z",
        };
        foreach (var (key, value) in provenance ?? new JsonObject())
        {
            attributes[key] = value?.DeepClone();
        }

        return new JsonObject { ["type"] = "machines", ["id"] = id.ToString(), ["attributes"] = attributes };
    }

    private static string MachineBody(Guid id, JsonObject? provenance = null) =>
        new JsonObject { ["data"] = MachineResource(id, provenance) }.ToJsonString();

    private static string ListBody(params JsonObject[] machines) => new JsonObject
    {
        ["data"] = new JsonArray(machines.Select(m => (JsonNode)m).ToArray()),
        ["meta"] = new JsonObject
        {
            ["page"] = new JsonObject { ["number"] = 1, ["size"] = 100, ["total"] = machines.Length, ["totalPages"] = 1 },
        },
    }.ToJsonString();

    private static JsonObject Provenance(string? scheme, string? source, string strength, bool belowMinimum) => new()
    {
        ["fingerprint_scheme"] = scheme,
        ["fingerprint_source"] = source,
        ["fingerprint_strength"] = strength,
        ["fingerprint_below_minimum"] = belowMinimum,
    };

    private static async Task<Machine> GetMachineWith(JsonObject? provenance)
    {
        var (client, handler) = MakeClient();
        var id = Guid.NewGuid();
        handler.Enqueue(HttpStatusCode.OK, MachineBody(id, provenance));
        return await client.GetMachineAsync(id);
    }

    [Fact]
    public async Task AMachineCarriesTheServersProvenanceAttributes()
    {
        var machine = await GetMachineWith(Provenance("tamga-hw-v1", "permanent-mac", "HARDWARE_WEAK", true));

        Assert.Equal("tamga-hw-v1", machine.FingerprintScheme);
        Assert.Equal("permanent-mac", machine.FingerprintSource);
        Assert.Equal(FingerprintStrength.HardwareWeak, machine.FingerprintStrength);
        Assert.True(machine.FingerprintBelowMinimum);
    }

    [Theory]
    [InlineData("HARDWARE")]
    [InlineData("HARDWARE_WEAK")]
    [InlineData("OS_INSTALL")]
    [InlineData("CUSTOM")]
    [InlineData("UNREPORTED")]
    public async Task EveryStrengthLevelTheServerStoresDecodesToItsOwnLevel(string wire)
    {
        var machine = await GetMachineWith(Provenance(null, null, wire, false));

        Assert.Equal(wire, machine.FingerprintStrength.Value);
        Assert.True(machine.FingerprintStrength.IsKnown);
        Assert.Equal(new FingerprintStrength(wire), machine.FingerprintStrength);
    }

    [Fact]
    public void TheFiveKnownLevelsAreDistinctAndSpelledLikeTheServer()
    {
        var levels = new[]
        {
            (FingerprintStrength.Hardware, "HARDWARE"),
            (FingerprintStrength.HardwareWeak, "HARDWARE_WEAK"),
            (FingerprintStrength.OsInstall, "OS_INSTALL"),
            (FingerprintStrength.Custom, "CUSTOM"),
            (FingerprintStrength.Unreported, "UNREPORTED"),
        };

        foreach (var (level, wire) in levels)
        {
            Assert.Equal(wire, level.Value);
            Assert.Equal(wire, level.ToString());
            Assert.True(level.IsKnown);
        }

        Assert.Equal(5, levels.Select(l => l.Item1).Distinct().Count());
    }

    [Fact]
    public async Task AResponseFromAServerWithoutProvenanceReadsAsUnreported()
    {
        // Servers before 0.5.2 send none of the four attributes.
        var machine = await GetMachineWith(null);

        Assert.Null(machine.FingerprintScheme);
        Assert.Null(machine.FingerprintSource);
        Assert.Equal(FingerprintStrength.Unreported, machine.FingerprintStrength);
        Assert.False(machine.FingerprintBelowMinimum);
    }

    [Fact]
    public async Task ANullStrengthReadsAsUnreportedToo()
    {
        var provenance = Provenance(null, null, "x", false);
        provenance["fingerprint_strength"] = null;

        var machine = await GetMachineWith(provenance);

        Assert.Equal(FingerprintStrength.Unreported, machine.FingerprintStrength);
    }

    [Fact]
    public async Task ALevelTheServerAddsLaterKeepsItsStringAndDoesNotBreakTheMachine()
    {
        var machine = await GetMachineWith(Provenance("tamga-hw-v2", "tpm-key", "HARDWARE_ATTESTED", false));

        Assert.Equal("HARDWARE_ATTESTED", machine.FingerprintStrength.Value);
        Assert.False(machine.FingerprintStrength.IsKnown);
        Assert.NotEqual(FingerprintStrength.Hardware, machine.FingerprintStrength);
        Assert.NotEqual(FingerprintStrength.Unreported, machine.FingerprintStrength);
        // The machine is still a whole, usable resource.
        Assert.Equal("fp-abc123", machine.Fingerprint);
        Assert.Equal("workstation", machine.Name);
        Assert.Equal("tpm-key", machine.FingerprintSource);
    }

    [Fact]
    public async Task TheMachineListCarriesProvenanceOnEveryItem()
    {
        var (client, handler) = MakeClient();
        handler.Enqueue(HttpStatusCode.OK, ListBody(
            MachineResource(Guid.NewGuid(), Provenance("tamga-hw-v1", "boot-disk-serial", "HARDWARE", false)),
            MachineResource(Guid.NewGuid(), Provenance("custom", null, "CUSTOM", true))));

        var page = await client.ListMachinesAsync();

        Assert.Equal(FingerprintStrength.Hardware, page.Items[0].FingerprintStrength);
        Assert.Equal(FingerprintStrength.Custom, page.Items[1].FingerprintStrength);
        Assert.True(page.Items[1].FingerprintBelowMinimum);
    }

    [Fact]
    public void TheStrengthDefaultsToUnreportedAndComparesOrdinally()
    {
        Assert.Equal(FingerprintStrength.Unreported, default);
        Assert.Equal("UNREPORTED", default(FingerprintStrength).Value);
        Assert.True(FingerprintStrength.Hardware == new FingerprintStrength("HARDWARE"));
        Assert.True(FingerprintStrength.Hardware != FingerprintStrength.HardwareWeak);
        Assert.Equal(FingerprintStrength.Hardware.GetHashCode(), new FingerprintStrength("HARDWARE").GetHashCode());
        // The wire spelling is exact: a differently-cased string is a different (unknown) level.
        Assert.NotEqual(FingerprintStrength.Hardware, new FingerprintStrength("hardware"));
        Assert.False(new FingerprintStrength("hardware").IsKnown);
        Assert.Throws<ArgumentNullException>(() => new FingerprintStrength(null!));
    }

    [Fact]
    public void TheStrengthSerializesAsItsWireSpellingAndRoundTrips()
    {
        foreach (var strength in new[]
        {
            FingerprintStrength.Hardware,
            FingerprintStrength.HardwareWeak,
            FingerprintStrength.OsInstall,
            FingerprintStrength.Custom,
            FingerprintStrength.Unreported,
            new FingerprintStrength("FUTURE"),
        })
        {
            var json = JsonSerializer.Serialize(strength);
            Assert.Equal($"\"{strength.Value}\"", json);
            Assert.Equal(strength, JsonSerializer.Deserialize<FingerprintStrength>(json));
        }

        Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<FingerprintStrength>("5"));
    }

    [Fact]
    public async Task ACreateRequestNeverWritesTheServerOwnedProvenanceAttributes()
    {
        var (client, handler) = MakeClient();
        handler.Enqueue(HttpStatusCode.Created, MachineBody(Guid.NewGuid()));

        await client.CreateMachineAsync(new CreateMachineRequest { Fingerprint = "fp-abc123", LicenseId = Guid.NewGuid() });

        var attributes = JsonNode.Parse(handler.Requests[0].Body!)!["data"]!["attributes"]!.AsObject();
        Assert.DoesNotContain(attributes, p => p.Key.StartsWith("fingerprint_", StringComparison.Ordinal) && p.Key != "fingerprint");
    }

    // ── policy minimum ────────────────────────────────────────────────────────

    private static async Task<Policy> GetPolicyWith(Action<JsonObject> attributes)
    {
        var (client, handler) = MakeClient();
        var id = Guid.NewGuid();
        var attrs = new JsonObject
        {
            ["product_id"] = Guid.NewGuid().ToString(),
            ["name"] = "Default",
            ["metadata"] = new JsonObject(),
        };
        attributes(attrs);
        handler.Enqueue(HttpStatusCode.OK, new JsonObject
        {
            ["data"] = new JsonObject { ["type"] = "policies", ["id"] = id.ToString(), ["attributes"] = attrs },
        }.ToJsonString());
        return await client.GetPolicyAsync(id);
    }

    [Fact]
    public async Task APolicyWithoutTheAttributeHasNoMinimum()
    {
        var policy = await GetPolicyWith(_ => { });

        Assert.Null(policy.FingerprintMinStrength);
    }

    [Fact]
    public async Task APolicyWithANullMinimumHasNoMinimum()
    {
        var policy = await GetPolicyWith(a => a["fingerprint_min_strength"] = null);

        Assert.Null(policy.FingerprintMinStrength);
    }

    [Theory]
    [InlineData("HARDWARE")]
    [InlineData("HARDWARE_WEAK")]
    [InlineData("OS_INSTALL")]
    public async Task APolicyReportsAKnownMinimum(string wire)
    {
        var policy = await GetPolicyWith(a => a["fingerprint_min_strength"] = wire);

        Assert.Equal(new FingerprintStrength(wire), policy.FingerprintMinStrength);
        Assert.True(policy.FingerprintMinStrength!.Value.IsKnown);
    }

    [Fact]
    public async Task APolicyKeepsAMinimumLevelItDoesNotKnow()
    {
        var policy = await GetPolicyWith(a => a["fingerprint_min_strength"] = "SOMETHING_NEW");

        Assert.Equal("SOMETHING_NEW", policy.FingerprintMinStrength!.Value.Value);
        Assert.False(policy.FingerprintMinStrength!.Value.IsKnown);
        Assert.Equal("Default", policy.Name);
    }

    // ── list filter ───────────────────────────────────────────────────────────

    [Fact]
    public async Task TheListFilterIsSentAsOneCommaSeparatedValue()
    {
        var (client, handler) = MakeClient();
        handler.Enqueue(HttpStatusCode.OK, ListBody(MachineResource(Guid.NewGuid(), Provenance(null, null, "OS_INSTALL", true))));

        var page = await client.ListMachinesAsync(new ListMachinesOptions
        {
            FingerprintStrengths = [FingerprintStrength.HardwareWeak, FingerprintStrength.OsInstall, FingerprintStrength.Unreported],
        });

        var query = handler.Requests[0].Request.RequestUri!.Query;
        Assert.Single(query.Split('&'), part => part.Contains("fingerprint_strength", StringComparison.Ordinal));
        Assert.Contains("filter%5Bfingerprint_strength%5D=HARDWARE_WEAK,OS_INSTALL,UNREPORTED", query);
        Assert.Equal(FingerprintStrength.OsInstall, page.Items[0].FingerprintStrength);
    }

    [Fact]
    public async Task AnUnknownLevelInTheFilterIsEscapedAndNeverSplitsTheQuery()
    {
        var (client, handler) = MakeClient();
        handler.Enqueue(HttpStatusCode.OK, ListBody());

        await client.ListMachinesAsync(new ListMachinesOptions
        {
            FingerprintStrengths = [FingerprintStrength.Hardware, new FingerprintStrength("A&B=C")],
        });

        var query = handler.Requests[0].Request.RequestUri!.Query;
        Assert.Contains("filter%5Bfingerprint_strength%5D=HARDWARE,A%26B%3DC", query);
    }

    [Fact]
    public async Task NoStrengthsMeansNoFilterParameter()
    {
        foreach (var strengths in new IReadOnlyCollection<FingerprintStrength>?[] { null, Array.Empty<FingerprintStrength>() })
        {
            var (client, handler) = MakeClient();
            handler.Enqueue(HttpStatusCode.OK, ListBody());

            await client.ListMachinesAsync(new ListMachinesOptions { FingerprintStrengths = strengths });

            Assert.DoesNotContain("fingerprint_strength", handler.Requests[0].Request.RequestUri!.Query);
        }
    }

    [Fact]
    public async Task TheExistingOverloadSendsNoStrengthFilter()
    {
        var (client, handler) = MakeClient();
        handler.Enqueue(HttpStatusCode.OK, ListBody());

        await client.ListMachinesAsync(pageNumber: 2, pageSize: 10, search: "x", licenseId: Guid.NewGuid());

        Assert.DoesNotContain("fingerprint_strength", handler.Requests[0].Request.RequestUri!.Query);
    }

    [Fact]
    public async Task TheOptionsOverloadSendsEveryOtherFilterToo()
    {
        var (client, handler) = MakeClient();
        var licenseId = Guid.NewGuid();
        handler.Enqueue(HttpStatusCode.OK, ListBody());

        await client.ListMachinesAsync(new ListMachinesOptions
        {
            PageNumber = 3,
            PageSize = 5000,
            Search = "needle",
            LicenseId = licenseId,
            FingerprintStrengths = [FingerprintStrength.Custom],
        });

        var query = handler.Requests[0].Request.RequestUri!.Query;
        Assert.Contains("page%5Bnumber%5D=3", query);
        Assert.Contains("page%5Bsize%5D=100", query);
        Assert.Contains("filter%5Bq%5D=needle", query);
        Assert.Contains($"filter%5Blicense%5D={licenseId}", query);
        Assert.Contains("filter%5Bfingerprint_strength%5D=CUSTOM", query);
    }

    [Fact]
    public async Task TheOptionsOverloadValidatesItsArguments()
    {
        var (client, _) = MakeClient();

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => client.ListMachinesAsync(new ListMachinesOptions { PageNumber = 0 }));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => client.ListMachinesAsync(new ListMachinesOptions { PageSize = 0 }));
    }

    // ── signed .machine files ────────────────────────────────────────────────

    private sealed class FixedClock(long unixSeconds) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.FromUnixTimeSeconds(unixSeconds);
    }

    private static Machine VerifiedMachine(OfflineFileBuilder b, JsonObject payload, bool encrypted) =>
        MachineFile.Parse(b.MachinePem(payload, encrypted)).VerifyWithKeySet(
            LicenseScheme.Ed25519Sign, b.KeySet, OfflineFileBuilder.LicenseKey, OfflineFileBuilder.Fingerprint,
            new MachineVerifyOptions { TimeProvider = new FixedClock(OfflineFileBuilder.Iat + 100) }).Machine;

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ASignedMachineFileCarriesTheProvenanceTheServerSignedIntoIt(bool encrypted)
    {
        using var b = new OfflineFileBuilder();
        var payload = b.MachinePayload(a =>
        {
            a["fingerprint_scheme"] = "tamga-hw-v1";
            a["fingerprint_source"] = "boot-disk-serial";
            a["fingerprint_strength"] = "HARDWARE";
            a["fingerprint_below_minimum"] = false;
        });

        var machine = VerifiedMachine(b, payload, encrypted);

        Assert.Equal("tamga-hw-v1", machine.FingerprintScheme);
        Assert.Equal("boot-disk-serial", machine.FingerprintSource);
        Assert.Equal(FingerprintStrength.Hardware, machine.FingerprintStrength);
        Assert.False(machine.FingerprintBelowMinimum);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AMachineFileIssuedBeforeProvenanceStillVerifiesAndReadsUnreported(bool encrypted)
    {
        using var b = new OfflineFileBuilder();

        var machine = VerifiedMachine(b, b.MachinePayload(), encrypted);

        Assert.Null(machine.FingerprintScheme);
        Assert.Null(machine.FingerprintSource);
        Assert.Equal(FingerprintStrength.Unreported, machine.FingerprintStrength);
        Assert.False(machine.FingerprintBelowMinimum);
    }

    [Fact]
    public void AMachineFileWithAnUnknownLevelStillVerifies()
    {
        using var b = new OfflineFileBuilder();
        var payload = b.MachinePayload(a => a["fingerprint_strength"] = "HARDWARE_ATTESTED");

        var machine = VerifiedMachine(b, payload, encrypted: true);

        Assert.Equal("HARDWARE_ATTESTED", machine.FingerprintStrength.Value);
        Assert.Equal(OfflineFileBuilder.Fingerprint, machine.Fingerprint);
    }
}

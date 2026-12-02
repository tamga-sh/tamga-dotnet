using System.Net;
using System.Text.Json;
using Tamga.Sdk.Models;
using Tamga.Sdk.Tests.Support;
using Xunit;

namespace Tamga.Sdk.Tests.Hardware;

public class FingerprintMetadataTests
{
    public static TheoryData<string> VectorCases { get; } = HardwareVectors.Names("metadata.json");

    [Theory]
    [MemberData(nameof(VectorCases))]
    public void TheActivationMetadata_MatchesTheVectors(string name)
    {
        var vector = HardwareVectors.Case("metadata.json", name);
        var input = vector.GetProperty("input");
        var callerJson = vector.GetProperty("caller_metadata");
        Dictionary<string, JsonElement>? caller = callerJson.ValueKind == JsonValueKind.Null
            ? null
            : callerJson.EnumerateObject().ToDictionary(p => p.Name, p => p.Value.Clone());
        var detected = input.GetProperty("kind").GetString() == "detected";

        HardwareFingerprint? fingerprint = null;
        CreateMachineRequest request;
        if (detected)
        {
            Assert.True(HardwareVectors.TryParseSource(input.GetProperty("source").GetString()!, out var source));
            fingerprint = new HardwareFingerprint(new string('0', 64), source);
            Assert.Equal(input.GetProperty("strength").GetString(), fingerprint.StrengthLabel);
            request = new CreateMachineRequest { Fingerprint = fingerprint.Value, LicenseId = LicenseId, Metadata = caller };
        }
        else
        {
            request = new CreateMachineRequest { Fingerprint = input.GetProperty("value").GetString()!, LicenseId = LicenseId, Metadata = caller };
        }

        var expect = vector.GetProperty("expect");
        if (expect.TryGetProperty("error", out var error))
        {
            Assert.Equal("reserved-key", error.GetString());
            var ex = Assert.Throws<ArgumentException>(() => detected ? FingerprintMetadata.ForDetected(request, fingerprint!) : FingerprintMetadata.ForCustom(request));
            Assert.Contains("'fingerprint'", ex.Message, StringComparison.Ordinal);
            return;
        }

        var sent = (detected ? FingerprintMetadata.ForDetected(request, fingerprint!) : FingerprintMetadata.ForCustom(request)).Metadata!;
        var actualJson = JsonSerializer.SerializeToElement(sent);
        Assert.True(
            HardwareVectors.JsonEquals(expect.GetProperty("metadata"), actualJson),
            $"expected {expect.GetProperty("metadata").GetRawText()} but got {actualJson.GetRawText()}");

        if (detected && caller is null)
        {
            Assert.True(HardwareVectors.JsonEquals(expect.GetProperty("metadata"), JsonSerializer.SerializeToElement(fingerprint!.ToMetadata())));
        }
    }

    [Fact]
    public void ToMetadata_ReturnsANewDictionaryEachCall()
    {
        var fingerprint = Detected();

        var first = fingerprint.ToMetadata();
        first["extra"] = JsonSerializer.SerializeToElement(1);

        Assert.Equal(["fingerprint"], fingerprint.ToMetadata().Keys);
    }

    private static readonly Guid LicenseId = Guid.Parse("5b0c1e5e-6d0b-4b8e-8a53-0f4a9d6a1a11");

    private static HardwareFingerprint Detected(HardwareFingerprintSource source = HardwareFingerprintSource.BootDiskSerial) =>
        new(new string('c', 64), source);

    private static (TamgaClient Client, MockHttpMessageHandler Handler) MakeClient()
    {
        var handler = new MockHttpMessageHandler();
        var options = new TamgaClientOptions { AccountId = "acct-1", BaseUrl = "https://api.tamga.test" };
        return (new TamgaClient(options, new HttpClient(handler)), handler);
    }

    private static string MachineJson(Guid id) => $$"""
    { "data": { "type": "machines", "id": "{{id}}", "attributes": { "fingerprint": "x", "heartbeat_status": "NOT_STARTED" } } }
    """;

    private static string ValidJson() => $$"""
    {
        "data": { "type": "licenses", "id": "{{LicenseId}}", "attributes": { "key": "L", "suspended": false, "uses": 0 } },
        "meta": { "ts": "2024-01-01T00:00:00Z", "valid": true, "detail": "ok", "code": "VALID" }
    }
    """;

    private static JsonElement SentMetadata(MockHttpMessageHandler handler)
    {
        using var doc = JsonDocument.Parse(handler.Requests[0].Body!);
        return doc.RootElement.GetProperty("data").GetProperty("attributes").GetProperty("metadata").Clone();
    }

    [Fact]
    public void ADetectedFingerprint_RecordsSchemeSourceAndStrength()
    {
        var json = FingerprintMetadata.Detected(Detected(HardwareFingerprintSource.PermanentMac));

        Assert.Equal("""{"scheme":"tamga-hw-v1","source":"permanent-mac","strength":"hardware-weak"}""", json.GetRawText());
    }

    [Fact]
    public void ACustomFingerprint_RecordsOnlyTheCustomScheme() =>
        Assert.Equal("""{"scheme":"custom"}""", FingerprintMetadata.Custom().GetRawText());

    [Fact]
    public void CallerMetadata_PassesThroughUnchanged_AndTheInputIsNotMutated()
    {
        var caller = new Dictionary<string, JsonElement>
        {
            ["plan"] = JsonSerializer.SerializeToElement("pro"),
            ["seats"] = JsonSerializer.SerializeToElement(3),
        };
        var request = new CreateMachineRequest { Fingerprint = "custom-fp", LicenseId = LicenseId, Metadata = caller };

        var sent = FingerprintMetadata.ForCustom(request).Metadata!;

        Assert.Equal("pro", sent["plan"].GetString());
        Assert.Equal(3, sent["seats"].GetInt32());
        Assert.Equal("custom", sent["fingerprint"].GetProperty("scheme").GetString());
        Assert.Equal(["plan", "seats"], caller.Keys.Order());
    }

    [Fact]
    public void TheCallersRequest_IsNeverMutated_ByEitherPath_AndTheStampIsBoundToTheValueItWasMadeFor()
    {
        var caller = new Dictionary<string, JsonElement> { ["plan"] = JsonSerializer.SerializeToElement("pro") };
        var fingerprint = Detected();
        var request = new CreateMachineRequest { Fingerprint = fingerprint.Value, LicenseId = LicenseId, Metadata = caller };

        var stamped = FingerprintMetadata.ForDetected(request, fingerprint);
        var custom = FingerprintMetadata.ForCustom(request);

        Assert.NotSame(request, stamped);
        Assert.NotSame(caller, stamped.Metadata);
        Assert.NotSame(caller, custom.Metadata);
        Assert.Same(caller, request.Metadata);
        Assert.Equal(["plan"], caller.Keys);
        Assert.Equal(fingerprint.Value, request.Fingerprint);

        // Editing the request afterwards cannot change what the stamp says: a different value is refused.
        var edited = request with { Fingerprint = "someone-elses-fingerprint" };
        Assert.Throws<ArgumentException>(() => FingerprintMetadata.ForDetected(edited, fingerprint));
        Assert.Equal("boot-disk-serial", stamped.Metadata!["fingerprint"].GetProperty("source").GetString());
    }

    [Fact]
    public void TheReservedKey_IsRefused_OnBothPaths_NeverOverwrittenOrDropped()
    {
        var caller = new Dictionary<string, JsonElement> { ["fingerprint"] = JsonSerializer.SerializeToElement("mine") };
        var custom = new CreateMachineRequest { Fingerprint = "custom-fp", LicenseId = LicenseId, Metadata = caller };
        var detected = new CreateMachineRequest { Fingerprint = Detected().Value, LicenseId = LicenseId, Metadata = caller };

        var first = Assert.Throws<ArgumentException>(() => FingerprintMetadata.ForCustom(custom));
        var second = Assert.Throws<ArgumentException>(() => FingerprintMetadata.ForDetected(detected, Detected()));

        Assert.Contains("reserved", first.Message, StringComparison.Ordinal);
        Assert.Contains("reserved", second.Message, StringComparison.Ordinal);
        Assert.Equal("mine", caller["fingerprint"].GetString());
    }

    [Fact]
    public void ADetectedActivation_RefusesARequestNamingADifferentFingerprint()
    {
        var request = new CreateMachineRequest { Fingerprint = "something-else", LicenseId = LicenseId };

        Assert.Throws<ArgumentException>(() => FingerprintMetadata.ForDetected(request, Detected()));
    }

    [Fact]
    public async Task ActivateMachineAsync_WithADetectedFingerprint_SendsItsMetadata()
    {
        var (client, handler) = MakeClient();
        handler.Enqueue(HttpStatusCode.OK, MachineJson(Guid.NewGuid()));
        handler.Enqueue(HttpStatusCode.OK, ValidJson());
        var fingerprint = Detected();

        await client.ActivateMachineAsync(fingerprint, new CreateMachineRequest { Fingerprint = fingerprint.Value, LicenseId = LicenseId });

        var sent = SentMetadata(handler).GetProperty("fingerprint");
        Assert.Equal("tamga-hw-v1", sent.GetProperty("scheme").GetString());
        Assert.Equal("boot-disk-serial", sent.GetProperty("source").GetString());
        Assert.Equal("hardware", sent.GetProperty("strength").GetString());
        Assert.Contains(fingerprint.Value, handler.Requests[0].Body!, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ActivateMachineAsync_WithACustomString_SendsTheCustomScheme()
    {
        var (client, handler) = MakeClient();
        handler.Enqueue(HttpStatusCode.OK, MachineJson(Guid.NewGuid()));
        handler.Enqueue(HttpStatusCode.OK, ValidJson());

        await client.ActivateMachineAsync(new CreateMachineRequest { Fingerprint = "deployment-7", LicenseId = LicenseId });

        Assert.Equal("""{"scheme":"custom"}""", SentMetadata(handler).GetProperty("fingerprint").GetRawText());
    }

    [Fact]
    public async Task TheReservedKey_FaultsTheTask_BeforeAnyNetworkCall_NeverThrowingAtTheCallSite()
    {
        var (client, handler) = MakeClient();
        var metadata = new Dictionary<string, JsonElement> { ["fingerprint"] = JsonSerializer.SerializeToElement("mine") };
        var request = new CreateMachineRequest { Fingerprint = "fp", LicenseId = LicenseId, Metadata = metadata };
        var detected = Detected();
        var detectedRequest = request with { Fingerprint = detected.Value };

        // Obtaining the task must not throw; awaiting it does, as with every other failure of these methods.
        var tasks = new Task[]
        {
            client.ActivateMachineAsync(request),
            client.ActivateMachineIdempotentAsync(request),
            client.ActivateMachineAsync(request, null),
            client.ActivateMachineAsync(detected, detectedRequest),
            client.ActivateMachineIdempotentAsync(detected, detectedRequest),
        };

        foreach (var task in tasks)
        {
            var ex = await Assert.ThrowsAsync<ArgumentException>(() => task);
            Assert.Contains("'fingerprint'", ex.Message, StringComparison.Ordinal);
        }

        Assert.Empty(handler.Requests);
    }

    [Fact]
    public async Task ANullFingerprint_FaultsAsArgumentNull_NeverANullReference()
    {
        var (client, handler) = MakeClient();
        var request = new CreateMachineRequest { Fingerprint = "x", LicenseId = LicenseId };

        var ex = Assert.Throws<ArgumentNullException>(() => FingerprintMetadata.ForDetected(request, null!));
        Assert.Equal("fingerprint", ex.ParamName);

        var task = client.ActivateMachineAsync((HardwareFingerprint)null!, request);
        var faulted = await Assert.ThrowsAsync<ArgumentNullException>(() => task);
        Assert.Equal("fingerprint", faulted.ParamName);
        Assert.Empty(handler.Requests);
    }

    [Fact]
    public void TheFingerprintValue_IsComparedOrdinally_AnUppercaseVariantIsRefused()
    {
        var fingerprint = new HardwareFingerprint("ab" + new string('c', 62), HardwareFingerprintSource.BootDiskSerial);
        var uppercase = new CreateMachineRequest { Fingerprint = fingerprint.Value.ToUpperInvariant(), LicenseId = LicenseId };

        Assert.NotEqual(fingerprint.Value, uppercase.Fingerprint);
        Assert.Throws<ArgumentException>(() => FingerprintMetadata.ForDetected(uppercase, fingerprint));
        _ = FingerprintMetadata.ForDetected(uppercase with { Fingerprint = fingerprint.Value }, fingerprint);
    }

    [Fact]
    public async Task ANullRequest_FaultsTheTask_RatherThanThrowingAtTheCallSite()
    {
        var (client, handler) = MakeClient();

        var task = client.ActivateMachineAsync(null!);

        await Assert.ThrowsAsync<ArgumentNullException>(() => task);
        Assert.Empty(handler.Requests);
    }

    [Fact]
    public async Task OnlyTheExactKeyIsReserved_ACaseInsensitiveDictionaryHoldingAnotherCasingIsNotRefused()
    {
        var (client, handler) = MakeClient();
        var caller = new Dictionary<string, JsonElement>(StringComparer.OrdinalIgnoreCase)
        {
            ["Fingerprint"] = JsonSerializer.SerializeToElement("not the reserved key"),
        };
        handler.Enqueue(HttpStatusCode.OK, MachineJson(Guid.NewGuid()));
        handler.Enqueue(HttpStatusCode.OK, ValidJson());

        await client.ActivateMachineAsync(new CreateMachineRequest { Fingerprint = "deployment-7", LicenseId = LicenseId, Metadata = caller });

        var sent = SentMetadata(handler);
        Assert.Equal("not the reserved key", sent.GetProperty("Fingerprint").GetString());
        Assert.Equal("custom", sent.GetProperty("fingerprint").GetProperty("scheme").GetString());
        Assert.Equal(["Fingerprint"], caller.Keys);
    }

    [Fact]
    public async Task ActivateMachineIdempotentAsync_OnTheCustomPath_SendsExactlyOneStamp()
    {
        var (client, handler) = MakeClient();
        handler.Enqueue(HttpStatusCode.OK, MachineJson(Guid.NewGuid()));
        handler.Enqueue(HttpStatusCode.OK, ValidJson());

        var activation = await client.ActivateMachineIdempotentAsync(new CreateMachineRequest { Fingerprint = "deployment-7", LicenseId = LicenseId });

        Assert.False(activation.AlreadyActivated);
        var body = handler.Requests[0].Body!;
        Assert.Equal(1, CountOccurrences(body, "\"fingerprint\":{"));
        Assert.Equal(1, CountOccurrences(body, "\"scheme\":\"custom\""));
        Assert.DoesNotContain("tamga-hw-v1", body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ActivateMachineIdempotentAsync_OnTheAdoptPath_StampsOnlyTheCreateItAttempted()
    {
        var (client, handler) = MakeClient();
        var existing = Guid.NewGuid();
        var fingerprint = Detected();
        var conflict = "{\"errors\":[{\"id\":\"1\",\"status\":\"409\",\"code\":\"FINGERPRINT_TAKEN\",\"title\":\"Conflict\",\"detail\":\"taken\",\"meta\":{\"machineId\":\"" + existing + "\"}}]}";
        handler.Enqueue(HttpStatusCode.Conflict, conflict);                                                  // POST /machines
        handler.Enqueue(HttpStatusCode.OK, $$"""{ "data": { "type": "machines", "id": "{{existing}}", "attributes": { "fingerprint": "{{fingerprint.Value}}" } } }""");
        handler.Enqueue(HttpStatusCode.OK, ValidJson());                                                     // POST validate

        var activation = await client.ActivateMachineIdempotentAsync(
            fingerprint, new CreateMachineRequest { Fingerprint = fingerprint.Value, LicenseId = LicenseId });

        Assert.True(activation.AlreadyActivated);
        Assert.Equal(existing, activation.Machine.Id);
        Assert.Equal(3, handler.Requests.Count);
        // One create was attempted, and it carried exactly one stamp; the adopted machine is never re-stamped.
        Assert.Equal(HttpMethod.Post, handler.Requests[0].Request.Method);
        Assert.Equal(1, CountOccurrences(handler.Requests[0].Body!, "\"scheme\":\"tamga-hw-v1\""));
        Assert.Equal(1, CountOccurrences(handler.Requests[0].Body!, "\"source\":\"boot-disk-serial\""));
        Assert.All(handler.Requests.Skip(1), r => Assert.DoesNotContain("tamga-hw-v1", r.Body ?? string.Empty, StringComparison.Ordinal));
        Assert.Equal(HttpMethod.Get, handler.Requests[1].Request.Method);
    }

    private static int CountOccurrences(string text, string needle)
    {
        var count = 0;
        for (var at = text.IndexOf(needle, StringComparison.Ordinal); at >= 0; at = text.IndexOf(needle, at + needle.Length, StringComparison.Ordinal))
        {
            count++;
        }

        return count;
    }

    [Fact]
    public async Task ActivateMachineIdempotentAsync_WithADetectedFingerprint_SendsItsMetadata()
    {
        var (client, handler) = MakeClient();
        handler.Enqueue(HttpStatusCode.OK, MachineJson(Guid.NewGuid()));
        handler.Enqueue(HttpStatusCode.OK, ValidJson());
        var fingerprint = Detected(HardwareFingerprintSource.SmbiosSystemUuid);

        var activation = await client.ActivateMachineIdempotentAsync(
            fingerprint, new CreateMachineRequest { Fingerprint = fingerprint.Value, LicenseId = LicenseId });

        Assert.False(activation.AlreadyActivated);
        Assert.Equal("smbios-system-uuid", SentMetadata(handler).GetProperty("fingerprint").GetProperty("source").GetString());
    }
}

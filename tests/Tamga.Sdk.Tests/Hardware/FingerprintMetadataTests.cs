using System.Net;
using System.Text.Json;
using Tamga.Sdk.Models;
using Tamga.Sdk.Tests.Support;
using Xunit;

namespace Tamga.Sdk.Tests.Hardware;

public class FingerprintMetadataTests
{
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

        await client.ActivateMachineAsync(new CreateMachineRequest { Fingerprint = fingerprint.Value, LicenseId = LicenseId }, fingerprint);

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
    public void TheReservedKey_IsRefusedBeforeAnyNetworkCall()
    {
        var (client, handler) = MakeClient();
        var metadata = new Dictionary<string, JsonElement> { ["fingerprint"] = JsonSerializer.SerializeToElement("mine") };
        var request = new CreateMachineRequest { Fingerprint = "fp", LicenseId = LicenseId, Metadata = metadata };

        Assert.Throws<ArgumentException>(() => { _ = client.ActivateMachineAsync(request); });
        Assert.Throws<ArgumentException>(() => { _ = client.ActivateMachineIdempotentAsync(request); });

        Assert.Empty(handler.Requests);
    }

    [Fact]
    public async Task ActivateMachineIdempotentAsync_WithADetectedFingerprint_SendsItsMetadata()
    {
        var (client, handler) = MakeClient();
        handler.Enqueue(HttpStatusCode.OK, MachineJson(Guid.NewGuid()));
        handler.Enqueue(HttpStatusCode.OK, ValidJson());
        var fingerprint = Detected(HardwareFingerprintSource.SmbiosSystemUuid);

        var activation = await client.ActivateMachineIdempotentAsync(
            new CreateMachineRequest { Fingerprint = fingerprint.Value, LicenseId = LicenseId }, fingerprint);

        Assert.False(activation.AlreadyActivated);
        Assert.Equal("smbios-system-uuid", SentMetadata(handler).GetProperty("fingerprint").GetProperty("source").GetString());
    }
}

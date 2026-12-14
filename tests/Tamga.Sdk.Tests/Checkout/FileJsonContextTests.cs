using System.Text;
using System.Text.Json;
using Tamga.Sdk.Checkout;
using Tamga.Sdk.Models;
using Xunit;

namespace Tamga.Sdk.Tests.Checkout;

/// <summary>The source-generated file context behaves like the reflection options it replaced: same defaults, same accepted input.</summary>
public sealed class FileJsonContextTests
{
    private const string AbsentEverything = """{"data":{"attributes":{}},"meta":{}}""";

    private static byte[] Bytes(string json) => Encoding.UTF8.GetBytes(json);

    [Fact]
    public void AnAbsentResourceTypeIsAnEmptyStringNotNull()
    {
        var payload = JsonSerializer.Deserialize(Bytes(AbsentEverything), FileJsonContext.Default.LicenseFilePayload)!;

        Assert.Equal(string.Empty, payload.Data.Type);
    }

    [Fact]
    public void AbsentClaimIdentifiersAreEmptyStringsNotNull()
    {
        var payload = JsonSerializer.Deserialize(Bytes(AbsentEverything), FileJsonContext.Default.LicenseFilePayload)!;

        Assert.Equal(string.Empty, payload.Meta!.Id);
        Assert.Equal(string.Empty, payload.Meta.KeyId);
    }

    [Fact]
    public void TheMachineFilePayloadKeepsTheSameDefaults()
    {
        var payload = JsonSerializer.Deserialize(Bytes(AbsentEverything), FileJsonContext.Default.MachineFilePayload)!;

        Assert.Equal(string.Empty, payload.Data.Type);
        Assert.Equal(string.Empty, payload.Meta!.Id);
        Assert.Equal(string.Empty, payload.Meta.KeyId);
    }

    [Fact]
    public void AnAbsentRelationshipTypeIsAnEmptyStringNotNull()
    {
        var payload = JsonSerializer.Deserialize(Bytes("""{"data":{"attributes":{},"relationships":{"a":{"data":{}}}},"meta":{}}"""), FileJsonContext.Default.LicenseFilePayload)!;

        Assert.Equal(string.Empty, payload.Data.Relationships!["a"].Data!.Type);
    }

    [Fact]
    public void AnExplicitNullTypeAndClaimIdsReadAsEmptyStringsToo()
    {
        var payload = JsonSerializer.Deserialize(Bytes("""{"data":{"type":null,"attributes":{}},"meta":{"jti":null,"kid":null}}"""), FileJsonContext.Default.LicenseFilePayload)!;

        Assert.Equal(string.Empty, payload.Data.Type);
        Assert.Equal(string.Empty, payload.Meta!.Id);
        Assert.Equal(string.Empty, payload.Meta.KeyId);
    }

    [Fact]
    public void AbsentEntitlementNameAndCodeAreEmptyStringsNotNull()
    {
        // EntitlementAttributes is not part of a file payload, so it is not in the context; pinned here through the options every
        // other model uses, so a later move to source generation cannot lose the defaults unnoticed.
        var entitlement = JsonSerializer.Deserialize<EntitlementAttributes>("{}", TamgaJsonOptions.Default)!;

        Assert.Equal(string.Empty, entitlement.Name);
        Assert.Equal(string.Empty, entitlement.Code);
    }

    [Theory]
    [InlineData("""{"data":{"type":"licenses","id":"01936f3e-0000-7000-8000-00000000b001","attributes":{"name":"x"}},"meta":{"iat":"5","exp":null,"jti":"j","kid":"k"}}""")]
    [InlineData("""{"DATA":{"TYPE":"licenses","attributes":{}},"META":{"IAT":7}}""")]
    [InlineData("""{"data":{"attributes":{}},"meta":{"iat":1,"unknown":[1,2,{"a":null}]},"extra":true}""")]
    [InlineData(AbsentEverything)]
    public void TheContextAndTheReflectionOptionsReadTheSameLicensePayload(string json)
    {
        var generated = JsonSerializer.Deserialize(Bytes(json), FileJsonContext.Default.LicenseFilePayload);
        var reflected = JsonSerializer.Deserialize<LicenseFilePayload>(Bytes(json), TamgaJsonOptions.Default);

        Assert.Equal(reflected, generated);
    }

    [Theory]
    [InlineData("""{"enc":"a","sig":"b","alg":"c"}""")]
    [InlineData("""{"ENC":"a","Sig":"b","alg":"c"}""")]
    public void TheContextAndTheReflectionOptionsReadTheSameCertificate(string json)
    {
        Assert.Equal(
            JsonSerializer.Deserialize<LicenseFileCertificate>(Bytes(json), TamgaJsonOptions.Default),
            JsonSerializer.Deserialize(Bytes(json), FileJsonContext.Default.LicenseFileCertificate));
        Assert.Equal(
            JsonSerializer.Deserialize<MachineFileCertificate>(Bytes(json), TamgaJsonOptions.Default),
            JsonSerializer.Deserialize(Bytes(json), FileJsonContext.Default.MachineFileCertificate));
    }

    [Fact]
    public void TheContextOptionsAreTheOnesTamgaJsonOptionsDefaultSets()
    {
        var generated = FileJsonContext.Default.Options;
        var reference = TamgaJsonOptions.Default;

        Assert.Equal(reference.DefaultIgnoreCondition, generated.DefaultIgnoreCondition);
        Assert.Equal(reference.PropertyNameCaseInsensitive, generated.PropertyNameCaseInsensitive);
        Assert.Equal(reference.NumberHandling, generated.NumberHandling);
        Assert.Equal(reference.PropertyNamingPolicy, generated.PropertyNamingPolicy);
        Assert.Equal(reference.AllowTrailingCommas, generated.AllowTrailingCommas);
        Assert.Equal(reference.ReadCommentHandling, generated.ReadCommentHandling);
        Assert.Equal(reference.UnmappedMemberHandling, generated.UnmappedMemberHandling);
        Assert.Equal(reference.MaxDepth, generated.MaxDepth);
    }
}

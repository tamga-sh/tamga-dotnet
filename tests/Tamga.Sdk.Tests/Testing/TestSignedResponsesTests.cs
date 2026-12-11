using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Tamga.Sdk.Checkout;
using Tamga.Sdk.Testing;
using Tamga.Sdk.Tests.Support;
using Xunit;

namespace Tamga.Sdk.Tests.Testing;

/// <summary>The signed envelope is checked through the public client, with its own request as the source of truth.</summary>
public sealed class TestSignedResponsesTests : IDisposable
{
    private const string Nonce = "abcdefghijklmnopqrstuvwxyz012345";

    private readonly TestSigningKey _key = TestSigningKey.Generate();

    public void Dispose() => _key.Dispose();

    private TamgaClient Client(MockHttpMessageHandler handler, SigningKeySet? keys = null, bool require = true) => new(
        new TamgaClientOptions
        {
            AccountId = "acct-1",
            BaseUrl = "https://api.tamga.test",
            ResponseSigning = new ResponseSigningOptions(keys ?? SigningKeySet.FromPublicKeys(_key.PublicKeyBase64), require),
        },
        new HttpClient(handler));

    [Fact]
    public async Task AValidateByKeyAnswer_IsAcceptedByTheClient_ForItsOwnRequest()
    {
        var handler = new MockHttpMessageHandler();
        handler.Enqueue(request => TestSignedResponses.CreateResponse(_key, request, TestSignedResponses.ValidationBody(new TestLicenseOptions { LicenseKey = "K-1" })));
        using var client = Client(handler);

        var result = await client.ValidateByKeyAsync("K-1");

        Assert.True(result.Valid);
        Assert.Equal(TestDefaults.LicenseId, result.License.Id);
        Assert.Equal(HttpMethod.Post, handler.Requests[0].Request.Method);
    }

    [Fact]
    public async Task AValidateByIdAnswer_AndAQuickValidateAnswer_AreAcceptedByTheClient()
    {
        var handler = new MockHttpMessageHandler();
        handler.Enqueue(request => TestSignedResponses.CreateResponse(_key, request, TestSignedResponses.ValidationBody(valid: false, code: "EXPIRED", detail: "expired")));
        handler.Enqueue(request => TestSignedResponses.CreateResponse(_key, request, TestSignedResponses.QuickValidationBody()));
        using var client = Client(handler);

        var byId = await client.ValidateByIdAsync(TestDefaults.LicenseId);
        var quick = await client.QuickValidateAsync(TestDefaults.LicenseId);

        Assert.False(byId.Valid);
        Assert.Equal(Tamga.Sdk.Models.ValidationCode.Expired, byId.Meta.Code);
        Assert.True(quick.Valid);
    }

    [Fact]
    public async Task AnAnswerSignedByAnotherKey_IsRefusedByTheClient()
    {
        using var stranger = TestSigningKey.Generate();
        var handler = new MockHttpMessageHandler();
        handler.Enqueue(request => TestSignedResponses.CreateResponse(stranger, request, TestSignedResponses.ValidationBody()));
        using var client = Client(handler);

        var ex = await Assert.ThrowsAsync<ResponseSignatureInvalidException>(() => client.ValidateByKeyAsync("K-1"));

        Assert.Contains("no key with kid", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AnAnswerSignedByARetiredKey_IsRefusedByTheClient_ButAFilesKeySetStillHoldsIt()
    {
        using var current = TestSigningKey.Generate();
        var handler = new MockHttpMessageHandler();
        handler.Enqueue(request => TestSignedResponses.CreateResponse(_key, request, TestSignedResponses.ValidationBody()));
        handler.Enqueue(request => TestSignedResponses.CreateResponse(current, request, TestSignedResponses.ValidationBody()));
        using var client = Client(handler, TestSigningKey.CreateKeySet(current, _key));

        var ex = await Assert.ThrowsAsync<ResponseSignatureInvalidException>(() => client.ValidateByKeyAsync("K-1"));
        var live = await client.ValidateByKeyAsync("K-1");

        Assert.Contains("not live", ex.Message, StringComparison.Ordinal);
        Assert.True(live.Valid);
    }

    [Fact]
    public async Task AnAnswerSignedFarFromItsTimestamp_IsRefused()
    {
        var handler = new MockHttpMessageHandler();
        handler.Enqueue(request => TestSignedResponses.CreateResponse(
            _key,
            request,
            TestSignedResponses.QuickValidationBody(),
            created: DateTimeOffset.UtcNow.AddMinutes(5)));
        using var client = Client(handler);

        // created is covered by the signature and compared with the body's ts: a 5 minute gap is refused.
        await Assert.ThrowsAsync<ResponseSignatureInvalidException>(() => client.QuickValidateAsync(TestDefaults.LicenseId));
    }

    [Fact]
    public async Task AnUnsignedAnswer_IsRefused_WhenSigningIsRequired()
    {
        var handler = new MockHttpMessageHandler();
        handler.Enqueue(HttpStatusCode.OK, TestSignedResponses.ValidationBody());
        using var client = Client(handler);

        await Assert.ThrowsAsync<ResponseSignatureMissingException>(() => client.ValidateByKeyAsync("K-1"));
    }

    [Fact]
    public void CreateEnvelope_WithoutASigningHeader_SaysHowToFixTheClient()
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "https://api.tamga.test/v1/accounts/a/licenses/x/actions/validate");

        var ex = Assert.Throws<InvalidOperationException>(() => TestSignedResponses.CreateEnvelope(_key, request, "{}"));

        Assert.Contains("ResponseSigning", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void CreateEnvelope_WithARequestWithoutAV1Path_IsRefused()
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "https://api.tamga.test/health");
        request.Headers.Add("Tamga-Accept-Signature", $"algorithm=\"ml-dsa-87\"; nonce=\"{Nonce}\"");

        Assert.Throws<InvalidOperationException>(() => TestSignedResponses.CreateEnvelope(_key, request, "{}"));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void TheExplicitEnvelope_VerifiesInBothComponentForms(bool withBody)
    {
        var uri = new Uri("https://api.tamga.test/v1/accounts/acct-1/licenses/actions/validate-key");
        var requestBody = withBody ? "{\"meta\":{\"key\":\"K\"}}"u8.ToArray() : null;
        var body = TestSignedResponses.QuickValidationBody();
        var envelope = TestSignedResponses.CreateEnvelope(_key, body, Nonce, withBody ? "post" : "GET", uri.AbsolutePath, requestBody);

        var verified = ResponseSignatureVerifier.Verify(
            new ResponseSigningOptions(SigningKeySet.FromPublicKeys(_key.PublicKeyBase64), Require: true),
            withBody ? "POST" : "GET",
            uri,
            Nonce,
            requestBody,
            200,
            Encoding.UTF8.GetBytes(envelope));

        Assert.Equal(body, Encoding.UTF8.GetString(verified!));
        Assert.Equal(withBody, JsonNode.Parse(envelope)!["meta"]!["signed"]!["signature_input"]!.GetValue<string>().Contains("content-digest\";req)", StringComparison.Ordinal));
    }

    [Fact]
    public void TheExplicitEnvelope_IsRefused_ForAnotherNonce_AnotherMethod_AnotherPath_OrAnotherBody()
    {
        var uri = new Uri("https://api.tamga.test/v1/accounts/acct-1/licenses/actions/validate-key");
        var options = new ResponseSigningOptions(SigningKeySet.FromPublicKeys(_key.PublicKeyBase64), Require: true);
        var envelope = Encoding.UTF8.GetBytes(TestSignedResponses.CreateEnvelope(_key, TestSignedResponses.QuickValidationBody(), Nonce, "POST", uri.AbsolutePath, "{}"u8));

        Assert.NotNull(ResponseSignatureVerifier.Verify(options, "POST", uri, Nonce, "{}"u8.ToArray(), 200, envelope));
        Assert.Throws<ResponseSignatureInvalidException>(() => ResponseSignatureVerifier.Verify(options, "POST", uri, "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", "{}"u8.ToArray(), 200, envelope));
        Assert.Throws<ResponseSignatureInvalidException>(() => ResponseSignatureVerifier.Verify(options, "PUT", uri, Nonce, "{}"u8.ToArray(), 200, envelope));
        Assert.Throws<ResponseSignatureInvalidException>(() => ResponseSignatureVerifier.Verify(options, "POST", new Uri("https://api.tamga.test/v1/other"), Nonce, "{}"u8.ToArray(), 200, envelope));
        Assert.Throws<ResponseSignatureInvalidException>(() => ResponseSignatureVerifier.Verify(options, "POST", uri, Nonce, "{\"x\":1}"u8.ToArray(), 200, envelope));
        Assert.Throws<ResponseSignatureInvalidException>(() => ResponseSignatureVerifier.Verify(options, "POST", uri, Nonce, "{}"u8.ToArray(), 201, envelope));
    }

    [Fact]
    public void TheKeyIdOverride_NamesAKeyTheSetDoesNotHold()
    {
        var uri = new Uri("https://api.tamga.test/v1/accounts/acct-1/licenses/actions/validate-key");
        var envelope = TestSignedResponses.CreateEnvelope(_key, TestSignedResponses.QuickValidationBody(), Nonce, "GET", uri.AbsolutePath, keyId: "0123456789abcdef");

        var ex = Assert.Throws<ResponseSignatureInvalidException>(() => ResponseSignatureVerifier.Verify(
            new ResponseSigningOptions(SigningKeySet.FromPublicKeys(_key.PublicKeyBase64), Require: true), "GET", uri, Nonce, null, 200, Encoding.UTF8.GetBytes(envelope)));

        Assert.Contains("0123456789abcdef", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void TheBuilders_RefuseNullsAndEmptyRequiredText()
    {
        Assert.Throws<ArgumentNullException>(() => TestSignedResponses.CreateEnvelope(null!, "{}", Nonce, "GET", "/v1/x"));
        Assert.Throws<ArgumentNullException>(() => TestSignedResponses.CreateEnvelope(_key, null!, Nonce, "GET", "/v1/x"));
        Assert.Throws<ArgumentException>(() => TestSignedResponses.CreateEnvelope(_key, "{}", "", "GET", "/v1/x"));
        Assert.Throws<ArgumentException>(() => TestSignedResponses.CreateEnvelope(_key, "{}", Nonce, "", "/v1/x"));
        Assert.Throws<ArgumentException>(() => TestSignedResponses.CreateEnvelope(_key, "{}", Nonce, "GET", ""));
        Assert.Throws<ArgumentNullException>(() => TestSignedResponses.CreateEnvelope(_key, (HttpRequestMessage)null!, "{}"));
    }

    [Fact]
    public void TheValidationBodies_CarryTheVerdict()
    {
        var body = JsonNode.Parse(TestSignedResponses.ValidationBody(new TestLicenseOptions { Suspended = true }, valid: false, code: "SUSPENDED", detail: "d"))!;
        var quick = JsonNode.Parse(TestSignedResponses.QuickValidationBody(timestamp: DateTimeOffset.FromUnixTimeSeconds(0)))!;

        Assert.False((bool)body["meta"]!["valid"]!);
        Assert.Equal("SUSPENDED", (string?)body["meta"]!["code"]);
        Assert.True((bool)body["data"]!["attributes"]!["suspended"]!);
        Assert.Equal("1970-01-01T00:00:00.0000000Z", (string?)quick["ts"]);
    }
}

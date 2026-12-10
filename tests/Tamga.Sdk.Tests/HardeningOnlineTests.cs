using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Tamga.Sdk.Models;
using Tamga.Sdk.Tests.Support;
using Xunit;

namespace Tamga.Sdk.Tests;

/// <summary>B2 / B5 / B6 and the new server codes: product pin, scope assertion, fail-closed activation, checkout defaults, redaction.</summary>
public class HardeningOnlineTests
{
    private static readonly Guid Product = Guid.Parse("01936f3e-0000-7000-8000-00000000d001");
    private static readonly Guid OtherProduct = Guid.Parse("01936f3e-0000-7000-8000-00000000d999");
    private static readonly Guid Policy = Guid.Parse("01936f3e-0000-7000-8000-00000000c001");
    private static readonly Guid OtherPolicy = Guid.Parse("01936f3e-0000-7000-8000-00000000c999");

    private static (TamgaClient Client, MockHttpMessageHandler Handler) MakeClient(Guid? productId = null, AuthTransport? auth = null)
    {
        var handler = new MockHttpMessageHandler();
        var options = new TamgaClientOptions { AccountId = "acct-1", BaseUrl = "https://api.tamga.test", ProductId = productId, Auth = auth };
        return (new TamgaClient(options, new HttpClient(handler)), handler);
    }

    private static string Validation(Guid licenseId, Guid? product, Guid? policy, string code = "VALID", bool valid = true)
    {
        var attributes = new System.Text.Json.Nodes.JsonObject { ["key"] = "L", ["suspended"] = false };
        if (product is not null)
        {
            attributes["product_id"] = product.ToString();
        }

        if (policy is not null)
        {
            attributes["policy_id"] = policy.ToString();
        }

        return new System.Text.Json.Nodes.JsonObject
        {
            ["data"] = new System.Text.Json.Nodes.JsonObject { ["type"] = "licenses", ["id"] = licenseId.ToString(), ["attributes"] = attributes },
            ["meta"] = new System.Text.Json.Nodes.JsonObject { ["ts"] = "2026-11-30T00:00:00Z", ["valid"] = valid, ["detail"] = "detail", ["code"] = code },
        }.ToJsonString();
    }

    private static string MachineJson(Guid machineId) => new System.Text.Json.Nodes.JsonObject
    {
        ["data"] = new System.Text.Json.Nodes.JsonObject
        {
            ["type"] = "machines",
            ["id"] = machineId.ToString(),
            ["attributes"] = new System.Text.Json.Nodes.JsonObject { ["fingerprint"] = "fp-1" },
        },
    }.ToJsonString();

    // ── B5.1 / B2: scope on validate-key, the product pin ────────────────────

    [Fact]
    public async Task ValidateByKey_SendsTheScopeAsATopLevelMember()
    {
        var (client, handler) = MakeClient();
        handler.Enqueue(HttpStatusCode.OK, Validation(Guid.NewGuid(), Product, Policy));

        await client.ValidateByKeyAsync("KEY-1", new Scope { Product = Product, Policy = Policy });

        using var body = JsonDocument.Parse(handler.Requests[0].Body!);
        Assert.Equal("KEY-1", body.RootElement.GetProperty("key").GetString());
        Assert.Equal(Product, body.RootElement.GetProperty("scope").GetProperty("product").GetGuid());
        Assert.Equal(Policy, body.RootElement.GetProperty("scope").GetProperty("policy").GetGuid());
    }

    [Fact]
    public async Task ValidateByKey_WithoutAnyScope_StillSendsTheFlatBody()
    {
        var (client, handler) = MakeClient();
        handler.Enqueue(HttpStatusCode.OK, Validation(Guid.NewGuid(), Product, Policy));

        await client.ValidateByKeyAsync("KEY-1");

        using var body = JsonDocument.Parse(handler.Requests[0].Body!);
        Assert.False(body.RootElement.TryGetProperty("scope", out _));
    }

    [Fact]
    public async Task TheProductPin_IsMergedIntoValidateKey_AndValidateById_AndAnExplicitScopeWins()
    {
        var (client, handler) = MakeClient(Product);
        handler.Enqueue(HttpStatusCode.OK, Validation(Guid.NewGuid(), Product, Policy));
        handler.Enqueue(HttpStatusCode.OK, Validation(Guid.NewGuid(), Product, Policy));
        handler.Enqueue(HttpStatusCode.OK, Validation(Guid.NewGuid(), OtherProduct, Policy));

        await client.ValidateByKeyAsync("KEY-1");
        await client.ValidateByIdAsync(Guid.NewGuid());
        await client.ValidateByIdAsync(Guid.NewGuid(), new Scope { Product = OtherProduct });

        Assert.Equal(Product, ScopedProduct(handler.Requests[0].Body!, "scope"));
        Assert.Equal(Product, ScopedProduct(handler.Requests[1].Body!, "meta", "scope"));
        Assert.Equal(OtherProduct, ScopedProduct(handler.Requests[2].Body!, "meta", "scope"));
    }

    private static Guid? ScopedProduct(string body, params string[] path)
    {
        var element = JsonDocument.Parse(body).RootElement;
        foreach (var segment in path)
        {
            element = element.GetProperty(segment);
        }

        return element.GetProperty("product").GetGuid();
    }

    [Fact]
    public async Task QuickValidate_OnAProductPinnedClient_TakesThePostFormThatCarriesTheScope()
    {
        var (client, handler) = MakeClient(Product);
        handler.Enqueue(HttpStatusCode.OK, Validation(Guid.NewGuid(), Product, Policy));

        var result = await client.QuickValidateAsync(Guid.NewGuid());

        Assert.True(result.Valid);
        Assert.Equal(HttpMethod.Post, handler.Requests[0].Request.Method);
        Assert.Equal(Product, ScopedProduct(handler.Requests[0].Body!, "meta", "scope"));
    }

    [Fact]
    public async Task QuickValidate_WithoutAPin_StillUsesTheGetForm()
    {
        var (client, handler) = MakeClient();
        handler.Enqueue(HttpStatusCode.OK, """{"ts":"2026-11-30T00:00:00Z","valid":true,"detail":"ok","code":"VALID"}""", "application/json");

        await client.QuickValidateAsync(Guid.NewGuid());

        Assert.Equal(HttpMethod.Get, handler.Requests[0].Request.Method);
    }

    // ── B5.2: the client-side scope assertion ────────────────────────────────

    [Fact]
    public async Task AValidReplyForAnotherProduct_IsFlippedToProductScopeMismatch_WhateverTheServerSaid()
    {
        var (client, handler) = MakeClient(Product);
        handler.Enqueue(HttpStatusCode.OK, Validation(Guid.NewGuid(), OtherProduct, Policy));

        var result = await client.ValidateByKeyAsync("KEY-1");

        Assert.False(result.Valid);
        Assert.Equal(ValidationCode.ProductScopeMismatch, result.Code);
    }

    [Fact]
    public async Task AValidReplyForAnotherPolicy_IsFlippedToPolicyScopeMismatch()
    {
        var (client, handler) = MakeClient();
        handler.Enqueue(HttpStatusCode.OK, Validation(Guid.NewGuid(), Product, OtherPolicy));

        var result = await client.ValidateByIdAsync(Guid.NewGuid(), new Scope { Policy = Policy });

        Assert.False(result.Valid);
        Assert.Equal(ValidationCode.PolicyScopeMismatch, result.Code);
    }

    [Fact]
    public async Task TheAssertion_DoesNotFire_OnAMatchingReply()
    {
        var (client, handler) = MakeClient(Product);
        handler.Enqueue(HttpStatusCode.OK, Validation(Guid.NewGuid(), Product, Policy));

        Assert.True((await client.ValidateByKeyAsync("KEY-1")).Valid);
    }

    [Fact]
    public async Task TheAssertion_IsFailClosed_WhenTheReplyCarriesNoProductOrPolicyId()
    {
        // An older server drops the scope AND sends no ids: absent is not a pass.
        var (client, handler) = MakeClient(Product);
        handler.Enqueue(HttpStatusCode.OK, Validation(Guid.NewGuid(), null, null));
        handler.Enqueue(HttpStatusCode.OK, Validation(Guid.NewGuid(), Product, null));

        var noProduct = await client.ValidateByKeyAsync("KEY-1");
        var noPolicy = await client.ValidateByKeyAsync("KEY-1", new Scope { Policy = Policy });

        Assert.False(noProduct.Valid);
        Assert.Equal(ValidationCode.ProductScopeMismatch, noProduct.Code);
        Assert.False(noPolicy.Valid);
        Assert.Equal(ValidationCode.PolicyScopeMismatch, noPolicy.Code);
    }

    [Fact]
    public async Task AnErrorReply_IsNotRelabelledByTheScopeAssertion()
    {
        var (client, handler) = MakeClient(Product);
        handler.Enqueue(HttpStatusCode.NotFound, """{"errors":[{"status":"404","code":"NOT_FOUND","detail":"no such license"}]}""");

        await Assert.ThrowsAsync<TamgaNotFoundException>(() => client.ValidateByKeyAsync("KEY-1"));
    }

    // ── B5.3: activation fails closed ────────────────────────────────────────

    private static Task<(Machine Machine, ValidationResult Validation)> Activate(TamgaClient client, Guid licenseId, Scope? scope = null) =>
        client.ActivateMachineAsync(new CreateMachineRequest { Fingerprint = "fp-1", LicenseId = licenseId }, scope);

    [Theory]
    [InlineData("SUSPENDED")]
    [InlineData("EXPIRED")]
    [InlineData("FINGERPRINT_SCOPE_MISMATCH")]
    public async Task Activate_RollsBackAndThrows_OnAnyNonValidVerdict(string code)
    {
        var (client, handler) = MakeClient();
        var machineId = Guid.NewGuid();
        var licenseId = Guid.NewGuid();
        handler.Enqueue(HttpStatusCode.OK, MachineJson(machineId));
        handler.Enqueue(HttpStatusCode.OK, Validation(licenseId, Product, Policy, code, valid: false));
        handler.Enqueue(HttpStatusCode.NoContent, "");

        var ex = await Assert.ThrowsAsync<ActivationRejectedException>(() => Activate(client, licenseId));

        Assert.Equal(machineId, ex.MachineId);
        Assert.Null(ex.RollbackException);
        Assert.Equal(HttpMethod.Delete, handler.Requests[2].Request.Method);
        Assert.Contains(machineId.ToString(), handler.Requests[2].Request.RequestUri!.AbsolutePath);
    }

    [Fact]
    public async Task Activate_DoesNotRollBack_OnHeartbeatNotStarted_ButStillDoesOnEveryOtherCode()
    {
        // A machine created a moment ago cannot have pinged: a heartbeat-requiring policy reports
        // HEARTBEAT_NOT_STARTED on every fresh activation. The machine is kept; the app starts pinging.
        var (client, handler) = MakeClient();
        var licenseId = Guid.NewGuid();
        var machineId = Guid.NewGuid();
        handler.Enqueue(HttpStatusCode.OK, MachineJson(machineId));
        handler.Enqueue(HttpStatusCode.OK, Validation(licenseId, Product, Policy, "HEARTBEAT_NOT_STARTED", valid: false));

        var (machine, validation) = await Activate(client, licenseId);

        Assert.Equal(machineId, machine.Id);
        Assert.Equal(ValidationCode.HeartbeatNotStarted, validation.Code);
        Assert.DoesNotContain(handler.Requests, r => r.Request.Method == HttpMethod.Delete);

        // The neighbouring heartbeat verdict IS a refusal.
        handler.Enqueue(HttpStatusCode.OK, MachineJson(Guid.NewGuid()));
        handler.Enqueue(HttpStatusCode.OK, Validation(licenseId, Product, Policy, "HEARTBEAT_DEAD", valid: false));
        handler.Enqueue(HttpStatusCode.NoContent, "");
        await Assert.ThrowsAsync<ActivationRejectedException>(() => Activate(client, licenseId));
        Assert.Equal(HttpMethod.Delete, handler.Requests[^1].Request.Method);
    }

    [Fact]
    public async Task Activate_OnAProductMismatch_DeletesTheMachineItJustCreated()
    {
        var (client, handler) = MakeClient(Product);
        var machineId = Guid.NewGuid();
        var licenseId = Guid.NewGuid();
        handler.Enqueue(HttpStatusCode.OK, MachineJson(machineId));
        handler.Enqueue(HttpStatusCode.OK, Validation(licenseId, OtherProduct, Policy));
        handler.Enqueue(HttpStatusCode.NoContent, "");

        var ex = await Assert.ThrowsAsync<ActivationRejectedException>(() => Activate(client, licenseId));

        Assert.Equal(ValidationCode.ProductScopeMismatch, ex.Code);
        Assert.Equal(HttpMethod.Delete, handler.Requests[2].Request.Method);
    }

    [Fact]
    public async Task Activate_ReportsAFailedRollback_CarryingBothFailures()
    {
        var (client, handler) = MakeClient();
        var licenseId = Guid.NewGuid();
        handler.Enqueue(HttpStatusCode.OK, MachineJson(Guid.NewGuid()));
        handler.Enqueue(HttpStatusCode.OK, Validation(licenseId, Product, Policy, "SUSPENDED", valid: false));
        handler.Enqueue(HttpStatusCode.InternalServerError, """{"errors":[{"status":"500","code":"INTERNAL_SERVER_ERROR","detail":"boom"}]}""");

        var ex = await Assert.ThrowsAsync<ActivationRollbackFailedException>(() => Activate(client, licenseId));

        Assert.Equal(ValidationCode.Suspended, ex.Code);
        Assert.IsType<TamgaInternalServerErrorException>(ex.RollbackException);
        Assert.Contains("may still be held", ex.Message);
        Assert.Contains("ACTIVATION_ROLLBACK_FAILED", ex.Message);
        Assert.IsAssignableFrom<ActivationRejectedException>(ex);
    }

    [Fact]
    public async Task Activate_ReturnsTheTuple_OnAValidVerdict_AndSendsTheScope()
    {
        var (client, handler) = MakeClient();
        var licenseId = Guid.NewGuid();
        handler.Enqueue(HttpStatusCode.OK, MachineJson(Guid.NewGuid()));
        handler.Enqueue(HttpStatusCode.OK, Validation(licenseId, Product, Policy));

        var (_, validation) = await Activate(client, licenseId, new Scope { Product = Product });

        Assert.True(validation.Valid);
        Assert.Equal(2, handler.Requests.Count);
        Assert.Equal(Product, ScopedProduct(handler.Requests[1].Body!, "meta", "scope"));
    }

    [Fact]
    public async Task Activate_DeleteOnOverLimitFalse_IsTheExplicitOptOut()
    {
        var (client, handler) = MakeClient();
        var licenseId = Guid.NewGuid();
        handler.Enqueue(HttpStatusCode.OK, MachineJson(Guid.NewGuid()));
        handler.Enqueue(HttpStatusCode.OK, Validation(licenseId, Product, Policy, "SUSPENDED", valid: false));

        var (_, validation) = await client.ActivateMachineAsync(
            new CreateMachineRequest { Fingerprint = "fp-1", LicenseId = licenseId }, deleteOnOverLimit: false);

        Assert.Equal(ValidationCode.Suspended, validation.Code);
        Assert.DoesNotContain(handler.Requests, r => r.Request.Method == HttpMethod.Delete);
    }

    [Fact]
    public async Task ActivateIdempotent_RollsBackANonValidVerdict_AndNeverDeletesAnAdoptedMachine()
    {
        var (client, handler) = MakeClient();
        var licenseId = Guid.NewGuid();
        handler.Enqueue(HttpStatusCode.OK, MachineJson(Guid.NewGuid()));
        handler.Enqueue(HttpStatusCode.OK, Validation(licenseId, Product, Policy, "EXPIRED", valid: false));
        handler.Enqueue(HttpStatusCode.NoContent, "");

        await Assert.ThrowsAsync<ActivationRejectedException>(() =>
            client.ActivateMachineIdempotentAsync(new CreateMachineRequest { Fingerprint = "fp-1", LicenseId = licenseId }, new Scope { Product = Product }));

        Assert.Equal(HttpMethod.Delete, handler.Requests[2].Request.Method);
    }

    // ── B5.5 checkout defaults and the new server codes ──────────────────────

    private const string CheckoutBody = """{"data":{"type":"license-files","id":"01936f3e-0000-7000-8000-00000000b001","attributes":{"certificate":"-----BEGIN LICENSE FILE-----\nAAAA\n-----END LICENSE FILE-----","ttl":null}}}""";

    [Theory]
    [InlineData("license", null, true)]
    [InlineData("basic-license", null, true)]
    [InlineData("bearer", null, false)]
    [InlineData("license", false, false)]
    [InlineData("bearer", true, true)]
    public async Task Checkout_EncryptDefault_FollowsTheAuthTransport(string auth, bool? explicitEncrypt, bool expected)
    {
        AuthTransport transport = auth switch
        {
            "license" => new AuthTransport.License("K"),
            "basic-license" => new AuthTransport.BasicLicense("K"),
            _ => new AuthTransport.Bearer("T"),
        };
        var (client, handler) = MakeClient(auth: transport);
        handler.Enqueue(HttpStatusCode.OK, CheckoutBody);

        // The certificate is not a valid file, so parsing throws after the request went out.
        await Assert.ThrowsAnyAsync<Exception>(() => client.CheckOutLicenseAsync(Guid.NewGuid(), explicitEncrypt));

        using var body = JsonDocument.Parse(handler.Requests[0].Body!);
        Assert.Equal(expected, body.RootElement.GetProperty("meta").GetProperty("encrypt").GetBoolean());
    }

    [Theory]
    [InlineData("ENCRYPTION_REQUIRED", typeof(EncryptionRequiredException))]
    [InlineData("LICENSE_SUSPENDED", typeof(LicenseSuspendedException))]
    [InlineData("LICENSE_EXPIRED", typeof(LicenseExpiredException))]
    public async Task The422CheckoutCodes_ParseIntoTypedErrors(string code, Type expected)
    {
        var (client, handler) = MakeClient();
        handler.Enqueue(HttpStatusCode.UnprocessableEntity, $$"""{"errors":[{"status":"422","code":"{{code}}","detail":"refused"}]}""");

        var ex = await Assert.ThrowsAnyAsync<TamgaApiException>(() => client.CheckOutLicenseAsync(Guid.NewGuid()));

        Assert.IsType(expected, ex);
        Assert.Equal(code, ex.Error.Code);
    }

    // ── B6: secrets never print ──────────────────────────────────────────────

    private const string Secret = "S3CR3T-credential-value";

    public static TheoryData<AuthTransport> AuthRecords() => new()
    {
        new AuthTransport.License(Secret),
        new AuthTransport.Bearer(Secret),
        new AuthTransport.BasicEmailPassword("user@example.test", Secret),
        new AuthTransport.BasicToken(Secret),
        new AuthTransport.BasicLicense(Secret),
        new AuthTransport.QueryToken(Secret),
        new AuthTransport.QueryAuth(Secret),
        new AuthTransport.Cookie(Secret, "https://app.example.test"),
    };

    [Theory]
    [MemberData(nameof(AuthRecords))]
    public void EveryAuthRecord_RedactsItsCredential_InToString(AuthTransport auth)
    {
        Assert.DoesNotContain(Secret, auth.ToString());
        Assert.Contains("***", auth.ToString());
    }

    [Fact]
    public void TheClientOptions_TheClient_AndTheLicenseModel_NeverPrintACredential()
    {
        var options = new TamgaClientOptions
        {
            AccountId = "acct-1",
            BaseUrl = "https://api.tamga.test",
            Auth = new AuthTransport.License(Secret),
            Otp = Secret,
        };
        using var client = new TamgaClient(options);
        var license = new License { Id = Guid.NewGuid(), Key = Secret };

        Assert.DoesNotContain(Secret, options.ToString());
        Assert.DoesNotContain(Secret, client.ToString());
        Assert.DoesNotContain(Secret, license.ToString());
        Assert.DoesNotContain(Secret, new ValidationResult { License = license, Meta = new ValidationMeta() }.ToString());
        Assert.DoesNotContain(Secret, new ValidateByKeyRequest { Key = Secret }.ToString());
        Assert.DoesNotContain(Secret, new LicenseAttributes { Key = Secret }.ToString());
    }

    private sealed class LeakyHandler(string message) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            throw new HttpRequestException($"{message} {request.RequestUri}", new InvalidOperationException(request.RequestUri!.Query));
    }

    [Fact]
    public async Task ATransportError_OnQueryAuth_NeverCarriesTheCredential_InItsMessageOrInnerChain()
    {
        var options = new TamgaClientOptions
        {
            AccountId = "acct-1",
            BaseUrl = "https://api.tamga.test",
            Auth = new AuthTransport.QueryToken(Secret),
            MaxRetries = 0,
        };
        using var client = new TamgaClient(options, new HttpClient(new LeakyHandler("connection refused")));

        var ex = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetLicenseAsync(Guid.NewGuid()));

        Assert.DoesNotContain(Secret, ex.ToString());
        Assert.Contains("connection refused", ex.Message);
    }

    // ── A5 odds and ends the vectors do not cover ────────────────────────────

    private static TamgaClient SigningClient(MockHttpMessageHandler handler, bool require)
    {
        var keySet = Tamga.Sdk.Checkout.SigningKeySet.FromPublicKeys(Tamga.Sdk.Tests.Support.MlDsaVectors.PublicKeyB64);
        var options = new TamgaClientOptions
        {
            AccountId = "acct-1",
            BaseUrl = "https://api.tamga.test",
            ResponseSigning = new ResponseSigningOptions(keySet, require),
        };
        return new TamgaClient(options, new HttpClient(handler));
    }

    [Fact]
    public async Task AnUnsignedAnswer_IsRefused_WhenSigningIsRequired_AndPassesThroughOtherwise()
    {
        var handler = new MockHttpMessageHandler();
        handler.Enqueue(HttpStatusCode.OK, Validation(Guid.NewGuid(), Product, Policy));
        handler.Enqueue(HttpStatusCode.OK, Validation(Guid.NewGuid(), Product, Policy));

        var ex = await Assert.ThrowsAsync<ResponseSignatureMissingException>(() => SigningClient(handler, require: true).ValidateByKeyAsync("K"));
        Assert.Equal("RESPONSE_SIGNATURE_MISSING", ex.Code);

        Assert.True((await SigningClient(handler, require: false).ValidateByKeyAsync("K")).Valid);
    }

    /// <summary>
    /// Anything that carries <c>meta.signed</c> must be exactly the envelope, verified strictly even
    /// when signing is not required: a body that LOOKS signed is never downgraded to "unsigned".
    /// </summary>
    [Theory]
    [InlineData("""{"meta":{"signed":{"signature":"sig1=:AAAA:"}}}""")]
    [InlineData("""{"meta":{"signed":"x"}}""")]
    [InlineData("""{"meta":{"signed":null}}""")]
    public async Task APartialEnvelope_IsInvalid_NotMissing(string wire)
    {
        var handler = new MockHttpMessageHandler();
        handler.Enqueue(HttpStatusCode.OK, wire);

        await Assert.ThrowsAsync<ResponseSignatureInvalidException>(() => SigningClient(handler, require: false).ValidateByKeyAsync("K"));
    }

    [Fact]
    public async Task EveryValidationRequest_SendsAFreshNonce_AndOtherCallsSendNone()
    {
        var handler = new MockHttpMessageHandler();
        handler.Enqueue(HttpStatusCode.OK, Validation(Guid.NewGuid(), Product, Policy));
        handler.Enqueue(HttpStatusCode.OK, Validation(Guid.NewGuid(), Product, Policy));
        handler.Enqueue(HttpStatusCode.OK, Validation(Guid.NewGuid(), Product, Policy));
        var client = SigningClient(handler, require: false);

        await client.ValidateByKeyAsync("K");
        await client.ValidateByKeyAsync("K");
        await client.GetLicenseAsync(Guid.NewGuid());

        var nonces = handler.Requests.Take(2)
            .Select(r => r.Request.Headers.GetValues("Tamga-Accept-Signature").Single().Split("nonce=\"")[1].TrimEnd('"'))
            .ToList();
        Assert.All(nonces, n => Assert.Matches("^[A-Za-z0-9_-]{32}$", n));
        Assert.NotEqual(nonces[0], nonces[1]);
        Assert.False(handler.Requests[2].Request.Headers.Contains("Tamga-Accept-Signature"));
    }

    // ── Generate returns a v3 proof, and nothing else ────────────────────────

    [Fact]
    public async Task GenerateOfflineProof_ReturnsTheV3ProofFromMetaProof()
    {
        var (client, handler) = MakeClient();
        var machineId = Guid.NewGuid();
        string Body(string proof) =>
            "{\"data\":{\"type\":\"machines\",\"id\":\"" + machineId + "\",\"attributes\":{}},\"meta\":{\"proof\":\"" + proof + "\"}}";
        handler.Enqueue(HttpStatusCode.OK, Body("v3.payload.sig"));
        handler.Enqueue(HttpStatusCode.OK, Body("v2.payload.sig"));
        handler.Enqueue(HttpStatusCode.OK, Body("v1x0.AAAA"));

        var proof = await client.GenerateOfflineProofAsync(machineId);

        Assert.Equal("v3.payload.sig", proof.Value);
        // A server from before the ML-DSA-87 migration answers with an old proof format: refused, never kept.
        await Assert.ThrowsAsync<UnsupportedAlgorithmException>(() => client.GenerateOfflineProofAsync(machineId));
        await Assert.ThrowsAsync<UnsupportedAlgorithmException>(() => client.GenerateOfflineProofAsync(machineId));
    }

    [Fact]
    public void ProofMaxAge_RejectsANegativeAge_AndUnlimitedIsExplicit()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => ProofMaxAge.Of(TimeSpan.FromSeconds(-1)));
        Assert.Null(ProofMaxAge.Unlimited.Value);
    }

    // ── Review follow-ups ────────────────────────────────────────────────────

    /// <summary>Signs a response exactly as the contract's §2a describes (the body envelope), with a fresh test key.</summary>
    private sealed class TestSigner : IDisposable
    {
        private readonly Tamga.Sdk.Tests.Support.MlDsaKey _key = new();

        public string PublicKeyB64 => _key.SpkiB64;

        public HttpResponseMessage Sign(
            string method,
            string path,
            string nonce,
            string body,
            long created,
            byte[]? requestBody = null,
            string alg = "ml-dsa-87",
            bool sha256Digests = false,
            Func<byte[], byte[]>? reshapeSignature = null,
            Action<JsonObject>? mutateSigned = null) =>
            MockHttpMessageHandler.MakeResponse(
                HttpStatusCode.OK,
                Envelope(method, path, nonce, body, created, requestBody, alg, sha256Digests, reshapeSignature, mutateSigned),
                "application/vnd.api+json");

        public string Envelope(
            string method,
            string path,
            string nonce,
            string body,
            long created,
            byte[]? requestBody = null,
            string alg = "ml-dsa-87",
            bool sha256Digests = false,
            Func<byte[], byte[]>? reshapeSignature = null,
            Action<JsonObject>? mutateSigned = null)
        {
            var kid = _key.Kid;
            var digestName = sha256Digests ? "sha-256" : "sha-512";
            byte[] Hash(byte[] data) => sha256Digests
                ? System.Security.Cryptography.SHA256.HashData(data)
                : System.Security.Cryptography.SHA512.HashData(data);
            var bodyBytes = System.Text.Encoding.UTF8.GetBytes(body);
            var digest = digestName + "=:" + Convert.ToBase64String(Hash(bodyBytes)) + ":";
            var sentBody = requestBody is { Length: > 0 };
            var parameters = $"(\"@status\" \"content-digest\" \"@method\";req \"@path\";req{(sentBody ? " \"content-digest\";req" : "")});created={created};keyid=\"{kid}\";alg=\"{alg}\";nonce=\"{nonce}\"";
            var lines = new List<string> { "\"@status\": 200", $"\"content-digest\": {digest}", $"\"@method\";req: {method}", $"\"@path\";req: {path}" };
            if (sentBody)
            {
                lines.Add($"\"content-digest\";req: {digestName}=:" + Convert.ToBase64String(Hash(requestBody!)) + ":");
            }

            lines.Add($"\"@signature-params\": {parameters}");
            var signatureBase = string.Join('\n', lines);
            var signature = _key.Sign(Tamga.Sdk.Crypto.SigningContext.ValidationResponse, System.Text.Encoding.UTF8.GetBytes(signatureBase));
            signature = reshapeSignature?.Invoke(signature) ?? signature;
            var signed = new JsonObject
            {
                ["body"] = Convert.ToBase64String(bodyBytes),
                ["content_digest"] = digest,
                ["signature_input"] = "sig1=" + parameters,
                ["signature"] = $"sig1=:{Convert.ToBase64String(signature)}:",
            };
            mutateSigned?.Invoke(signed);
            return new JsonObject { ["meta"] = new JsonObject { ["signed"] = signed } }.ToJsonString();
        }

        public void Dispose() => _key.Dispose();
    }

    [Fact]
    public async Task ASignedQuickValidateAnswer_VerifiesAgainstItsTopLevelTimestamp()
    {
        using var signer = new TestSigner();
        var licenseId = Guid.NewGuid();
        const string nonce = "abcdefghijklmnopqrstuvwxyz012345";
        var ts = DateTimeOffset.UtcNow;
        var body = $"{{\"ts\":\"{ts:O}\",\"valid\":true,\"detail\":\"ok\",\"code\":\"VALID\"}}";
        var handler = new MockHttpMessageHandler();
        handler.Enqueue(_ => signer.Sign("GET", $"/v1/accounts/acct-1/licenses/{licenseId}/actions/validate", nonce, body, ts.ToUnixTimeSeconds()));
        var options = new TamgaClientOptions
        {
            AccountId = "acct-1",
            BaseUrl = "https://api.tamga.test",
            ResponseSigning = new ResponseSigningOptions(Tamga.Sdk.Checkout.SigningKeySet.FromPublicKeys(signer.PublicKeyB64), Require: true),
            NonceFactory = () => nonce,
        };
        using var client = new TamgaClient(options, new HttpClient(handler));

        var result = await client.QuickValidateAsync(licenseId);

        Assert.True(result.Valid);
        Assert.Equal("GET", handler.Requests[0].Request.Method.Method);
    }

    [Fact]
    public async Task Activate_RollsBackTheMachine_WhenTheValidationAnswerIsRefusedAsUnsigned()
    {
        var handler = new MockHttpMessageHandler();
        var machineId = Guid.NewGuid();
        var licenseId = Guid.NewGuid();
        handler.Enqueue(HttpStatusCode.OK, MachineJson(machineId));
        handler.Enqueue(HttpStatusCode.OK, Validation(licenseId, Product, Policy));
        handler.Enqueue(HttpStatusCode.NoContent, "");
        var options = new TamgaClientOptions
        {
            AccountId = "acct-1",
            BaseUrl = "https://api.tamga.test",
            ResponseSigning = new ResponseSigningOptions(Tamga.Sdk.Checkout.SigningKeySet.FromPublicKeys(Tamga.Sdk.Tests.Support.MlDsaVectors.PublicKeyB64), Require: true),
        };
        using var client = new TamgaClient(options, new HttpClient(handler));

        await Assert.ThrowsAsync<ResponseSignatureMissingException>(() => Activate(client, licenseId));

        Assert.Equal(HttpMethod.Delete, handler.Requests[2].Request.Method);
    }

    [Fact]
    public async Task Activate_CarriesBothFailures_WhenTheRefusedAnswersRollbackAlsoFails()
    {
        var handler = new MockHttpMessageHandler();
        handler.Enqueue(HttpStatusCode.OK, MachineJson(Guid.NewGuid()));
        handler.Enqueue(HttpStatusCode.OK, Validation(Guid.NewGuid(), Product, Policy));
        handler.Enqueue(HttpStatusCode.InternalServerError, """{"errors":[{"status":"500","code":"INTERNAL_SERVER_ERROR","detail":"boom"}]}""");
        var options = new TamgaClientOptions
        {
            AccountId = "acct-1",
            BaseUrl = "https://api.tamga.test",
            ResponseSigning = new ResponseSigningOptions(Tamga.Sdk.Checkout.SigningKeySet.FromPublicKeys(Tamga.Sdk.Tests.Support.MlDsaVectors.PublicKeyB64), Require: true),
        };
        using var client = new TamgaClient(options, new HttpClient(handler));

        var ex = await Assert.ThrowsAsync<ActivationRollbackFailedException>(() => Activate(client, Guid.NewGuid()));

        Assert.IsType<ResponseSignatureMissingException>(ex.Rejection);
        Assert.IsType<TamgaInternalServerErrorException>(ex.RollbackException);
    }

    [Theory]
    [InlineData("sig1=(\"@status\");created=1;keyid=\"0123456789abcdef\";alg=\"ml-dsa-87\";nonce=\"abcdefghijklmnopqrstuvwxyz012345\"", "sig1=:AAAA:")]
    [InlineData(null, "not-a-signature-header")]
    [InlineData(null, "sig1=:!!!notbase64!!!:")]
    [InlineData(null, "sig1=:AAAA:\n")]
    public async Task AMalformedSignatureValue_IsInvalid(string? inputOverride, string signature)
    {
        using var signer = new TestSigner();
        var nonce = "abcdefghijklmnopqrstuvwxyz012345";
        var licenseId = Guid.NewGuid();
        var body = Validation(licenseId, Product, Policy);
        var handler = new MockHttpMessageHandler();
        handler.Enqueue(request => signer.Sign(
            "POST", "/v1/accounts/acct-1/licenses/actions/validate-key", nonce, body, BodyTs,
            request.Content!.ReadAsByteArrayAsync().GetAwaiter().GetResult(),
            mutateSigned: signed =>
            {
                signed["signature"] = signature;
                if (inputOverride is not null)
                {
                    signed["signature_input"] = inputOverride;
                }
            }));
        using var client = SignedClient(handler, signer.PublicKeyB64, nonce);

        await Assert.ThrowsAsync<ResponseSignatureInvalidException>(() => client.ValidateByKeyAsync("K"));
    }

    /// <summary>§2a step 1: four strings, no other member at any level, no duplicated key.</summary>
    [Theory]
    [InlineData("extra-in-signed")]
    [InlineData("extra-in-meta")]
    [InlineData("extra-at-top")]
    [InlineData("duplicate-in-signed")]
    [InlineData("duplicate-meta")]
    [InlineData("number-member")]
    [InlineData("missing-member")]
    [InlineData("unpadded-body")]
    public async Task AnEnvelopeThatIsNotExactlyTheFourStrings_IsInvalid(string shape)
    {
        using var signer = new TestSigner();
        const string nonce = "abcdefghijklmnopqrstuvwxyz012345";
        var handler = new MockHttpMessageHandler();
        handler.Enqueue(request =>
        {
            var envelope = signer.Envelope("POST", SignedPath, nonce, Validation(Guid.NewGuid(), Product, Policy), BodyTs, request.Content!.ReadAsByteArrayAsync().GetAwaiter().GetResult());
            var wire = shape switch
            {
                "extra-in-signed" => envelope.Replace("{\"body\":", "{\"valid\":true,\"body\":", StringComparison.Ordinal),
                "extra-in-meta" => envelope.Replace("{\"signed\":", "{\"valid\":true,\"signed\":", StringComparison.Ordinal),
                "extra-at-top" => envelope.Replace("{\"meta\":", "{\"data\":{},\"meta\":", StringComparison.Ordinal),
                "duplicate-in-signed" => envelope.Replace("{\"body\":", "{\"body\":\"e30=\",\"body\":", StringComparison.Ordinal),
                "duplicate-meta" => envelope[..^1] + ",\"meta\":{}}",
                "number-member" => envelope.Replace("\"signature_input\":\"", "\"signature_input\":1,\"x\":\"", StringComparison.Ordinal),
                "missing-member" => RemoveMember(envelope, "content_digest"),
                "unpadded-body" => UnpadBody(envelope),
                _ => throw new InvalidOperationException(shape),
            };
            return MockHttpMessageHandler.MakeResponse(HttpStatusCode.OK, wire);
        });
        using var client = SignedClient(handler, signer.PublicKeyB64, nonce);

        await Assert.ThrowsAsync<ResponseSignatureInvalidException>(() => client.ValidateByKeyAsync("K"));
    }

    private static string RemoveMember(string envelope, string member)
    {
        var node = JsonNode.Parse(envelope)!;
        node["meta"]!["signed"]!.AsObject().Remove(member);
        return node.ToJsonString();
    }

    private static string UnpadBody(string envelope)
    {
        var node = JsonNode.Parse(envelope)!;
        var signed = node["meta"]!["signed"]!;
        var padded = signed["body"]!.GetValue<string>();
        // Make sure there is padding to strip: append bytes to the body until its base64 ends in '='.
        signed["body"] = padded.TrimEnd('=') + (padded.EndsWith('=') ? "" : "A");
        return node.ToJsonString();
    }

    /// <summary>
    /// §2a step 6: the keyid-named key only. A genuine signature by another key that is ALSO in the
    /// set (a retired or leaked key) must not pass because "some key verifies".
    /// </summary>
    [Fact]
    public async Task ASignatureByAnotherKeyInTheSet_UnderTheActiveKeysKid_IsInvalid()
    {
        using var active = new TestSigner();
        using var retired = new TestSigner();
        const string nonce = "abcdefghijklmnopqrstuvwxyz012345";
        var activeKid = Tamga.Sdk.Crypto.MlDsa87.KeyId(active.PublicKeyB64);
        var retiredKid = Tamga.Sdk.Crypto.MlDsa87.KeyId(retired.PublicKeyB64);
        var handler = new MockHttpMessageHandler();
        handler.Enqueue(request =>
        {
            // Signed by the retired key, but claiming the active key's kid in signature_input:
            // the signature base then names the active kid, and only the active key is tried.
            var envelope = retired.Envelope("POST", SignedPath, nonce, Validation(Guid.NewGuid(), Product, Policy), BodyTs, request.Content!.ReadAsByteArrayAsync().GetAwaiter().GetResult());
            return MockHttpMessageHandler.MakeResponse(HttpStatusCode.OK, envelope.Replace(retiredKid, activeKid, StringComparison.Ordinal));
        });
        using var client = new TamgaClient(
            new TamgaClientOptions
            {
                AccountId = "acct-1",
                BaseUrl = "https://api.tamga.test",
                ResponseSigning = new ResponseSigningOptions(Tamga.Sdk.Checkout.SigningKeySet.FromPublicKeys(active.PublicKeyB64, retired.PublicKeyB64), Require: true),
                NonceFactory = () => nonce,
            },
            new HttpClient(handler));

        await Assert.ThrowsAsync<ResponseSignatureInvalidException>(() => client.ValidateByKeyAsync("K"));
    }

    [Fact]
    public async Task ASignatureWhoseKidIsNotInTheSet_IsInvalid()
    {
        using var signer = new TestSigner();
        using var stranger = new TestSigner();
        const string nonce = "abcdefghijklmnopqrstuvwxyz012345";
        var handler = new MockHttpMessageHandler();
        handler.Enqueue(request => stranger.Sign("POST", SignedPath, nonce, Validation(Guid.NewGuid(), Product, Policy), BodyTs, request.Content!.ReadAsByteArrayAsync().GetAwaiter().GetResult()));
        using var client = SignedClient(handler, signer.PublicKeyB64, nonce);

        var ex = await Assert.ThrowsAsync<ResponseSignatureInvalidException>(() => client.ValidateByKeyAsync("K"));
        Assert.Contains("kid", ex.Message, StringComparison.Ordinal);
    }

    /// <summary>The caller reads the endpoint's original body: the envelope never reaches the model decode.</summary>
    [Fact]
    public async Task AVerifiedAnswer_HandsTheCallerTheDecodedBody_NotTheEnvelope()
    {
        using var signer = new TestSigner();
        const string nonce = "abcdefghijklmnopqrstuvwxyz012345";
        var licenseId = Guid.NewGuid();
        var handler = new MockHttpMessageHandler();
        handler.Enqueue(request => signer.Sign("POST", SignedPath, nonce, Validation(licenseId, Product, Policy), BodyTs, request.Content!.ReadAsByteArrayAsync().GetAwaiter().GetResult()));
        using var client = SignedClient(handler, signer.PublicKeyB64, nonce);

        var result = await client.ValidateByKeyAsync("K");

        Assert.True(result.Valid);
        Assert.Equal(licenseId, result.License!.Id);
    }

    /// <summary>A signature made under another format's context (here the licence-file one) never verifies a response.</summary>
    [Fact]
    public async Task AResponseSignedUnderAnotherContext_IsInvalid()
    {
        using var signer = new TestSigner();
        using var key = new Tamga.Sdk.Tests.Support.MlDsaKey();
        const string nonce = "abcdefghijklmnopqrstuvwxyz012345";
        var handler = new MockHttpMessageHandler();
        handler.Enqueue(request =>
        {
            var body = Validation(Guid.NewGuid(), Product, Policy);
            var requestBytes = request.Content!.ReadAsByteArrayAsync().GetAwaiter().GetResult();
            var genuine = JsonNode.Parse(signer.Envelope("POST", SignedPath, nonce, body, BodyTs, requestBytes))!["meta"]!["signed"]!;
            var input = genuine["signature_input"]!.GetValue<string>().Replace(Tamga.Sdk.Crypto.MlDsa87.KeyId(signer.PublicKeyB64), key.Kid, StringComparison.Ordinal);
            var signatureBase = string.Join('\n',
                "\"@status\": 200",
                $"\"content-digest\": {genuine["content_digest"]!.GetValue<string>()}",
                "\"@method\";req: POST",
                $"\"@path\";req: {SignedPath}",
                "\"content-digest\";req: sha-512=:" + Convert.ToBase64String(System.Security.Cryptography.SHA512.HashData(requestBytes)) + ":",
                $"\"@signature-params\": {input["sig1=".Length..]}");
            var wrong = key.Sign(Tamga.Sdk.Crypto.SigningContext.LicenseFile, System.Text.Encoding.UTF8.GetBytes(signatureBase));
            genuine["signature_input"] = input;
            genuine["signature"] = $"sig1=:{Convert.ToBase64String(wrong)}:";
            return MockHttpMessageHandler.MakeResponse(HttpStatusCode.OK, new JsonObject { ["meta"] = new JsonObject { ["signed"] = genuine.DeepClone() } }.ToJsonString());
        });
        using var client = SignedClient(handler, key.SpkiB64, nonce);

        await Assert.ThrowsAsync<ResponseSignatureInvalidException>(() => client.ValidateByKeyAsync("K"));
    }

    [Theory]
    [InlineData("not json at all")]
    [InlineData("[]")]
    [InlineData("{\"data\":{},\"meta\":{\"valid\":true}}")]
    public async Task ASignedBodyWithoutAReadableTimestamp_IsInvalid(string body)
    {
        using var signer = new TestSigner();
        const string nonce = "abcdefghijklmnopqrstuvwxyz012345";
        var handler = new MockHttpMessageHandler();
        handler.Enqueue(request => signer.Sign("POST", "/v1/accounts/acct-1/licenses/actions/validate-key", nonce, body, DateTimeOffset.UtcNow.ToUnixTimeSeconds(), request.Content!.ReadAsByteArrayAsync().GetAwaiter().GetResult()));
        var options = new TamgaClientOptions
        {
            AccountId = "acct-1",
            BaseUrl = "https://api.tamga.test",
            ResponseSigning = new ResponseSigningOptions(Tamga.Sdk.Checkout.SigningKeySet.FromPublicKeys(signer.PublicKeyB64), Require: true),
            NonceFactory = () => nonce,
        };
        using var client = new TamgaClient(options, new HttpClient(handler));

        await Assert.ThrowsAsync<ResponseSignatureInvalidException>(() => client.ValidateByKeyAsync("K"));
    }

    private static TamgaClient SignedClient(MockHttpMessageHandler handler, string publicKeyB64, string nonce) =>
        new(
            new TamgaClientOptions
            {
                AccountId = "acct-1",
                BaseUrl = "https://api.tamga.test",
                ResponseSigning = new ResponseSigningOptions(Tamga.Sdk.Checkout.SigningKeySet.FromPublicKeys(publicKeyB64), Require: true),
                NonceFactory = () => nonce,
            },
            new HttpClient(handler));

    private static TamgaClient SignedClient(MockHttpMessageHandler handler, Tamga.Sdk.Checkout.SigningKeySet keySet, string nonce) =>
        new(
            new TamgaClientOptions
            {
                AccountId = "acct-1",
                BaseUrl = "https://api.tamga.test",
                ResponseSigning = new ResponseSigningOptions(keySet, Require: true),
                NonceFactory = () => nonce,
            },
            new HttpClient(handler));

    private static Tamga.Sdk.Models.SigningKeyResource KeyResource(string publicKeyB64, string? status, string? retired)
    {
        var attributes = new JsonObject { ["algorithm"] = "ml_dsa_87", ["publicKey"] = publicKeyB64, ["created"] = "2026-01-01T00:00:00Z" };
        if (status is not null)
        {
            attributes["status"] = status;
        }

        if (retired is not null)
        {
            attributes["retired"] = retired;
        }

        var json = new JsonObject { ["type"] = "signing-keys", ["id"] = Tamga.Sdk.Crypto.MlDsa87.KeyId(publicKeyB64), ["attributes"] = attributes }.ToJsonString();
        return JsonSerializer.Deserialize<Tamga.Sdk.Models.SigningKeyResource>(json, TamgaJsonOptions.Default)!;
    }

    /// <summary>
    /// UPDATE 4: liveness is an allowlist. Only a fetched key whose status is exactly "active" and
    /// which has no retired value verifies a response; a genuine signature by any other key fails at
    /// the key step, after the digests and before the signature check.
    /// </summary>
    [Theory]
    [InlineData("retired", null)]
    [InlineData("Active", null)]
    [InlineData("ACTIVE", null)]
    [InlineData("active ", null)]
    [InlineData("revoked", null)]
    [InlineData("", null)]
    [InlineData(null, null)]
    [InlineData("active", "2026-06-01T00:00:00Z")]
    public async Task AGenuineSignatureByANonLiveFetchedKey_IsInvalid_AtTheKeyStep(string? status, string? retired)
    {
        using var signer = new TestSigner();
        const string nonce = "abcdefghijklmnopqrstuvwxyz012345";
        var handler = new MockHttpMessageHandler();
        handler.Enqueue(request => signer.Sign("POST", SignedPath, nonce, Validation(Guid.NewGuid(), Product, Policy), BodyTs, request.Content!.ReadAsByteArrayAsync().GetAwaiter().GetResult()));
        var keySet = Tamga.Sdk.Checkout.SigningKeySet.FromResources([KeyResource(signer.PublicKeyB64, status, retired)]);
        using var client = SignedClient(handler, keySet, nonce);

        var ex = await Assert.ThrowsAsync<ResponseSignatureInvalidException>(() => client.ValidateByKeyAsync("K"));

        Assert.Equal("RESPONSE_SIGNATURE_INVALID", ex.Code);
        Assert.Contains($"the key with kid '{Tamga.Sdk.Crypto.MlDsa87.KeyId(signer.PublicKeyB64)}' is not live", ex.Message, StringComparison.Ordinal);
    }

    /// <summary>The same fetched key with status exactly "active" and no retired value verifies.</summary>
    [Fact]
    public async Task AGenuineSignatureByALiveFetchedKey_Verifies()
    {
        using var signer = new TestSigner();
        const string nonce = "abcdefghijklmnopqrstuvwxyz012345";
        var handler = new MockHttpMessageHandler();
        handler.Enqueue(request => signer.Sign("POST", SignedPath, nonce, Validation(Guid.NewGuid(), Product, Policy), BodyTs, request.Content!.ReadAsByteArrayAsync().GetAwaiter().GetResult()));
        var keySet = Tamga.Sdk.Checkout.SigningKeySet.FromResources([KeyResource(signer.PublicKeyB64, "active", null)]);
        using var client = SignedClient(handler, keySet, nonce);

        Assert.True((await client.ValidateByKeyAsync("K")).Valid);
    }

    /// <summary>Pinned keys are live unless the application marks them retired.</summary>
    [Fact]
    public async Task APinnedKey_IsLive_UnlessTheApplicationMarksItRetired()
    {
        using var signer = new TestSigner();
        const string nonce = "abcdefghijklmnopqrstuvwxyz012345";
        var handler = new MockHttpMessageHandler();
        handler.Enqueue(request => signer.Sign("POST", SignedPath, nonce, Validation(Guid.NewGuid(), Product, Policy), BodyTs, request.Content!.ReadAsByteArrayAsync().GetAwaiter().GetResult()));
        handler.Enqueue(request => signer.Sign("POST", SignedPath, nonce, Validation(Guid.NewGuid(), Product, Policy), BodyTs, request.Content!.ReadAsByteArrayAsync().GetAwaiter().GetResult()));

        using (var pinned = SignedClient(handler, Tamga.Sdk.Checkout.SigningKeySet.FromPublicKeys(signer.PublicKeyB64), nonce))
        {
            Assert.True((await pinned.ValidateByKeyAsync("K")).Valid);
        }

        var retiredSet = new Tamga.Sdk.Checkout.SigningKeySet([Tamga.Sdk.Models.SigningKey.FromMlDsa87PublicKey(signer.PublicKeyB64, Tamga.Sdk.Models.SigningKey.RetiredStatus)]);
        using var retiredClient = SignedClient(handler, retiredSet, nonce);
        var ex = await Assert.ThrowsAsync<ResponseSignatureInvalidException>(() => retiredClient.ValidateByKeyAsync("K"));
        Assert.Contains("is not live", ex.Message, StringComparison.Ordinal);
    }

    /// <summary>A verified body is still parsed strictly: a duplicated key would let two readers see two answers.</summary>
    [Fact]
    public async Task AGenuinelySignedBodyWithADuplicatedKey_IsInvalid_AtTheStrictJsonStep()
    {
        using var signer = new TestSigner();
        const string nonce = "abcdefghijklmnopqrstuvwxyz012345";
        var body = Validation(Guid.NewGuid(), Product, Policy).Replace("\"meta\":{", "\"meta\":{\"valid\":false,", StringComparison.Ordinal);
        var handler = new MockHttpMessageHandler();
        handler.Enqueue(request => signer.Sign("POST", SignedPath, nonce, body, BodyTs, request.Content!.ReadAsByteArrayAsync().GetAwaiter().GetResult()));
        using var client = SignedClient(handler, signer.PublicKeyB64, nonce);

        var ex = await Assert.ThrowsAsync<ResponseSignatureInvalidException>(() => client.ValidateByKeyAsync("K"));

        Assert.Contains("the signed body is not strict JSON (duplicate key 'valid')", ex.Message, StringComparison.Ordinal);
    }

    private const string SignedPath = "/v1/accounts/acct-1/licenses/actions/validate-key";

    /// <summary>The <c>meta.ts</c> that <see cref="Validation"/> bodies carry; <c>created</c> must sit within 60 s of it, or a negative test below would pass on the skew check instead of the property it names.</summary>
    private static readonly long BodyTs = DateTimeOffset.Parse("2026-11-30T00:00:00Z").ToUnixTimeSeconds();

    [Fact]
    public async Task ASignedRequest_AsksForTheMlDsa87Algorithm_AndTheAnswerVerifiesWithSha512Digests()
    {
        using var signer = new TestSigner();
        const string nonce = "abcdefghijklmnopqrstuvwxyz012345";
        var handler = new MockHttpMessageHandler();
        handler.Enqueue(request => signer.Sign("POST", SignedPath, nonce, Validation(Guid.NewGuid(), Product, Policy), BodyTs, request.Content!.ReadAsByteArrayAsync().GetAwaiter().GetResult()));
        using var client = SignedClient(handler, signer.PublicKeyB64, nonce);

        var result = await client.ValidateByKeyAsync("K");

        Assert.True(result.Valid);
        Assert.Equal(
            $"algorithm=\"ml-dsa-87\"; nonce=\"{nonce}\"",
            handler.Requests[0].Request.Headers.GetValues("Tamga-Accept-Signature").Single());
    }

    [Theory]
    [InlineData("ed25519")]
    [InlineData("ecdsa-p256-sha256")]
    [InlineData("rsa-v1_5-sha256")]
    [InlineData("ecdsa-p384-sha384")]
    [InlineData("ML-DSA-87")]
    [InlineData("ml-dsa-65")]
    public async Task AnAnswerSignedUnderAnotherAlgorithmLabel_IsInvalid_EvenWithAGenuineMlDsa87Signature(string alg)
    {
        using var signer = new TestSigner();
        const string nonce = "abcdefghijklmnopqrstuvwxyz012345";
        var handler = new MockHttpMessageHandler();
        handler.Enqueue(request => signer.Sign("POST", SignedPath, nonce, Validation(Guid.NewGuid(), Product, Policy), BodyTs, request.Content!.ReadAsByteArrayAsync().GetAwaiter().GetResult(), alg: alg));
        using var client = SignedClient(handler, signer.PublicKeyB64, nonce);

        await Assert.ThrowsAsync<ResponseSignatureInvalidException>(() => client.ValidateByKeyAsync("K"));
    }

    [Fact]
    public async Task AnAnswerWithSha256Digests_IsInvalid_EvenWhenTheSignatureCoversThem()
    {
        using var signer = new TestSigner();
        const string nonce = "abcdefghijklmnopqrstuvwxyz012345";
        var handler = new MockHttpMessageHandler();
        handler.Enqueue(request => signer.Sign("POST", SignedPath, nonce, Validation(Guid.NewGuid(), Product, Policy), BodyTs, request.Content!.ReadAsByteArrayAsync().GetAwaiter().GetResult(), sha256Digests: true));
        using var client = SignedClient(handler, signer.PublicKeyB64, nonce);

        await Assert.ThrowsAsync<ResponseSignatureInvalidException>(() => client.ValidateByKeyAsync("K"));
    }

    [Theory]
    [InlineData(64)]
    [InlineData(96)]
    [InlineData(4626)]
    [InlineData(4628)]
    public async Task AnAnswerWhoseSignatureIsNotExactly4627Bytes_IsInvalid(int length)
    {
        using var signer = new TestSigner();
        const string nonce = "abcdefghijklmnopqrstuvwxyz012345";
        var handler = new MockHttpMessageHandler();
        handler.Enqueue(request => signer.Sign(
            "POST", SignedPath, nonce, Validation(Guid.NewGuid(), Product, Policy), BodyTs,
            request.Content!.ReadAsByteArrayAsync().GetAwaiter().GetResult(),
            reshapeSignature: sig => { var resized = new byte[length]; Array.Copy(sig, resized, Math.Min(length, sig.Length)); return resized; }));
        using var client = SignedClient(handler, signer.PublicKeyB64, nonce);

        await Assert.ThrowsAsync<ResponseSignatureInvalidException>(() => client.ValidateByKeyAsync("K"));
    }

    [Fact]
    public async Task ActivateIdempotent_CarriesBothFailures_WhenAnOverLimitRollbackFails()
    {
        var (client, handler) = MakeClient();
        var licenseId = Guid.NewGuid();
        handler.Enqueue(HttpStatusCode.OK, MachineJson(Guid.NewGuid()));
        handler.Enqueue(HttpStatusCode.OK, Validation(licenseId, Product, Policy, "TOO_MANY_MACHINES", valid: false));
        handler.Enqueue(HttpStatusCode.InternalServerError, """{"errors":[{"status":"500","code":"INTERNAL_SERVER_ERROR","detail":"boom"}]}""");

        var ex = await Assert.ThrowsAsync<ActivationRollbackFailedException>(() =>
            client.ActivateMachineIdempotentAsync(new CreateMachineRequest { Fingerprint = "fp-1", LicenseId = licenseId }));

        Assert.IsType<TamgaInternalServerErrorException>(ex.RollbackException);
    }

    [Fact]
    public async Task ATransportError_ThatDoesNotMentionTheCredential_IsRethrownUntouched()
    {
        var options = new TamgaClientOptions
        {
            AccountId = "acct-1",
            BaseUrl = "https://api.tamga.test",
            Auth = new AuthTransport.Bearer(Secret),
            MaxRetries = 0,
        };
        var original = new HttpRequestException("connection refused");
        using var client = new TamgaClient(options, new HttpClient(new ThrowingHandler(original)));

        var ex = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetLicenseAsync(Guid.NewGuid()));

        Assert.Same(original, ex);
    }

    private sealed class ThrowingHandler(Exception toThrow) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) => throw toThrow;
    }

    [Fact]
    public async Task ATransportError_OnQueryAuthApiKey_AlsoNeverCarriesTheCredential()
    {
        var options = new TamgaClientOptions
        {
            AccountId = "acct-1",
            BaseUrl = "https://api.tamga.test",
            Auth = new AuthTransport.QueryAuth(Secret),
            MaxRetries = 0,
        };
        using var client = new TamgaClient(options, new HttpClient(new LeakyHandler("timed out")));

        var ex = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetLicenseAsync(Guid.NewGuid()));

        Assert.DoesNotContain(Secret, ex.ToString());
    }

    // ── Contract 2026-12-01 server implementation notes (addendum 4, section E) ──

    [Theory]
    [InlineData("LICENSE_SUSPENDED", 401, typeof(LicenseSuspendedException))]
    [InlineData("LICENSE_SUSPENDED", 422, typeof(LicenseSuspendedException))]
    [InlineData("LICENSE_EXPIRED", 401, typeof(LicenseExpiredException))]
    [InlineData("LICENSE_EXPIRED", 422, typeof(LicenseExpiredException))]
    public async Task TheLicenseStateCodes_MapToTheSameTypedError_AtEitherStatus_OnEveryValidationRoute(string code, int status, Type expected)
    {
        var (client, handler) = MakeClient();
        for (var i = 0; i < 3; i++)
        {
            handler.Enqueue((HttpStatusCode)status, $$"""{"errors":[{"status":"{{status}}","code":"{{code}}","detail":"refused"}]}""");
        }

        var byKey = await Assert.ThrowsAnyAsync<TamgaApiException>(() => client.ValidateByKeyAsync("K"));
        var byId = await Assert.ThrowsAnyAsync<TamgaApiException>(() => client.ValidateByIdAsync(Guid.NewGuid()));
        var checkout = await Assert.ThrowsAnyAsync<TamgaApiException>(() => client.CheckOutLicenseAsync(Guid.NewGuid()));

        Assert.All(new[] { byKey, byId, checkout }, ex =>
        {
            Assert.IsType(expected, ex);
            Assert.Equal((ushort)status, ex.Error.Status);
        });
    }

    [Fact]
    public async Task ARejectedValidateKeyBody_SurfacesItsCodeAt422_WithNoHttp400Assumption()
    {
        var (client, handler) = MakeClient();
        handler.Enqueue(HttpStatusCode.UnprocessableEntity, """{"errors":[{"status":"422","code":"BODY_INVALID","detail":"unknown field `extra`"}]}""");

        var ex = await Assert.ThrowsAsync<TamgaApiException>(() => client.ValidateByKeyAsync("K"));

        Assert.Equal("BODY_INVALID", ex.Error.Code);
        Assert.Equal((ushort)422, ex.Error.Status);
        Assert.Contains("unknown field", ex.Error.Detail);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SigningKeyMissing_IsATypedError_NeverASilentDowngrade_EvenWhenSigningIsNotRequired(bool require)
    {
        // The server never answers unsigned when a signature was requested and the account has no
        // ML-DSA-87 key: it answers 422 SIGNING_KEY_MISSING, whatever `Require` says client-side.
        var handler = new MockHttpMessageHandler();
        handler.Enqueue(HttpStatusCode.UnprocessableEntity, """{"errors":[{"status":"422","code":"SIGNING_KEY_MISSING","detail":"no key"}]}""");

        var ex = await Assert.ThrowsAsync<SigningKeyMissingException>(() => SigningClient(handler, require).ValidateByKeyAsync("K"));

        Assert.Equal("SIGNING_KEY_MISSING", ex.Error.Code);
        Assert.Single(handler.Requests);
    }

    [Fact]
    public async Task ASignedRequest_AsksForTheIdentityEncoding_SoTheEnvelopeArrivesReadable()
    {
        var handler = new MockHttpMessageHandler();
        handler.Enqueue(HttpStatusCode.OK, Validation(Guid.NewGuid(), Product, Policy));
        handler.Enqueue(HttpStatusCode.OK, Validation(Guid.NewGuid(), Product, Policy));

        await SigningClient(handler, require: false).ValidateByKeyAsync("K");
        var unsigned = new TamgaClient(new TamgaClientOptions { AccountId = "acct-1", BaseUrl = "https://api.tamga.test" }, new HttpClient(handler));
        await unsigned.ValidateByKeyAsync("K");

        Assert.Equal("identity", handler.Requests[0].Request.Headers.GetValues("Accept-Encoding").Single());
        Assert.False(handler.Requests[1].Request.Headers.Contains("Accept-Encoding"));
    }

    /// <summary>
    /// A content-coded envelope that nothing decompressed cannot be read as the envelope. With
    /// signatures required that is a refusal; it is never hashed or parsed as received.
    /// </summary>
    [Fact]
    public async Task ASignedAnswerThatArrivesStillContentEncoded_IsRefused_NotParsedAsReceived()
    {
        using var signer = new TestSigner();
        const string nonce = "abcdefghijklmnopqrstuvwxyz012345";
        var handler = new MockHttpMessageHandler();
        handler.Enqueue(request =>
        {
            var envelope = signer.Envelope(
                "POST", SignedPath, nonce, Validation(Guid.NewGuid(), Product, Policy), BodyTs,
                request.Content!.ReadAsByteArrayAsync().GetAwaiter().GetResult());

            using var compressed = new MemoryStream();
            using (var gzip = new System.IO.Compression.GZipStream(compressed, System.IO.Compression.CompressionLevel.Fastest, leaveOpen: true))
            {
                gzip.Write(System.Text.Encoding.UTF8.GetBytes(envelope));
            }

            var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(compressed.ToArray()) };
            response.Content.Headers.ContentEncoding.Add("gzip");
            return response;
        });
        using var client = SignedClient(handler, signer.PublicKeyB64, nonce);

        await Assert.ThrowsAsync<ResponseSignatureMissingException>(() => client.ValidateByKeyAsync("K"));
    }
}

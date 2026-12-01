using System.Net;
using System.Text.Json;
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
        var keySet = Tamga.Sdk.Checkout.SigningKeySet.FromPublicKeys("ebVWLo/mVPlAeLES6KmLp5AfhTrmlb7X4OORC60ElmQ=");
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

    [Fact]
    public async Task APartialSignature_IsInvalid_NotMissing()
    {
        var handler = new MockHttpMessageHandler();
        handler.Enqueue(_ =>
        {
            var response = MockHttpMessageHandler.MakeResponse(HttpStatusCode.OK, Validation(Guid.NewGuid(), Product, Policy));
            response.Headers.TryAddWithoutValidation("Signature", "sig1=:AAAA:");
            return response;
        });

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

    // ── A6: generate returns proof_v2 beside proof ───────────────────────────

    [Fact]
    public async Task GenerateOfflineProof_ExposesProofV2_WhenTheServerSendsIt_AndNullOtherwise()
    {
        var (client, handler) = MakeClient();
        var machineId = Guid.NewGuid();
        string Body(string extra) =>
            "{\"data\":{\"type\":\"machines\",\"id\":\"" + machineId + "\",\"attributes\":{}},\"meta\":{\"proof\":\"v1x0.AAAA\"" + extra + "}}";
        handler.Enqueue(HttpStatusCode.OK, Body(",\"proof_v2\":\"v2.payload.sig\""));
        handler.Enqueue(HttpStatusCode.OK, Body(""));

        var withV2 = await client.GenerateOfflineProofAsync(machineId);
        var without = await client.GenerateOfflineProofAsync(machineId);

        Assert.Equal("v2.payload.sig", withV2.ProofV2);
        Assert.Equal("AAAA", withV2.RawSignatureBase64);
        Assert.Null(without.ProofV2);
        Assert.Throws<InvalidOperationException>(() => without.VerifyV2(
            Tamga.Sdk.Checkout.SigningKeySet.Empty,
            new ProofV2Expectations { AccountId = Guid.Empty, MachineId = machineId, Fingerprint = "f" },
            ProofMaxAge.Unlimited));
    }

    [Fact]
    public void ProofMaxAge_RejectsANegativeAge_AndUnlimitedIsExplicit()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => ProofMaxAge.Of(TimeSpan.FromSeconds(-1)));
        Assert.Null(ProofMaxAge.Unlimited.Value);
    }

    // ── Review follow-ups ────────────────────────────────────────────────────

    /// <summary>Signs a response exactly as the contract's A5 describes, with a fresh test key.</summary>
    private sealed class TestSigner : IDisposable
    {
        private readonly NSec.Cryptography.Key _key = NSec.Cryptography.Key.Create(NSec.Cryptography.SignatureAlgorithm.Ed25519);

        public string PublicKeyB64 => Convert.ToBase64String(_key.PublicKey.Export(NSec.Cryptography.KeyBlobFormat.RawPublicKey));

        public HttpResponseMessage Sign(string method, string path, string nonce, string body, long created, byte[]? requestBody = null)
        {
            var kid = Tamga.Sdk.Crypto.Ed25519.KeyId(PublicKeyB64);
            var digest = "sha-256=:" + Convert.ToBase64String(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(body))) + ":";
            var sentBody = requestBody is { Length: > 0 };
            var parameters = $"(\"@status\" \"content-digest\" \"@method\";req \"@path\";req{(sentBody ? " \"content-digest\";req" : "")});created={created};keyid=\"{kid}\";alg=\"ed25519\";nonce=\"{nonce}\"";
            var lines = new List<string> { "\"@status\": 200", $"\"content-digest\": {digest}", $"\"@method\";req: {method}", $"\"@path\";req: {path}" };
            if (sentBody)
            {
                lines.Add("\"content-digest\";req: sha-256=:" + Convert.ToBase64String(System.Security.Cryptography.SHA256.HashData(requestBody!)) + ":");
            }

            lines.Add($"\"@signature-params\": {parameters}");
            var signatureBase = string.Join('\n', lines);
            var signature = NSec.Cryptography.SignatureAlgorithm.Ed25519.Sign(_key, System.Text.Encoding.UTF8.GetBytes(signatureBase));
            var response = MockHttpMessageHandler.MakeResponse(HttpStatusCode.OK, body, "application/json");
            response.Headers.TryAddWithoutValidation("Content-Digest", digest);
            response.Headers.TryAddWithoutValidation("Signature-Input", "sig1=" + parameters);
            response.Headers.TryAddWithoutValidation("Signature", $"sig1=:{Convert.ToBase64String(signature)}:");
            return response;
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
            ResponseSigning = new ResponseSigningOptions(Tamga.Sdk.Checkout.SigningKeySet.FromPublicKeys("ebVWLo/mVPlAeLES6KmLp5AfhTrmlb7X4OORC60ElmQ="), Require: true),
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
            ResponseSigning = new ResponseSigningOptions(Tamga.Sdk.Checkout.SigningKeySet.FromPublicKeys("ebVWLo/mVPlAeLES6KmLp5AfhTrmlb7X4OORC60ElmQ="), Require: true),
        };
        using var client = new TamgaClient(options, new HttpClient(handler));

        var ex = await Assert.ThrowsAsync<ActivationRollbackFailedException>(() => Activate(client, Guid.NewGuid()));

        Assert.IsType<ResponseSignatureMissingException>(ex.Rejection);
        Assert.IsType<TamgaInternalServerErrorException>(ex.RollbackException);
    }

    [Theory]
    [InlineData("sig1=(\"@status\");created=1;keyid=\"0123456789abcdef\";alg=\"ed25519\";nonce=\"abcdefghijklmnopqrstuvwxyz012345\"", "sig1=:AAAA:")]
    [InlineData(null, "not-a-signature-header")]
    [InlineData(null, "sig1=:!!!notbase64!!!:")]
    public async Task AMalformedSignatureHeader_IsInvalid(string? inputOverride, string signature)
    {
        using var signer = new TestSigner();
        var nonce = "abcdefghijklmnopqrstuvwxyz012345";
        var licenseId = Guid.NewGuid();
        var body = Validation(licenseId, Product, Policy);
        var handler = new MockHttpMessageHandler();
        handler.Enqueue(request =>
        {
            var response = signer.Sign("POST", "/v1/accounts/acct-1/licenses/actions/validate-key", nonce, body, DateTimeOffset.UtcNow.ToUnixTimeSeconds(), request.Content!.ReadAsByteArrayAsync().GetAwaiter().GetResult());
            response.Headers.Remove("Signature");
            response.Headers.TryAddWithoutValidation("Signature", signature);
            if (inputOverride is not null)
            {
                response.Headers.Remove("Signature-Input");
                response.Headers.TryAddWithoutValidation("Signature-Input", inputOverride);
            }

            return response;
        });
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
        // Ed25519 key: it answers 422 SIGNING_KEY_MISSING, whatever `Require` says client-side.
        var handler = new MockHttpMessageHandler();
        handler.Enqueue(HttpStatusCode.UnprocessableEntity, """{"errors":[{"status":"422","code":"SIGNING_KEY_MISSING","detail":"no key"}]}""");

        var ex = await Assert.ThrowsAsync<SigningKeyMissingException>(() => SigningClient(handler, require).ValidateByKeyAsync("K"));

        Assert.Equal("SIGNING_KEY_MISSING", ex.Error.Code);
        Assert.Single(handler.Requests);
    }

    [Fact]
    public async Task ASignedRequest_AsksForTheIdentityEncoding_SoTheDigestIsOverTheBytesTheServerSigned()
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

    [Fact]
    public async Task ASignedAnswerThatArrivesContentEncoded_FailsVerification_RatherThanBeingHashedAsReceived()
    {
        using var signer = new TestSigner();
        const string nonce = "abcdefghijklmnopqrstuvwxyz012345";
        var handler = new MockHttpMessageHandler();
        handler.Enqueue(request =>
        {
            var body = Validation(Guid.NewGuid(), Product, Policy);
            var signed = signer.Sign("POST", "/v1/accounts/acct-1/licenses/actions/validate-key", nonce, body, DateTimeOffset.UtcNow.ToUnixTimeSeconds(), request.Content!.ReadAsByteArrayAsync().GetAwaiter().GetResult());

            // A relay that gzips the body after it was signed: the bytes received are the compressed ones.
            using var compressed = new MemoryStream();
            using (var gzip = new System.IO.Compression.GZipStream(compressed, System.IO.Compression.CompressionLevel.Fastest, leaveOpen: true))
            {
                gzip.Write(System.Text.Encoding.UTF8.GetBytes(body));
            }

            var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(compressed.ToArray()) };
            response.Content.Headers.ContentEncoding.Add("gzip");
            foreach (var header in signed.Headers)
            {
                response.Headers.TryAddWithoutValidation(header.Key, header.Value);
            }

            return response;
        });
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
}

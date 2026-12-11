using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Tamga.Sdk.Crypto;

namespace Tamga.Sdk.Testing;

/// <summary>
/// Builds signed validation responses: the <c>{"meta":{"signed":{"body","content_digest",
/// "signature_input","signature"}}}</c> envelope a server answers with when the request carried
/// <c>Tamga-Accept-Signature</c>, signed by a <see cref="TestSigningKey"/> under the
/// <c>tamga/validation-response/v1</c> context, so a <see cref="TamgaClient"/> configured with
/// <see cref="ResponseSigningOptions"/> accepts it in an application's tests.
/// </summary>
/// <remarks>
/// <b>TEST ONLY.</b> See <see cref="TestSigningKey"/>. The usual flow in a test: let the client send its
/// request to a fake <see cref="HttpMessageHandler"/>, and answer it with
/// <see cref="CreateResponse(TestSigningKey, HttpRequestMessage, string, int, DateTimeOffset?)"/>, which reads the nonce, method, path and
/// request body from that very request.
/// </remarks>
public static partial class TestSignedResponses
{
    /// <summary>The media type the server answers with.</summary>
    public const string MediaType = "application/vnd.api+json";

    [GeneratedRegex("nonce=\"([A-Za-z0-9_-]{16,64})\"", RegexOptions.CultureInvariant)]
    private static partial Regex NonceParameter();

    /// <summary>
    /// The body of a successful validate-by-key / validate-by-id answer: the licence resource (<c>data</c>)
    /// and the verdict (<c>meta</c>: <c>ts</c>, <c>valid</c>, <c>detail</c>, <c>code</c>).
    /// </summary>
    /// <param name="license">The licence to describe; defaults when <see langword="null"/>.</param>
    /// <param name="valid">The verdict.</param>
    /// <param name="code">The validation code, e.g. <c>VALID</c> or <c>EXPIRED</c>.</param>
    /// <param name="detail">The human-readable detail.</param>
    /// <param name="timestamp"><c>meta.ts</c>; the current time when unset. A signed response is refused when it is more than 60 seconds away from the signature's <c>created</c> time.</param>
    /// <returns>The body JSON, to pass as <c>bodyJson</c> to the builders below.</returns>
    public static string ValidationBody(TestLicenseOptions? license = null, bool valid = true, string code = "VALID", string detail = "is valid", DateTimeOffset? timestamp = null)
    {
        license ??= new TestLicenseOptions();
        var resource = new JsonObject
        {
            ["type"] = "licenses",
            ["id"] = license.LicenseId.ToString(),
            ["attributes"] = new JsonObject
            {
                ["policy_id"] = license.PolicyId.ToString(),
                ["product_id"] = license.ProductId.ToString(),
                ["key"] = license.LicenseKey,
                ["suspended"] = license.Suspended,
            },
        };
        return new JsonObject
        {
            ["data"] = resource,
            ["meta"] = Verdict(valid, code, detail, timestamp),
        }.ToJsonString();
    }

    /// <summary>The body of a quick-validate answer: the flat verdict <c>{ts, valid, detail, code}</c>.</summary>
    /// <param name="valid">The verdict.</param>
    /// <param name="code">The validation code.</param>
    /// <param name="detail">The human-readable detail.</param>
    /// <param name="timestamp"><c>ts</c>; the current time when unset.</param>
    /// <returns>The body JSON.</returns>
    public static string QuickValidationBody(bool valid = true, string code = "VALID", string detail = "is valid", DateTimeOffset? timestamp = null) =>
        Verdict(valid, code, detail, timestamp).ToJsonString();

    /// <summary>
    /// A complete HTTP response carrying the signed envelope for <paramref name="request"/>: the nonce is
    /// read from its <c>Tamga-Accept-Signature</c> header, and the method, path and body from the request
    /// itself, so it verifies for exactly that request.
    /// </summary>
    /// <param name="key">The signing key.</param>
    /// <param name="request">The request the client sent to the fake handler. Its content is read, so it must be re-readable (the SDK's own content is).</param>
    /// <param name="bodyJson">The answer the endpoint would have sent unsigned, e.g. from <see cref="ValidationBody"/>.</param>
    /// <param name="status">The HTTP status the signature covers.</param>
    /// <param name="created">The signature's <c>created</c> time; the current time when unset.</param>
    /// <returns>A response with the envelope as its body and the <see cref="MediaType"/> content type.</returns>
    /// <exception cref="InvalidOperationException">The request has no <c>Tamga-Accept-Signature</c> header (the client was built without <see cref="ResponseSigningOptions"/>) or no <c>/v1/</c> path.</exception>
    public static HttpResponseMessage CreateResponse(TestSigningKey key, HttpRequestMessage request, string bodyJson, int status = 200, DateTimeOffset? created = null) =>
        new((HttpStatusCode)status)
        {
            Content = new StringContent(CreateEnvelope(key, request, bodyJson, status, created), Encoding.UTF8, MediaType),
        };

    /// <summary>The signed envelope JSON for <paramref name="request"/>; see <see cref="CreateResponse(TestSigningKey, HttpRequestMessage, string, int, DateTimeOffset?)"/>.</summary>
    /// <param name="key">The signing key.</param>
    /// <param name="request">The request the client sent.</param>
    /// <param name="bodyJson">The unsigned answer body.</param>
    /// <param name="status">The HTTP status the signature covers.</param>
    /// <param name="created">The signature's <c>created</c> time; the current time when unset.</param>
    /// <returns>The envelope JSON.</returns>
    /// <exception cref="InvalidOperationException">The request carries no signature header or no <c>/v1/</c> path.</exception>
    public static string CreateEnvelope(TestSigningKey key, HttpRequestMessage request, string bodyJson, int status = 200, DateTimeOffset? created = null)
    {
        ArgumentNullException.ThrowIfNull(request);

        if (!request.Headers.TryGetValues(ResponseSignatureVerifier.RequestHeader, out var values)
            || NonceParameter().Match(string.Join(", ", values)) is not { Success: true } match)
        {
            throw new InvalidOperationException(
                $"The request has no {ResponseSignatureVerifier.RequestHeader} header with a nonce: build the client with TamgaClientOptions.ResponseSigning so it asks for a signed answer.");
        }

        var path = request.RequestUri is { } uri ? ResponseSignatureVerifier.SignedPath(uri) : null;
        if (path is null)
        {
            throw new InvalidOperationException("The request URI has no /v1/ segment to sign.");
        }

        return CreateEnvelope(key, bodyJson, match.Groups[1].Value, request.Method.Method, path, ReadBody(request.Content), status, created);
    }

    /// <summary>
    /// The signed envelope JSON for explicit request details, for tests that do not go through an
    /// <see cref="HttpRequestMessage"/>.
    /// </summary>
    /// <param name="key">The signing key.</param>
    /// <param name="bodyJson">The unsigned answer body. It must carry a timestamp (<c>meta.ts</c> or a top-level <c>ts</c>) within 60 seconds of <paramref name="created"/>, as the verifier requires.</param>
    /// <param name="nonce">The nonce the request sent in <c>Tamga-Accept-Signature</c> (16 to 64 base64url characters).</param>
    /// <param name="method">The request method (<c>GET</c> or <c>POST</c>).</param>
    /// <param name="requestPath">The request path starting at <c>/v1/</c>.</param>
    /// <param name="requestBody">The request body bytes; non-empty selects the 5-component form that also signs the request digest, <see langword="null"/> or empty the 4-component form.</param>
    /// <param name="status">The HTTP status the signature covers.</param>
    /// <param name="created">The signature's <c>created</c> time; the current time when unset.</param>
    /// <param name="keyId">The <c>keyid</c> parameter; the key's own id when unset. Override it for negative tests.</param>
    /// <returns>The envelope JSON.</returns>
    public static string CreateEnvelope(
        TestSigningKey key,
        string bodyJson,
        string nonce,
        string method,
        string requestPath,
        ReadOnlySpan<byte> requestBody = default,
        int status = 200,
        DateTimeOffset? created = null,
        string? keyId = null)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(bodyJson);
        ArgumentException.ThrowIfNullOrEmpty(nonce);
        ArgumentException.ThrowIfNullOrEmpty(method);
        ArgumentException.ThrowIfNullOrEmpty(requestPath);

        var body = Encoding.UTF8.GetBytes(bodyJson);
        var digest = Sha512Digest(body);
        var sentBody = !requestBody.IsEmpty;
        var components = sentBody
            ? "(\"@status\" \"content-digest\" \"@method\";req \"@path\";req \"content-digest\";req)"
            : "(\"@status\" \"content-digest\" \"@method\";req \"@path\";req)";
        var createdSeconds = (created ?? DateTimeOffset.UtcNow).ToUnixTimeSeconds();
        var parameters = string.Create(
            System.Globalization.CultureInfo.InvariantCulture,
            $"{components};created={createdSeconds};keyid=\"{keyId ?? key.KeyId}\";alg=\"ml-dsa-87\";nonce=\"{nonce}\"");

        var lines = new List<string>(6)
        {
            string.Create(System.Globalization.CultureInfo.InvariantCulture, $"\"@status\": {status}"),
            $"\"content-digest\": {digest}",
            $"\"@method\";req: {method.ToUpperInvariant()}",
            $"\"@path\";req: {requestPath}",
        };
        if (sentBody)
        {
            lines.Add($"\"content-digest\";req: {Sha512Digest(requestBody)}");
        }

        lines.Add($"\"@signature-params\": {parameters}");
        var signature = key.Sign(Encoding.UTF8.GetBytes(string.Join('\n', lines)), SigningContext.ValidationResponse);

        return new JsonObject
        {
            ["meta"] = new JsonObject
            {
                ["signed"] = new JsonObject
                {
                    ["body"] = Convert.ToBase64String(body),
                    ["content_digest"] = digest,
                    ["signature_input"] = "sig1=" + parameters,
                    ["signature"] = $"sig1=:{Convert.ToBase64String(signature)}:",
                },
            },
        }.ToJsonString();
    }

    private static JsonObject Verdict(bool valid, string code, string detail, DateTimeOffset? timestamp) => new()
    {
        ["ts"] = (timestamp ?? DateTimeOffset.UtcNow).UtcDateTime.ToString("O", System.Globalization.CultureInfo.InvariantCulture),
        ["valid"] = valid,
        ["detail"] = detail,
        ["code"] = code,
    };

    private static string Sha512Digest(ReadOnlySpan<byte> bytes) => "sha-512=:" + Convert.ToBase64String(SHA512.HashData(bytes)) + ":";

    private static byte[] ReadBody(HttpContent? content)
    {
        if (content is null)
        {
            return [];
        }

        using var stream = new MemoryStream();
        content.ReadAsStream().CopyTo(stream);
        return stream.ToArray();
    }
}

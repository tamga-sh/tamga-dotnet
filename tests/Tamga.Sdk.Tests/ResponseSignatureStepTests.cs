using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Tamga.Sdk.Checkout;
using Tamga.Sdk.Crypto;
using Tamga.Sdk.Tests.Support;
using Xunit;

namespace Tamga.Sdk.Tests;

/// <summary>
/// Pins each strict pattern and length bound in the response verifier with a GENUINELY signed
/// answer: the only thing wrong with each input is the one detail under test, so a looser pattern
/// (<c>$</c> for <c>\z</c>, <c>\d</c> for <c>[0-9]</c>, <c>\w</c> for the nonce alphabet, a dropped
/// bound) would let it verify, or fail at a later step, and the test would catch it.
/// </summary>
public sealed class ResponseSignatureStepTests : IDisposable
{
    private const string Nonce = "abcdefghijklmnopqrstuvwxyz012345";
    private const string Form = "-component form a request";
    private const string SignatureShape = "signature is not sig1=:<base64>: of 4627 bytes";

    private static readonly Uri GetUri = new("https://api.tamga.test/v1/accounts/acct-1/licenses/0193/actions/validate");
    private static readonly Uri PostUri = new("https://api.tamga.test/v1/accounts/acct-1/licenses/actions/validate-key");
    private static readonly byte[] RequestBody = "{\"meta\":{\"key\":\"K\"}}"u8.ToArray();

    private readonly MlDsaKey _key = new();
    private readonly long _ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

    public void Dispose() => _key.Dispose();

    private string BodyJson => $"{{\"ts\":\"{DateTimeOffset.FromUnixTimeSeconds(_ts):O}\",\"valid\":true}}";

    private static string Digest(byte[] bytes) => "sha-512=:" + Convert.ToBase64String(SHA512.HashData(bytes)) + ":";

    /// <summary>An envelope signed with the test key over exactly the parameters it carries.</summary>
    private byte[] Envelope(
        bool withBody,
        string nonce = Nonce,
        string? created = null,
        string? keyId = null,
        string? bodyJson = null,
        Func<string, string>? reshapeInput = null,
        Func<byte[], byte[]>? reshapeSignature = null,
        Action<JsonObject>? mutate = null)
    {
        var body = Encoding.UTF8.GetBytes(bodyJson ?? BodyJson);
        var digest = Digest(body);
        var components = withBody
            ? "(\"@status\" \"content-digest\" \"@method\";req \"@path\";req \"content-digest\";req)"
            : "(\"@status\" \"content-digest\" \"@method\";req \"@path\";req)";
        var parameters = $"{components};created={created ?? _ts.ToString(System.Globalization.CultureInfo.InvariantCulture)};keyid=\"{keyId ?? _key.Kid}\";alg=\"ml-dsa-87\";nonce=\"{nonce}\"";
        parameters = reshapeInput?.Invoke(parameters) ?? parameters;
        var uri = withBody ? PostUri : GetUri;
        var lines = new List<string>
        {
            "\"@status\": 200",
            $"\"content-digest\": {digest}",
            $"\"@method\";req: {(withBody ? "POST" : "GET")}",
            $"\"@path\";req: {uri.AbsolutePath}",
        };
        if (withBody)
        {
            lines.Add($"\"content-digest\";req: {Digest(RequestBody)}");
        }

        lines.Add($"\"@signature-params\": {parameters}");
        var signature = _key.Sign(SigningContext.ValidationResponse, Encoding.UTF8.GetBytes(string.Join('\n', lines)));
        signature = reshapeSignature?.Invoke(signature) ?? signature;
        var signed = new JsonObject
        {
            ["body"] = Convert.ToBase64String(body),
            ["content_digest"] = digest,
            ["signature_input"] = "sig1=" + parameters,
            ["signature"] = $"sig1=:{Convert.ToBase64String(signature)}:",
        };
        mutate?.Invoke(signed);
        return Encoding.UTF8.GetBytes(new JsonObject { ["meta"] = new JsonObject { ["signed"] = signed } }.ToJsonString());
    }

    private byte[]? Verify(byte[] wire, bool withBody, string nonce = Nonce) =>
        ResponseSignatureVerifier.Verify(
            new ResponseSigningOptions(SigningKeySet.FromPublicKeys(_key.SpkiB64), Require: true),
            withBody ? "POST" : "GET",
            withBody ? PostUri : GetUri,
            nonce,
            withBody ? RequestBody : null,
            200,
            wire);

    private void AssertFailsAt(byte[] wire, bool withBody, string stepMessage, string nonce = Nonce)
    {
        var ex = Assert.Throws<ResponseSignatureInvalidException>(() => Verify(wire, withBody, nonce));
        Assert.Equal("RESPONSE_SIGNATURE_INVALID", ex.Code);
        Assert.Contains(stepMessage, ex.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AGenuineAnswer_Verifies_AndYieldsTheBody(bool withBody)
    {
        Assert.Equal(BodyJson, Encoding.UTF8.GetString(Verify(Envelope(withBody), withBody)!));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ASignatureInputWithATrailingNewline_FailsAtTheFormStep(bool withBody)
    {
        AssertFailsAt(Envelope(withBody, reshapeInput: p => p + "\n"), withBody, Form);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ASignatureValueWithATrailingNewline_FailsAtTheSignatureShapeStep(bool withBody)
    {
        var wire = Envelope(withBody, mutate: s => s["signature"] = s["signature"]!.GetValue<string>() + "\n");

        AssertFailsAt(wire, withBody, SignatureShape);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ABodyWithATrailingNewline_FailsAtTheEnvelopeStep(bool withBody)
    {
        var wire = Envelope(withBody, mutate: s => s["body"] = s["body"]!.GetValue<string>() + "\n");

        AssertFailsAt(wire, withBody, "envelope body is not padded standard base64");
    }

    /// <summary>Arabic-Indic digits match <c>\d</c>; the verifier must refuse them at the form step, not throw while parsing.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ACreatedWithNonAsciiDigits_FailsAtTheFormStep(bool withBody)
    {
        var arabicIndic = string.Concat(_ts.ToString(System.Globalization.CultureInfo.InvariantCulture).Select(c => (char)('\u0660' + (c - '0'))));

        AssertFailsAt(Envelope(withBody, created: arabicIndic), withBody, Form);
    }

    /// <summary>Leading zeros keep the value, so only the digit count differs: 12 digits verify, 13 fail at the form step.</summary>
    [Theory]
    [InlineData(12, true)]
    [InlineData(13, false)]
    public void TheCreatedDigitCount_IsBoundedAtTwelve(int digits, bool verifies)
    {
        var created = _ts.ToString(System.Globalization.CultureInfo.InvariantCulture).PadLeft(digits, '0');
        var wire = Envelope(withBody: false, created: created);

        if (verifies)
        {
            Assert.NotNull(Verify(wire, withBody: false));
        }
        else
        {
            AssertFailsAt(wire, withBody: false, Form);
        }
    }

    /// <summary>The nonce alphabet is base64url: '-' and '_' are in it (<c>\w</c> lacks '-'), a non-ASCII letter is not (<c>\w</c> has it).</summary>
    [Theory]
    [InlineData("abc-def_ghijklmnopqrstuvwxyz0123", true)]
    [InlineData("abcdefghijklmnopqrstuvwxyz01234\u00e9", false)]
    [InlineData("abcdefghijklmnopqrstuvwxyz01234.", false)]
    public void TheNonceAlphabet_IsExactlyBase64Url(string nonce, bool verifies)
    {
        var wire = Envelope(withBody: true, nonce: nonce);

        if (verifies)
        {
            Assert.NotNull(Verify(wire, withBody: true, nonce));
        }
        else
        {
            AssertFailsAt(wire, withBody: true, Form, nonce);
        }
    }

    [Theory]
    [InlineData(15, false)]
    [InlineData(16, true)]
    [InlineData(64, true)]
    [InlineData(65, false)]
    public void TheNonceLength_IsBoundedFrom16To64(int length, bool verifies)
    {
        var nonce = new string('n', length);
        var wire = Envelope(withBody: false, nonce: nonce);

        if (verifies)
        {
            Assert.NotNull(Verify(wire, withBody: false, nonce));
        }
        else
        {
            AssertFailsAt(wire, withBody: false, Form, nonce);
        }
    }

    [Theory]
    [InlineData(15)]
    [InlineData(17)]
    public void AKeyIdThatIsNotSixteenHexDigits_FailsAtTheFormStep(int length)
    {
        var keyId = length < 16 ? _key.Kid[..length] : _key.Kid + "0";

        AssertFailsAt(Envelope(withBody: true, keyId: keyId), withBody: true, Form);
    }

    [Fact]
    public void AnUpperCaseKeyId_FailsAtTheFormStep()
    {
        AssertFailsAt(Envelope(withBody: true, keyId: _key.Kid.ToUpperInvariant()), withBody: true, Form);
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(1)]
    public void ASignatureOneByteShortOrLong_FailsAtTheSignatureShapeStep(int delta)
    {
        var wire = Envelope(withBody: true, reshapeSignature: s => delta < 0 ? s[..^1] : [.. s, 0]);

        AssertFailsAt(wire, withBody: true, SignatureShape);
    }

    [Fact]
    public void TheSignatureLength_IsTheMlDsa87Length()
    {
        Assert.Equal(4627, MlDsa87.SignatureLength);
    }

    // ── Input that cannot be read as text ────────────────────────────────

    /// <summary>A lone surrogate escape in an envelope member is the typed invalid-signature error at the envelope step.</summary>
    [Theory]
    [InlineData("signature_input")]
    [InlineData("content_digest")]
    [InlineData("signature")]
    [InlineData("body")]
    public void AnEnvelopeMemberThatIsNotText_FailsAtTheEnvelopeStep(string member)
    {
        var wire = Encoding.UTF8.GetString(Envelope(withBody: true));
        var node = JsonNode.Parse(wire)!;
        var original = node["meta"]!["signed"]![member]!.GetValue<string>();
        var escaped = System.Text.Json.JsonSerializer.Serialize(original);
        var broken = wire.Replace(escaped, escaped[..^1] + "\\ud800\"", StringComparison.Ordinal);
        Assert.NotEqual(wire, broken);

        AssertFailsAt(Encoding.UTF8.GetBytes(broken), withBody: true, $"envelope member '{member}' is not valid UTF-8 text");
    }

    [Fact]
    public void AGenuinelySignedBodyWithALoneSurrogate_FailsAtTheStrictJsonStep()
    {
        var body = BodyJson[..^1] + ",\"detail\":\"\\ud800\"}";

        AssertFailsAt(Envelope(withBody: true, bodyJson: body), withBody: true, "the signed body is not strict JSON (a string is not valid text");
    }

    [Fact]
    public void AGenuinelySignedBodyWithACaseVariantDuplicate_FailsAtTheStrictJsonStep()
    {
        var body = BodyJson[..^1] + ",\"Valid\":false}";

        AssertFailsAt(Envelope(withBody: true, bodyJson: body), withBody: true, "the signed body is not strict JSON (duplicate key 'Valid')");
    }

    /// <summary>Raw bytes that are not UTF-8 inside an envelope member are the typed invalid-signature error at the envelope step.</summary>
    [Theory]
    [InlineData("signature_input")]
    [InlineData("signature")]
    public void AnEnvelopeMemberWithInvalidUtf8Bytes_FailsAtTheEnvelopeStep(string member)
    {
        var wire = Encoding.UTF8.GetString(Envelope(withBody: true));
        var original = JsonNode.Parse(wire)!["meta"]!["signed"]![member]!.GetValue<string>();
        var escaped = System.Text.Json.JsonSerializer.Serialize(original);
        var at = wire.IndexOf(escaped, StringComparison.Ordinal) + escaped.Length - 1;
        Assert.True(at > 0);
        byte[] broken = [.. Encoding.UTF8.GetBytes(wire[..at]), 0xC3, 0x28, .. Encoding.UTF8.GetBytes(wire[at..])];

        AssertFailsAt(broken, withBody: true, $"envelope member '{member}' is not valid UTF-8 text");
    }
}

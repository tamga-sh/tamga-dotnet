using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Tamga.Sdk.Offline;
using Tamga.Sdk.Tests.Support;
using Xunit;

namespace Tamga.Sdk.Tests.Offline;

public sealed class OfflineRequestVectorTests
{
    public static TheoryData<string> ValidCases()
    {
        var data = new TheoryData<string>();
        foreach (var c in OfflineVectors.Requests["cases"]!.AsArray().Where(c => c!["expect"]!.GetValue<string>() == "ok"))
        {
            data.Add(c!["name"]!.GetValue<string>());
        }

        return data;
    }

    private static readonly string[] BuildSideNames =
    [
        "unknown_kind",
        "uppercase_kind",
        "activate_with_machine_id",
        "renew_without_machine_id",
        "renew_without_license_id",
        "empty_fingerprint",
        "fingerprint_256_bytes",
        "fingerprint_256_bytes_of_two_byte_characters",
        "fingerprint_contains_nul",
        "sdk_65_bytes",
        "sdk_without_version",
        "sdk_with_empty_name",
        "sdk_with_empty_version",
        "sdk_with_blank_name",
        "sdk_with_blank_version",
        "sdk_with_byte_order_mark",
        "machine_name_control_character",
        "machine_name_newline",
        "machine_hostname_zero_width_space",
        "machine_platform_bidi_override",
        "machine_name_line_separator",
        "machine_name_paragraph_separator",
        "machine_name_soft_hyphen",
        "machine_name_whitespace_only",
        "machine_name_no_break_space_only",
        "fingerprint_meta_scheme_zero_width",
        "machine_cores_negative",
        "fingerprint_meta_without_scheme",
        "nonce_31_bytes",
        "nonce_33_bytes",
        "nonce_padded",
        "nonce_non_zero_trailing_bits",
        "account_id_braced",
        "account_id_without_hyphens",
        "account_id_urn",
    ];

    public static TheoryData<string> BuildSideInvalidCases()
    {
        var data = new TheoryData<string>();
        foreach (var name in BuildSideNames)
        {
            data.Add(name);
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(ValidCases))]
    public void ABuildFromTheInputs_IsByteEqualToTheVectorText(string name)
    {
        var vector = Case(name);
        var inputs = vector["inputs"]!.AsObject();
        if (inputs["account_id"]!.GetValue<string>().Any(char.IsUpper))
        {
            // An upper-case UUID is a hand-made request: the SDK only ever emits lower case (A10).
            Assert.False(vector["build_exact"]!.GetValue<bool>());
            return;
        }

        var built = OfflineRequestBuilder.Build(FieldsOf(inputs));

        Assert.Equal(vector["text"]!.GetValue<string>(), built.Text);
        Assert.Equal(vector["digest"]!.GetValue<string>(), built.Digest);
    }

    [Theory]
    [MemberData(nameof(BuildSideInvalidCases))]
    public void ABuildFromAnInvalidVectorsFields_IsRefused(string name)
    {
        var text = Case(name)["text"]!.GetValue<string>();
        var payload = DecodePayload(text);
        var inputs = payload.AsObject();

        // Build from whatever the vector decodes to; only the one invalid member differs from a valid request.
        Assert.ThrowsAny<ArgumentException>(() => OfflineRequestBuilder.Build(FieldsOf(inputs)));
    }

    [Fact]
    public void EveryInvalidCaseIsAccountedFor_AsBuildSideOrServerOnly()
    {
        var buildSide = BuildSideNames.ToHashSet();
        var serverOnly = new HashSet<string>
        {
            "expired", "not_yet_valid", "not_yet_valid_renew", "not_yet_valid_deactivate", "wrong_prefix", "no_prefix", "trailing_newline", "leading_space", "over_size",
            "over_size_by_one_byte", "padded_base64", "standard_alphabet", "not_json", "not_an_object", "unknown_member",
            "duplicate_member", "missing_nonce", "missing_license_id", "iat_is_a_string", "iat_is_a_float", "version_2",
            // Unrepresentable in OfflineMachineInfo: Cores is an int, Memory a long, and a member is omitted, never null.
            "machine_cores_2_pow_31", "machine_memory_2_pow_63", "machine_member_null", "fingerprint_meta_source_null", "machine_is_an_array",
        };
        var names = OfflineVectors.Requests["cases"]!.AsArray()
            .Where(c => c!["expect"]!.GetValue<string>() != "ok")
            .Select(c => c!["name"]!.GetValue<string>())
            .ToList();

        Assert.All(names, n => Assert.True(buildSide.Contains(n) || serverOnly.Contains(n), $"vector case {n} is not accounted for"));
        Assert.All(buildSide.Concat(serverOnly), n => Assert.Contains(n, names));
    }

    [Fact]
    public void AValidRequestAtTheCap_IsAccepted_AndOneByteMoreIsTooLarge()
    {
        var atCap = FieldsOf(Case("valid_text_of_exactly_1536_bytes")["inputs"]!.AsObject());
        Assert.Equal(OfflineRequestBuilder.MaxTextBytes, OfflineRequestBuilder.Build(atCap).Text.Length);

        var oneMore = atCap with { Machine = atCap.Machine with { Platform = atCap.Machine.Platform + "a" } };
        var ex = Assert.Throws<OfflineRequestTooLargeException>(() => OfflineRequestBuilder.Build(oneMore));
        Assert.Equal("OFFLINE_REQUEST_TOO_LARGE", ex.Code);
    }

    private static JsonNode Case(string name) =>
        OfflineVectors.Requests["cases"]!.AsArray().Single(c => c!["name"]!.GetValue<string>() == name)!;

    private static JsonNode DecodePayload(string text)
    {
        var body = text.StartsWith("tor1.", StringComparison.Ordinal) ? text[5..] : text;
        var padded = body.Replace('-', '+').Replace('_', '/');
        padded = padded.PadRight(padded.Length + ((4 - (padded.Length % 4)) % 4), '=');
        return JsonNode.Parse(Convert.FromBase64String(padded))!;
    }

    internal static OfflineRequestFields FieldsOf(JsonObject inputs)
    {
        var machine = inputs["machine"]!.AsObject();
        var meta = inputs["fingerprint_meta"]?.AsObject();
        return new OfflineRequestFields
        {
            Kind = inputs["kind"]!.GetValue<string>() switch
            {
                "activate" => OfflineRequestKind.Activate,
                "renew" => OfflineRequestKind.Renew,
                "deactivate" => OfflineRequestKind.Deactivate,
                _ => (OfflineRequestKind)99,
            },
            AccountId = inputs["account_id"]!.GetValue<string>(),
            ProductId = inputs["product_id"]!.GetValue<string>(),
            LicenseId = inputs["license_id"]?.GetValue<string>(),
            MachineId = inputs["machine_id"]?.GetValue<string>(),
            Fingerprint = inputs["fingerprint"]!.GetValue<string>(),
            Scheme = meta?["scheme"]?.GetValue<string>() ?? string.Empty,
            Source = meta?["source"]?.GetValue<string>(),
            Machine = new OfflineMachineInfo
            {
                Name = machine["name"]?.GetValue<string>(),
                Hostname = machine["hostname"]?.GetValue<string>(),
                Platform = machine["platform"]?.GetValue<string>(),
                Cores = machine["cores"] is { } cores ? (int)Math.Clamp(cores.GetValue<long>(), int.MinValue, int.MaxValue) : null,
                Memory = machine["memory"]?.GetValue<long>(),
                Disk = machine["disk"]?.GetValue<long>(),
            },
            Nonce = inputs["nonce"]!.GetValue<string>(),
            Iat = inputs["iat"]!.GetValue<long>(),
            Sdk = inputs["sdk"]!.GetValue<string>(),
        };
    }
}

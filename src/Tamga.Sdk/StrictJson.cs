using System.Text.Json;

namespace Tamga.Sdk;

/// <summary>
/// The strict-JSON gate for envelopes, offline files and proofs: one well-formed JSON value, no
/// duplicated object key at any depth (compared case-insensitively), no <c>NaN</c>/<c>Infinity</c>
/// literal, and no string that cannot be read as text (invalid UTF-8 or a lone surrogate escape).
/// </summary>
/// <remarks>
/// System.Text.Json accepts duplicated keys, and different readers resolve them differently
/// (<see cref="JsonElement.TryGetProperty(string, out JsonElement)"/> finds the first, a deserializer
/// keeps the last), so one document could be read two ways by two checks. Keys are compared
/// <see cref="StringComparer.OrdinalIgnoreCase"/> because the SDK binds properties case-insensitively:
/// <c>"valid"</c> and <c>"Valid"</c> would otherwise both reach the same member. Callers turn the
/// <see cref="JsonException"/> (the only exception this throws) into their own typed error.
/// </remarks>
internal static class StrictJson
{
    /// <summary>Throws <see cref="JsonException"/> unless <paramref name="json"/> passes the gate.</summary>
    public static void Validate(ReadOnlySpan<byte> json)
    {
        try
        {
            Walk(json);
        }
        catch (InvalidOperationException ex)
        {
            throw new JsonException($"a string is not valid text ({ex.Message})", ex);
        }
    }

    private static void Walk(ReadOnlySpan<byte> json)
    {
        var reader = new Utf8JsonReader(json, new JsonReaderOptions
        {
            CommentHandling = JsonCommentHandling.Disallow,
            AllowTrailingCommas = false,
        });
        var scopes = new Stack<HashSet<string>?>();

        while (reader.Read())
        {
            switch (reader.TokenType)
            {
                case JsonTokenType.StartObject:
                    scopes.Push(new HashSet<string>(StringComparer.OrdinalIgnoreCase));
                    break;
                case JsonTokenType.StartArray:
                    scopes.Push(null);
                    break;
                case JsonTokenType.EndObject:
                case JsonTokenType.EndArray:
                    scopes.Pop();
                    break;
                case JsonTokenType.PropertyName:
                    var name = reader.GetString()!;
                    if (!scopes.Peek()!.Add(name))
                    {
                        throw new JsonException($"duplicate key '{name}'");
                    }

                    break;
                case JsonTokenType.String:
                    _ = reader.GetString();
                    break;
            }
        }
    }

    /// <summary>
    /// Whether a deserialization failure is one of the input-caused exceptions System.Text.Json and
    /// its converters raise for out-of-range or malformed values (an oversized number, a bad date).
    /// </summary>
    public static bool IsInputFailure(Exception ex) =>
        ex is JsonException or FormatException or OverflowException or InvalidOperationException or ArgumentException;
}

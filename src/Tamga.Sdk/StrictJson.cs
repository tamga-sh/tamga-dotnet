using System.Text.Json;

namespace Tamga.Sdk;

/// <summary>
/// The strict-JSON gate for envelopes, offline files and proofs: one well-formed JSON value, no
/// duplicated object key at any depth, and no <c>NaN</c>/<c>Infinity</c> literal.
/// </summary>
/// <remarks>
/// System.Text.Json accepts duplicated keys, and different readers resolve them differently
/// (<see cref="JsonElement.TryGetProperty(string, out JsonElement)"/> finds the first, a deserializer
/// keeps the last), so one document could be read two ways by two checks. Callers turn the
/// <see cref="JsonException"/> into their own typed error.
/// </remarks>
internal static class StrictJson
{
    /// <summary>Throws <see cref="JsonException"/> unless <paramref name="json"/> passes the gate.</summary>
    public static void Validate(ReadOnlySpan<byte> json)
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
                    scopes.Push(new HashSet<string>(StringComparer.Ordinal));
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

namespace Tamga.Sdk.Offline;

/// <summary>
/// Canonical base64url without padding (RFC 4648 section 5), the encoding of a <c>tor1</c> payload and its nonce.
/// <c>System.Buffers.Text.Base64Url</c> only exists from .NET 9, and this SDK targets .NET 8.
/// </summary>
internal static class OfflineBase64Url
{
    public static string Encode(ReadOnlySpan<byte> bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    /// <summary>Decodes only the canonical form: the alphabet, no padding and no stray trailing bits.</summary>
    public static bool TryDecode(string text, out byte[] bytes)
    {
        bytes = [];
        if (text.Length == 0 || text.Length % 4 == 1 || text.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '-' or '_')))
        {
            return false;
        }

        var padded = text.Replace('-', '+').Replace('_', '/');
        padded = padded.PadRight(padded.Length + ((4 - (padded.Length % 4)) % 4), '=');
        // The characters and the length were checked above, so the decoder cannot refuse this text; what is left to rule
        // out is a spelling the encoder would never write (stray bits in the last character).
        var decoded = Convert.FromBase64String(padded);
        if (!string.Equals(Encode(decoded), text, StringComparison.Ordinal))
        {
            return false;
        }

        bytes = decoded;
        return true;
    }
}

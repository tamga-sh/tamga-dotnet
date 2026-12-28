using System.Security.Cryptography;

namespace Tamga.Sdk;

/// <summary>
/// The published <c>checksum</c> of an artifact, read the way the server reads it: hex when every character
/// (padding aside) is a hex digit, else base64; the algorithm follows from the digest length.
/// </summary>
internal sealed record ArtifactDigest(HashAlgorithmName Algorithm, byte[] Value)
{
    /// <exception cref="ArtifactIntegrityException">No checksum is published, or one this SDK cannot verify.</exception>
    public static ArtifactDigest Parse(Guid artifactId, string? checksum)
    {
        if (string.IsNullOrEmpty(checksum))
        {
            throw new ArtifactIntegrityException(
                ArtifactIntegrityFailure.MissingChecksum, artifactId, "The artifact publishes no checksum, so it cannot be verified.");
        }

        var bytes = Decode(checksum);
        HashAlgorithmName? algorithm = bytes?.Length switch
        {
            32 => HashAlgorithmName.SHA256,
            48 => HashAlgorithmName.SHA384,
            64 => HashAlgorithmName.SHA512,
            _ => null,
        };

        return algorithm is { } name
            ? new ArtifactDigest(name, bytes!)
            : throw new ArtifactIntegrityException(
                ArtifactIntegrityFailure.UnsupportedChecksum, artifactId, "The artifact's checksum is not a SHA-256, SHA-384 or SHA-512 digest.");
    }

    private static byte[]? Decode(string checksum)
    {
        try
        {
            if (checksum.TrimEnd('=').All(char.IsAsciiHexDigit))
            {
                return Convert.FromHexString(checksum);
            }

            var padding = (4 - (checksum.Length % 4)) % 4;
            return Convert.FromBase64String(checksum + new string('=', padding));
        }
        catch (FormatException)
        {
            return null;
        }
    }
}

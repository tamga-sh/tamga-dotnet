using BclAesGcm = System.Security.Cryptography.AesGcm;

namespace Tamga.Sdk.Crypto;

/// <summary>
/// AES-256-GCM open/seal wrapper over BCL <see cref="System.Security.Cryptography.AesGcm"/> — no
/// third-party dependency needed (available since .NET Core 3.0). Algorithm-only: never derives
/// the AES key itself. See <see cref="Hkdf"/> for the two distinct, non-interchangeable
/// key-derivation paths (license checkout and machine checkout) that feed this type.
/// </summary>
public static class AesGcmCipher
{
    /// <summary>Standard AES-GCM nonce length in bytes.</summary>
    public const int NonceLength = 12;

    /// <summary>Standard AES-GCM authentication tag length in bytes.</summary>
    public const int TagLength = 16;

    /// <summary>Decrypts and authenticates a ciphertext. Throws <see cref="System.Security.Cryptography.AuthenticationTagMismatchException"/> (fails closed) on tag mismatch — never returns garbage plaintext for a tampered input.</summary>
    public static byte[] Open(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> tag)
        => Open(key, nonce, ciphertext, tag, default);

    /// <summary>As <see cref="Open(ReadOnlySpan{byte}, ReadOnlySpan{byte}, ReadOnlySpan{byte}, ReadOnlySpan{byte})"/>, authenticating <paramref name="associatedData"/> as well: it must equal what the ciphertext was sealed with.</summary>
    public static byte[] Open(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> tag, ReadOnlySpan<byte> associatedData)
    {
        var plaintext = new byte[ciphertext.Length];
        using var aes = new BclAesGcm(key, TagLength);
        aes.Decrypt(nonce, ciphertext, tag, plaintext, associatedData);
        return plaintext;
    }

    /// <summary>Encrypts and authenticates a plaintext, producing ciphertext and a separate authentication tag.</summary>
    public static (byte[] Ciphertext, byte[] Tag) Seal(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext)
        => Seal(key, nonce, plaintext, default);

    /// <summary>As <see cref="Seal(ReadOnlySpan{byte}, ReadOnlySpan{byte}, ReadOnlySpan{byte})"/>, binding <paramref name="associatedData"/> into the tag (authenticated, not encrypted).</summary>
    public static (byte[] Ciphertext, byte[] Tag) Seal(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData)
    {
        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[TagLength];
        using var aes = new BclAesGcm(key, TagLength);
        aes.Encrypt(nonce, plaintext, ciphertext, tag, associatedData);
        return (ciphertext, tag);
    }
}

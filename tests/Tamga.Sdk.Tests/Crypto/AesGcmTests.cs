using System.Security.Cryptography;
using Tamga.Sdk.Crypto;
using Xunit;

namespace Tamga.Sdk.Tests.Crypto;

public class AesGcmTests
{
    private static byte[] RandomBytes(int length)
    {
        var bytes = new byte[length];
        RandomNumberGenerator.Fill(bytes);
        return bytes;
    }

    [Fact]
    public void SealThenOpen_RoundTrips()
    {
        var key = RandomBytes(32);
        var nonce = RandomBytes(AesGcmCipher.NonceLength);
        var plaintext = "the quick brown fox"u8.ToArray();

        var (ciphertext, tag) = AesGcmCipher.Seal(key, nonce, plaintext);
        var decrypted = AesGcmCipher.Open(key, nonce, ciphertext, tag);

        Assert.Equal(plaintext, decrypted);
        Assert.Equal(AesGcmCipher.TagLength, tag.Length);
    }

    [Fact]
    public void Open_FailsClosed_OnTamperedCiphertext()
    {
        var key = RandomBytes(32);
        var nonce = RandomBytes(AesGcmCipher.NonceLength);
        var plaintext = "sensitive payload"u8.ToArray();
        var (ciphertext, tag) = AesGcmCipher.Seal(key, nonce, plaintext);
        ciphertext[0] ^= 0xFF;

        Assert.Throws<AuthenticationTagMismatchException>(() => AesGcmCipher.Open(key, nonce, ciphertext, tag));
    }

    [Fact]
    public void Open_FailsClosed_OnTamperedTag()
    {
        var key = RandomBytes(32);
        var nonce = RandomBytes(AesGcmCipher.NonceLength);
        var plaintext = "sensitive payload"u8.ToArray();
        var (ciphertext, tag) = AesGcmCipher.Seal(key, nonce, plaintext);
        tag[0] ^= 0xFF;

        Assert.Throws<AuthenticationTagMismatchException>(() => AesGcmCipher.Open(key, nonce, ciphertext, tag));
    }

    [Fact]
    public void Open_FailsClosed_OnWrongKey()
    {
        var key = RandomBytes(32);
        var wrongKey = RandomBytes(32);
        var nonce = RandomBytes(AesGcmCipher.NonceLength);
        var plaintext = "sensitive payload"u8.ToArray();
        var (ciphertext, tag) = AesGcmCipher.Seal(key, nonce, plaintext);

        Assert.Throws<AuthenticationTagMismatchException>(() => AesGcmCipher.Open(wrongKey, nonce, ciphertext, tag));
    }

    [Fact]
    public void SealWithAad_MatchesAnIndependentAesGcm()
    {
        // Expected ciphertext||tag computed with Python `cryptography` AESGCM over the same key, nonce and AAD.
        var key = Convert.FromHexString("699b34e5cdc111324d791b54be1f40de047b7dfc4787b587d299fff72e13e00b");
        var nonce = Convert.FromHexString("000102030405060708090a0b");
        var aad = "tamga-offline-state/v1"u8.ToArray();

        var (ciphertext, tag) = AesGcmCipher.Seal(key, nonce, "hello state"u8.ToArray(), aad);

        Assert.Equal("54c6e728293161b642b94994f2bce8319fb46a656b03c5d439c5d7", Convert.ToHexString([.. ciphertext, .. tag]).ToLowerInvariant());
        Assert.Equal("hello state"u8.ToArray(), AesGcmCipher.Open(key, nonce, ciphertext, tag, aad));
    }

    [Fact]
    public void OpenWithAad_FailsClosed_OnAnotherAad()
    {
        var key = RandomBytes(32);
        var nonce = RandomBytes(AesGcmCipher.NonceLength);
        var (ciphertext, tag) = AesGcmCipher.Seal(key, nonce, "payload"u8.ToArray(), "aad-1"u8.ToArray());

        Assert.Throws<AuthenticationTagMismatchException>(() => AesGcmCipher.Open(key, nonce, ciphertext, tag, "aad-2"u8.ToArray()));
        Assert.Throws<AuthenticationTagMismatchException>(() => AesGcmCipher.Open(key, nonce, ciphertext, tag));
    }
}

using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;
using Tamga.Sdk.Checkout;
using Tamga.Sdk.Crypto;
using Tamga.Sdk.Models;

namespace Tamga.Sdk.Testing;

/// <summary>
/// A throwaway ML-DSA-87 signing key for the automated tests of an application that integrates
/// Tamga. It signs exactly the way the server does (FIPS 204 pure mode, hedged, with the context
/// string of the format), so the licence files, machine files, proofs and signed responses built
/// from it are accepted by this SDK's public verifiers when the key set holds its public key.
/// </summary>
/// <remarks>
/// <para>
/// <b>TEST ONLY.</b> This type exists so a test suite can produce signed Tamga artefacts without a
/// server. Never reference it from code that ships to customers, never pin a test public key in a
/// shipped build (anyone holding the test key, or the seed it came from, could mint licences your
/// application would accept), and never use it with real licence keys, fingerprints or customer
/// data. A key made with <see cref="FromSeed"/> is as public as the seed in your test source.
/// </para>
/// <para>
/// There is deliberately no way to import another private key format: the only inputs are a fresh
/// random key and a 32-byte FIPS 204 seed. Key material is never logged or printed, the seed
/// buffers this type creates are zeroed as soon as the key is derived, and <see cref="Dispose"/>
/// releases the private key.
/// </para>
/// </remarks>
public sealed class TestSigningKey : IDisposable
{
    /// <summary>The length of the FIPS 204 key generation seed (<c>ξ</c>) accepted by <see cref="FromSeed"/>, in bytes.</summary>
    public const int SeedLength = 32;

    /// <summary>The longest FIPS 204 context string, in bytes.</summary>
    public const int MaxContextLength = 255;

    private static readonly byte[] SpkiPrefix = Convert.FromHexString("30820a32300b060960864801650304031303820a2100");

    private readonly SecureRandom _random = new();
    private readonly byte[] _publicKey;
    private MLDsaPrivateKeyParameters? _private;

    private TestSigningKey(MLDsaPrivateKeyParameters privateKey)
    {
        _private = privateKey;
        _publicKey = [.. SpkiPrefix, .. privateKey.GetPublicKeyEncoded()];
    }

    /// <summary>The SubjectPublicKeyInfo DER of the public key: exactly <see cref="MlDsa87.SpkiLength"/> bytes. Each call returns a fresh copy.</summary>
    public byte[] PublicKeySpki => (byte[])_publicKey.Clone();

    /// <summary>
    /// The public key as standard base64 of <see cref="PublicKeySpki"/>, the form the server publishes
    /// and <see cref="SigningKeySet.FromPublicKeys(string[])"/> accepts.
    /// </summary>
    public string PublicKeyBase64 => Convert.ToBase64String(_publicKey);

    /// <summary>The key's <c>kid</c>: the first eight bytes of SHA-384 over <see cref="PublicKeySpki"/>, lower-case hex (see <see cref="MlDsa87.KeyId(ReadOnlySpan{byte})"/>).</summary>
    public string KeyId => MlDsa87.KeyId(_publicKey);

    /// <summary>Generates a fresh random key. Every call returns an unrelated key.</summary>
    /// <returns>A new key; dispose it when the test is done.</returns>
    public static TestSigningKey Generate()
    {
        var seed = RandomNumberGenerator.GetBytes(SeedLength);
        try
        {
            return FromSeedBytes(seed);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
    }

    /// <summary>
    /// Derives a key deterministically from a 32-byte FIPS 204 seed, so a fixture file committed to
    /// a test project keeps verifying against the same public key from run to run.
    /// </summary>
    /// <remarks>Signatures stay randomised (hedged), as the server's are: pin the public key and the
    /// verification outcome in tests, never the signature bytes.</remarks>
    /// <param name="seed">Exactly <see cref="SeedLength"/> bytes. Anyone who reads the seed owns the key.</param>
    /// <returns>The key for <paramref name="seed"/>; dispose it when the test is done.</returns>
    /// <exception cref="ArgumentException"><paramref name="seed"/> is not <see cref="SeedLength"/> bytes long.</exception>
    public static TestSigningKey FromSeed(ReadOnlySpan<byte> seed)
    {
        if (seed.Length != SeedLength)
        {
            throw new ArgumentException($"An ML-DSA-87 seed is exactly {SeedLength} bytes; got {seed.Length}.", nameof(seed));
        }

        var copy = seed.ToArray();
        try
        {
            return FromSeedBytes(copy);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(copy);
        }
    }

    /// <summary>
    /// A key set that trusts the public key of <paramref name="current"/> as the live key and the
    /// public keys of <paramref name="retired"/> as retired ones, the way a vendor's published key
    /// set looks after a rotation. Files and proofs signed by any of them verify; a signed
    /// validation response verifies only for the live key.
    /// </summary>
    /// <param name="current">The key that is currently signing.</param>
    /// <param name="retired">Keys kept for verification only.</param>
    /// <returns>A set for <see cref="LicenseFile"/>, <see cref="MachineFile"/>, <see cref="ProofV3Verifier"/> and <see cref="ResponseSigningOptions"/>.</returns>
    public static SigningKeySet CreateKeySet(TestSigningKey current, params TestSigningKey[] retired)
    {
        ArgumentNullException.ThrowIfNull(current);
        ArgumentNullException.ThrowIfNull(retired);

        var keys = new List<SigningKey>(1 + retired.Length) { current.ToSigningKey() };
        foreach (var key in retired)
        {
            ArgumentNullException.ThrowIfNull(key);
            keys.Add(key.ToSigningKey(retired: true));
        }

        return new SigningKeySet(keys);
    }

    /// <summary>This key's public half as a <see cref="SigningKey"/>, live or retired.</summary>
    /// <param name="retired"><see langword="true"/> to describe it as a retired key (status <c>retired</c>, with a retirement time), which verifies files and proofs but never a signed response.</param>
    /// <returns>The key record, with a <see cref="SigningKey.KeyId"/> equal to <see cref="KeyId"/>.</returns>
    public SigningKey ToSigningKey(bool retired = false) => new()
    {
        KeyId = KeyId,
        Algorithm = SigningKey.MlDsa87Algorithm,
        PublicKey = PublicKeyBase64,
        Status = retired ? SigningKey.RetiredStatus : SigningKey.ActiveStatus,
        Retired = retired ? DateTimeOffset.UtcNow : null,
    };

    /// <summary>Signs <paramref name="message"/> with pure ML-DSA-87 under the FIPS 204 context string of <paramref name="context"/>.</summary>
    /// <param name="message">The bytes to sign.</param>
    /// <param name="context">The format the signature is for; its context string is the one the SDK verifies with.</param>
    /// <returns>The raw 4627-byte signature.</returns>
    /// <exception cref="ObjectDisposedException">The key has been disposed.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="context"/> is not a defined member.</exception>
    public byte[] Sign(ReadOnlySpan<byte> message, SigningContext context) =>
        SignWithRawContext(message, Encoding.ASCII.GetBytes(MlDsa87.ContextString(context)));

    /// <summary>
    /// Signs <paramref name="message"/> under an arbitrary context string, the empty one included.
    /// <b>For negative tests only</b>: it is how a test proves its verifier refuses a signature made
    /// under another format's context, or none. Use <see cref="Sign"/> for everything else.
    /// </summary>
    /// <param name="message">The bytes to sign.</param>
    /// <param name="context">The raw context bytes, at most <see cref="MaxContextLength"/>.</param>
    /// <returns>The raw 4627-byte signature.</returns>
    /// <exception cref="ObjectDisposedException">The key has been disposed.</exception>
    /// <exception cref="ArgumentException"><paramref name="context"/> is longer than <see cref="MaxContextLength"/> bytes.</exception>
    public byte[] SignWithRawContext(ReadOnlySpan<byte> message, ReadOnlySpan<byte> context)
    {
        var privateKey = _private ?? throw new ObjectDisposedException(nameof(TestSigningKey));
        if (context.Length > MaxContextLength)
        {
            throw new ArgumentException($"A FIPS 204 context string is at most {MaxContextLength} bytes; got {context.Length}.", nameof(context));
        }

        var signer = new MLDsaSigner(MLDsaParameters.ml_dsa_87, deterministic: false);
        signer.Init(true, new ParametersWithContext(new ParametersWithRandom(privateKey, _random), context.ToArray()));
        signer.BlockUpdate(message.ToArray(), 0, message.Length);
        return signer.GenerateSignature();
    }

    /// <summary>
    /// Releases the private key. After this, signing throws <see cref="ObjectDisposedException"/>; the
    /// public key members keep working.
    /// </summary>
    /// <remarks>BouncyCastle exposes no way to wipe its own copy of a key, so this drops the
    /// reference for the garbage collector rather than guaranteeing zeroed memory. That is
    /// acceptable for a throwaway test key and is one more reason never to use a real one.</remarks>
    public void Dispose() => _private = null;

    private static TestSigningKey FromSeedBytes(byte[] seed) =>
        new(MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_87, seed));
}

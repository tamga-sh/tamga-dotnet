using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;
using Tamga.Sdk.Crypto;

namespace Tamga.Sdk.Tests.Support;

/// <summary>
/// A throwaway ML-DSA-87 key that signs the way the server does (FIPS 204 pure, hedged, with the
/// format's context string). Self-generated, so tests built on it prove SDK behaviour against the
/// contract; the shared vectors under Fixtures/MlDsa stay the authority for the wire format.
/// </summary>
internal sealed class MlDsaKey : IDisposable
{
    private static readonly byte[] SpkiPrefix = Convert.FromHexString("30820a32300b060960864801650304031303820a2100");
    private static readonly SecureRandom Random = new();

    private readonly MLDsaPrivateKeyParameters _private;

    public MlDsaKey()
    {
        var generator = new MLDsaKeyPairGenerator();
        generator.Init(new MLDsaKeyGenerationParameters(Random, MLDsaParameters.ml_dsa_87));
        var pair = generator.GenerateKeyPair();
        _private = (MLDsaPrivateKeyParameters)pair.Private;
        Spki = [.. SpkiPrefix, .. ((MLDsaPublicKeyParameters)pair.Public).GetEncoded()];
    }

    /// <summary>The 2614-byte SubjectPublicKeyInfo DER.</summary>
    public byte[] Spki { get; }

    public string SpkiB64 => Convert.ToBase64String(Spki);

    public string Kid => MlDsa87.KeyId(SpkiB64);

    /// <summary>Signs under the given format's context string.</summary>
    public byte[] Sign(SigningContext context, ReadOnlySpan<byte> message) =>
        SignWithContext(System.Text.Encoding.ASCII.GetBytes(MlDsa87.ContextString(context)), message);

    /// <summary>Signs under an arbitrary context (empty included), for wrong-context cases.</summary>
    public byte[] SignWithContext(byte[] context, ReadOnlySpan<byte> message)
    {
        var signer = new MLDsaSigner(MLDsaParameters.ml_dsa_87, deterministic: false);
        signer.Init(true, new ParametersWithContext(new ParametersWithRandom(_private, Random), context));
        signer.BlockUpdate(message.ToArray(), 0, message.Length);
        return signer.GenerateSignature();
    }

    public void Dispose()
    {
        // BouncyCastle key parameters hold no unmanaged state; IDisposable keeps the `using` call sites.
    }
}

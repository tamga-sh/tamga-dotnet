using System.Text;
using System.Text.Json.Nodes;
using Tamga.Sdk.Crypto;
using Tamga.Sdk.Tests.Support;
using Xunit;

namespace Tamga.Sdk.Tests.Crypto;

/// <summary>
/// The ML-DSA-87 primitive: the server-issued vector first (so the SDK cannot pass by agreeing with
/// itself), then every way a signature, a key, a context or a message can be wrong. All of those must
/// answer <see langword="false"/> — never throw, never verify.
/// </summary>
public class MlDsa87Tests
{
    private static readonly byte[] SpkiPrefix = Convert.FromHexString("30820a32300b060960864801650304031303820a2100");

    /// <summary>The <c>enc</c> string and signature of a vector certificate, straight from the server.</summary>
    private static (byte[] Message, byte[] Signature) ServerSigned(string pem)
    {
        var lines = pem.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(l => !l.StartsWith("-----", StringComparison.Ordinal));
        var certificate = JsonNode.Parse(Convert.FromBase64String(string.Concat(lines)))!;
        return (
            Encoding.UTF8.GetBytes(certificate["enc"]!.GetValue<string>()),
            Convert.FromBase64String(certificate["sig"]!.GetValue<string>()));
    }

    private static (byte[] Message, byte[] Signature) LicenceVector() =>
        ServerSigned(MlDsaVectors.Certificate(MlDsaVectors.Main["licence_file"]!["plain"]!));

    // ── Positive ─────────────────────────────────────────────────────────────

    [Fact]
    public void AServerIssuedSignature_Verifies_UnderItsOwnContext()
    {
        var (message, signature) = LicenceVector();

        Assert.Equal(MlDsa87.SignatureLength, signature.Length);
        Assert.True(MlDsa87.Verify(MlDsaVectors.PublicKey, SigningContext.LicenseFile, message, signature));
    }

    [Fact]
    public void TheServerMachineFileSignature_Verifies_UnderTheMachineContext()
    {
        var (message, signature) = ServerSigned(MlDsaVectors.Certificate(MlDsaVectors.Main["machine_file"]!));

        Assert.True(MlDsa87.Verify(MlDsaVectors.PublicKey, SigningContext.MachineFile, message, signature));
    }

    [Theory]
    [InlineData(SigningContext.LicenseFile)]
    [InlineData(SigningContext.MachineFile)]
    [InlineData(SigningContext.OfflineProof)]
    [InlineData(SigningContext.ValidationResponse)]
    [InlineData(SigningContext.OfflineBundle)]
    public void ALocallyMadeSignature_Verifies_OnlyUnderTheContextItWasMadeFor(SigningContext context)
    {
        using var key = new MlDsaKey();
        var message = "hello"u8.ToArray();
        var signature = key.Sign(context, message);

        foreach (var other in Enum.GetValues<SigningContext>())
        {
            Assert.Equal(other == context, MlDsa87.Verify(key.Spki, other, message, signature));
        }
    }

    [Fact]
    public void TheContextStrings_AreTheContractsExactAsciiValues()
    {
        var contexts = MlDsaVectors.Main["contexts"]!;

        Assert.Equal(contexts["license_file"]!.GetValue<string>(), MlDsa87.ContextString(SigningContext.LicenseFile));
        Assert.Equal(contexts["machine_file"]!.GetValue<string>(), MlDsa87.ContextString(SigningContext.MachineFile));
        Assert.Equal(contexts["offline_proof"]!.GetValue<string>(), MlDsa87.ContextString(SigningContext.OfflineProof));
        Assert.Equal(contexts["validation_response"]!.GetValue<string>(), MlDsa87.ContextString(SigningContext.ValidationResponse));
        Assert.Equal("tamga/offline-bundle/v1", MlDsa87.ContextString(SigningContext.OfflineBundle));
        Assert.Equal("tamga/offline-bundle/v1", MlDsa87.OfflineBundleContext);
        Assert.Throws<ArgumentOutOfRangeException>(() => MlDsa87.ContextString((SigningContext)99));
    }

    [Fact]
    public void TheVectorKey_IsAnExact2614ByteSpki()
    {
        Assert.Equal(MlDsa87.SpkiLength, MlDsaVectors.PublicKey.Length);
        Assert.True(MlDsa87.HasSpkiShape(MlDsaVectors.PublicKey));
    }

    // ── Context ──────────────────────────────────────────────────────────────

    [Fact]
    public void AServerSignature_DoesNotVerify_UnderAnotherContext()
    {
        var (message, signature) = LicenceVector();

        Assert.False(MlDsa87.Verify(MlDsaVectors.PublicKey, SigningContext.MachineFile, message, signature));
        Assert.False(MlDsa87.Verify(MlDsaVectors.PublicKey, SigningContext.OfflineProof, message, signature));
        Assert.False(MlDsa87.Verify(MlDsaVectors.PublicKey, SigningContext.ValidationResponse, message, signature));
    }

    /// <summary>
    /// The context is fed to FIPS 204 as <c>0x00 ‖ len ‖ ctx ‖ M</c> by the library. Prepending the
    /// context to the message and signing with an empty context is a different signature, and must
    /// not verify.
    /// </summary>
    [Fact]
    public void ASignatureOverContextPrependedToTheMessage_WithAnEmptyContext_DoesNotVerify()
    {
        using var key = new MlDsaKey();
        var message = "hello"u8.ToArray();
        var emulated = key.SignWithContext([], [.. Encoding.ASCII.GetBytes(MlDsa87.LicenseFileContext), .. message]);
        var empty = key.SignWithContext([], message);

        Assert.False(MlDsa87.Verify(key.Spki, SigningContext.LicenseFile, message, emulated));
        Assert.False(MlDsa87.Verify(key.Spki, SigningContext.LicenseFile, message, empty));
    }

    // ── Message and signature ────────────────────────────────────────────────

    [Fact]
    public void ATamperedMessage_DoesNotVerify()
    {
        var (message, signature) = LicenceVector();
        message[^1] ^= 0x01;

        Assert.False(MlDsa87.Verify(MlDsaVectors.PublicKey, SigningContext.LicenseFile, message, signature));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(2000)]
    [InlineData(4626)]
    public void ATamperedSignature_DoesNotVerify(int index)
    {
        var (message, signature) = LicenceVector();
        signature[index] ^= 0x01;

        Assert.False(MlDsa87.Verify(MlDsaVectors.PublicKey, SigningContext.LicenseFile, message, signature));
    }

    [Fact]
    public void AnotherMlDsaKey_DoesNotVerify()
    {
        var (message, signature) = LicenceVector();

        Assert.False(MlDsa87.Verify(Convert.FromBase64String(MlDsaVectors.OtherPublicKeyB64), SigningContext.LicenseFile, message, signature));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(64)]
    [InlineData(96)]
    [InlineData(4626)]
    [InlineData(4628)]
    public void ASignatureThatIsNotExactly4627Bytes_DoesNotVerify(int length)
    {
        var (message, _) = LicenceVector();

        Assert.False(MlDsa87.Verify(MlDsaVectors.PublicKey, SigningContext.LicenseFile, message, new byte[length]));
    }

    [Fact]
    public void ASignatureWithATrailingByte_DoesNotVerify()
    {
        var (message, signature) = LicenceVector();

        Assert.False(MlDsa87.Verify(MlDsaVectors.PublicKey, SigningContext.LicenseFile, message, [.. signature, 0x00]));
    }

    [Fact]
    public void AnAllZeroSignature_DoesNotVerify_WithoutThrowing()
    {
        var (message, _) = LicenceVector();

        Assert.False(MlDsa87.Verify(MlDsaVectors.PublicKey, SigningContext.LicenseFile, message, new byte[MlDsa87.SignatureLength]));
    }

    // ── Key encoding ─────────────────────────────────────────────────────────

    [Theory]
    [InlineData(0)]
    [InlineData(120)]
    [InlineData(2592)]
    [InlineData(2613)]
    [InlineData(2615)]
    public void APublicKeyOfTheWrongLength_IsRefused(int length)
    {
        var (message, signature) = LicenceVector();
        var key = new byte[length];
        MlDsaVectors.PublicKey.AsSpan(0, Math.Min(length, MlDsa87.SpkiLength)).CopyTo(key);

        Assert.False(MlDsa87.HasSpkiShape(key));
        Assert.False(MlDsa87.Verify(key, SigningContext.LicenseFile, message, signature));
    }

    [Fact]
    public void ARawKey_WithoutTheSpkiWrapper_IsRefused()
    {
        var (message, signature) = LicenceVector();
        var raw = MlDsaVectors.PublicKey[SpkiPrefix.Length..];

        Assert.Equal(MlDsa87.PublicKeyLength, raw.Length);
        Assert.False(MlDsa87.Verify(raw, SigningContext.LicenseFile, message, signature));
    }

    [Theory]
    [InlineData(4)]   // inside the outer SEQUENCE header
    [InlineData(19)]  // the last OID byte: ML-DSA-87 (…03 13) becomes another parameter set
    [InlineData(21)]  // the BIT STRING's unused-bits byte
    public void AnSpkiWithAnyPrefixByteChanged_IsRefused(int index)
    {
        var (message, signature) = LicenceVector();
        var key = MlDsaVectors.PublicKey;
        key[index] ^= 0x01;

        Assert.False(MlDsa87.HasSpkiShape(key));
        Assert.False(MlDsa87.Verify(key, SigningContext.LicenseFile, message, signature));
    }

    [Fact]
    public void AnAllZeroKey_IsRefused_WithoutThrowing()
    {
        var (message, signature) = LicenceVector();
        byte[] key = [.. SpkiPrefix, .. new byte[MlDsa87.PublicKeyLength]];

        Assert.True(MlDsa87.HasSpkiShape(key));
        Assert.False(MlDsa87.Verify(key, SigningContext.LicenseFile, message, signature));
    }
}

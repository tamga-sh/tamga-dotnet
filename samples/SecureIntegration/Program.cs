// SecureIntegration — the README's "Secure integration checklist", end to end.
//
// Run: dotnet run --project samples/SecureIntegration -- <account-id> <base-url> <product-id> \
//        <license-key> <license-id> <machine-fingerprint> [<license.lic> <machine.machine>]
using Tamga.Sdk;
using Tamga.Sdk.Checkout;
using Tamga.Sdk.Models;

if (args.Length < 6)
{
    Console.Error.WriteLine("Usage: SecureIntegration <account-id> <base-url> <product-id> <license-key> <license-id> <fingerprint> [<license.lic> <machine.machine>]");
    return 1;
}

var (accountId, baseUrl, productId, licenseKey, licenseId, fingerprint) =
    (args[0], args[1], Guid.Parse(args[2]), args[3], Guid.Parse(args[4]), args[5]);

// 1. TRUST ANCHOR. Verify only against public keys compiled into this build. Do NOT fetch them
//    with GetSigningKeySetAsync at runtime and do NOT merge fetched keys into this set: a rogue
//    host, a TLS-intercepting proxy or an edited config could then inject its own key and sign any
//    license. To rotate, ship the new public key in a release BEFORE rotating, and keep retired
//    keys in the set. (The key below is the shared test vector's — replace it with your account's.)
SigningKeySet keys = SigningKeySet.FromPublicKeys("ebVWLo/mVPlAeLES6KmLp5AfhTrmlb7X4OORC60ElmQ=");

// 3. A PRODUCT-PINNED CLIENT. One account serves every product, and one account has one signing key
//    set, so a valid key (or file) for product A is "valid" in product B unless the app asks.
//    4. SIGNED RESPONSES, required: a forged "valid" answer from a proxy or rogue host is refused.
using var client = new TamgaClient(new TamgaClientOptions
{
    AccountId = accountId,
    BaseUrl = baseUrl,
    Auth = new AuthTransport.License(licenseKey),
    ProductId = productId,
    ResponseSigning = new ResponseSigningOptions(keys, Require: true),
});

try
{
    var validation = await client.ValidateByKeyAsync(licenseKey);
    if (!validation.Valid)
    {
        Console.Error.WriteLine($"Not valid: {validation.Code} — {validation.Detail}");
        return 1;
    }

    // 5. Gate features on the SIGNED entitlements of a verified file (below), never on the
    //    unsigned `included` list of an online response.
    // 6. Offline proof v2 with a verifier nonce in the dataset and a max age.
    var nonce = Guid.NewGuid().ToString("N");
    var machine = await client.ActivateMachineAsync(
        new CreateMachineRequest { Fingerprint = fingerprint, LicenseId = licenseId },
        new Scope { Product = productId });
    var proof = await client.GenerateOfflineProofAsync(machine.Machine.Id, new System.Text.Json.Nodes.JsonObject { ["nonce"] = nonce });
    if (proof.ProofV2 is not null)
    {
        var verified = proof.VerifyV2(
            keys,
            new ProofV2Expectations
            {
                AccountId = Guid.Parse(accountId),
                MachineId = machine.Machine.Id,
                Fingerprint = fingerprint,
                LicenseId = licenseId,
                ProductId = productId,
                Dataset = new System.Text.Json.Nodes.JsonObject { ["nonce"] = nonce },
            },
            ProofMaxAge.Of(TimeSpan.FromDays(1)));
        Console.WriteLine($"Proof v2 verified, issued at {verified.IssuedAt}.");
    }
}
catch (ResponseSignatureInvalidException ex)
{
    Console.Error.WriteLine($"Discard this answer — {ex.Message}");
    return 1;
}
catch (ActivationRejectedException ex)
{
    Console.Error.WriteLine($"Activation rejected ({ex.Code}); rollback failure: {ex.RollbackException?.Message ?? "none"}");
    return 1;
}
catch (TamgaApiException ex)
{
    Console.Error.WriteLine($"API error ({ex.Error.Code}): {ex.Error.Detail}");
    return 1;
}

if (args.Length >= 8)
{
    // 2. Offline: verify the .lic and .machine TOGETHER, requiring this product, encryption and a
    //    signed expiry, with a clock you trust (pass a TimeProvider fed by a server timestamp).
    try
    {
        var pair = OfflineFiles.VerifyLicenseAndMachine(
            File.ReadAllText(args[6]),
            File.ReadAllText(args[7]),
            licenseKey,
            fingerprint,
            keys,
            new LicenseVerifyOptions
            {
                ExpectedProductId = productId,
                RequireEncrypted = true,
                RequireExpiry = true,
                RequiredEntitlements = ["pro"],
            });
        Console.WriteLine($"Offline license {pair.License.License.Id} verified for machine {pair.Machine.Machine.Id}.");
    }
    catch (OfflineVerificationException ex)
    {
        Console.Error.WriteLine($"Offline check failed ({ex.Code}): {ex.Message}");
        return 1;
    }
    catch (LicenseExpiredException ex) when (ex.License is not null)
    {
        // The signature verified: an app with a grace period may keep reading ex.License's limits.
        Console.Error.WriteLine($"License expired; signed limits remain readable (machines: {ex.License.MaxMachines}).");
        return 1;
    }
}

return 0;

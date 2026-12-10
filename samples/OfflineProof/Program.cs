// OfflineProof — generate an air-gapped offline proof with a custom dataset, then verify it
// entirely client-side (no network round-trip needed for the verify step).
//
// Run: dotnet run --project samples/OfflineProof -- <account-id> <base-url> <license-key> <machine-id> <fingerprint> <account-ml-dsa-87-public-key-spki-base64> <license-id> <product-id>
using System.Text.Json.Nodes;
using Tamga.Sdk;
using Tamga.Sdk.Checkout;

if (args.Length < 8)
{
    Console.Error.WriteLine("Usage: OfflineProof <account-id> <base-url> <license-key> <machine-id> <fingerprint> <ml-dsa-87-public-key-spki-base64> <license-id> <product-id>");
    return 1;
}

var (accountId, baseUrl, licenseKey, machineIdArg, fingerprint, publicKeyBase64) = (args[0], args[1], args[2], args[3], args[4], args[5]);

// Pin the licence and product the application expects, so a genuine proof for another licence or
// another product of the same account is refused rather than accepted.
if (!Guid.TryParse(args[6], out var licenseId) || !Guid.TryParse(args[7], out var productId))
{
    Console.Error.WriteLine("license-id and product-id must be UUIDs.");
    return 1;
}

if (!Guid.TryParse(machineIdArg, out var machineId))
{
    Console.Error.WriteLine($"Invalid machine id: {machineIdArg}");
    return 1;
}

if (!Guid.TryParse(accountId, out var accountGuid))
{
    Console.Error.WriteLine("account-id must be a UUID for offline proof verification (the account's own GUID, not a code).");
    return 1;
}

using var client = new TamgaClient(new TamgaClientOptions
{
    AccountId = accountId,
    BaseUrl = baseUrl,
    // PREREQUISITE: license-key auth only works if the license's POLICY has
    // authentication_strategy set to LICENSE or MIXED. That column defaults to 'TOKEN', which
    // rejects license keys, so a freshly created policy answers 401 LICENSE_NOT_ALLOWED here — a
    // configuration problem, not a bad key. Fix the policy; retrying will not help.
    Auth = new AuthTransport.License(licenseKey),
});

// Any JSON object — the server signs it verbatim inside the proof's payload. Defaults to {} if
// omitted entirely.
var dataset = new JsonObject { ["build"] = "1.4.2", ["seat_count"] = 3 };

try
{
    var proof = await client.GenerateOfflineProofAsync(machineId, dataset);

    // The trust anchor: the account's ML-DSA-87 public key, embedded in your application.
    // Never fetch it at verification time from the same channel the proof arrived on.
    var keys = SigningKeySet.FromPublicKeys(publicKeyBase64);

    // Verification checks the ML-DSA-87 signature first, then the expectations below (account,
    // machine, fingerprint, licence, product, dataset) and the proof's age. Any failure throws.
    var verified = proof.Verify(
        keys,
        new ProofV3Expectations
        {
            AccountId = accountGuid,
            MachineId = machineId,
            Fingerprint = fingerprint,
            LicenseId = licenseId,
            ProductId = productId,
            Dataset = dataset,
        },
        ProofMaxAge.Of(TimeSpan.FromDays(1)));

    Console.WriteLine($"Offline proof for machine {machineId} verified successfully (issued at {verified.IssuedAt}).");
    return 0;
}
catch (TamgaApiException ex)
{
    Console.Error.WriteLine($"API error ({ex.Error.Code}): {ex.Error.Detail}");
    return 1;
}
catch (SignatureVerificationException ex)
{
    Console.Error.WriteLine($"Offline proof FAILED verification — do not trust this machine's liveness claim: {ex.Message}");
    return 1;
}
catch (OfflineVerificationException ex)
{
    Console.Error.WriteLine($"Offline proof rejected ({ex.GetType().Name}): {ex.Message}");
    return 1;
}

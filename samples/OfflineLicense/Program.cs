// OfflineLicense — check out a .lic file, verify + decrypt it entirely client-side, and print
// the embedded license.
//
// Run: dotnet run --project samples/OfflineLicense -- <account-id> <base-url> <license-key> <license-id> <account-ml-dsa-87-public-key-spki-base64> [--encrypt]
using Tamga.Sdk;

if (args.Length < 4)
{
    Console.Error.WriteLine("Usage: OfflineLicense <account-id> <base-url> <license-key> <license-id> <public-key-base64> [--encrypt]");
    return 1;
}

var (accountId, baseUrl, licenseKey, licenseIdArg, publicKeyBase64) = (args[0], args[1], args[2], args[3], args.Length > 4 ? args[4] : "");
var encrypt = args.Contains("--encrypt");

if (!Guid.TryParse(licenseIdArg, out var licenseId))
{
    Console.Error.WriteLine($"Invalid license id: {licenseIdArg}");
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

try
{
    // The ttl/expiry returned alongside the certificate are unsigned envelope metadata. The
    // expiry that binds is the `exp` claim inside the signed payload, which VerifyAndDecrypt
    // below enforces for you (60s clock-skew tolerance) by throwing LicenseFileExpiredException.
    var licenseFile = await client.CheckOutLicenseAsync(licenseId, encrypt: encrypt, ttl: 3600);

    // The account's ML-DSA-87 public key (mlDsa87PublicKey, or `publicKey` from GET …/signing-keys):
    // base64 of the 2614-byte SubjectPublicKeyInfo DER, embedded in your application.
    var publicKey = Convert.FromBase64String(publicKeyBase64);

    // VerifyAndDecrypt fails closed (throws SignatureVerificationException) on any tampering or
    // a wrong key — see Checkout/LicenseFile.cs's remarks for the base64-string-vs-decoded-bytes
    // detail this verification depends on getting right.
    var license = licenseFile.VerifyAndDecrypt(publicKey, licenseKey);

    Console.WriteLine($"Verified offline license file for license {license.Id}.");
    Console.WriteLine($"  Key: {license.Key}");
    Console.WriteLine($"  Suspended: {license.Suspended}");
    Console.WriteLine($"  Max machines: {license.MaxMachines?.ToString() ?? "unlimited"}");
    return 0;
}
catch (TamgaApiException ex)
{
    Console.Error.WriteLine($"API error ({ex.Error.Code}): {ex.Error.Detail}");
    return 1;
}
catch (SignatureVerificationException ex)
{
    Console.Error.WriteLine($"License file failed verification — treat as untrusted: {ex.Message}");
    return 1;
}
catch (LicenseFileExpiredException ex)
{
    // An authentic file that has simply run out — distinct from a forgery on purpose, so this
    // prompts a renewal/re-checkout rather than a tampering warning.
    Console.Error.WriteLine($"License file expired at unix {ex.ExpiresAt} — check out a fresh one.");
    return 1;
}

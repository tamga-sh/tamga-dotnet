// Offline activation round trip (memory and file state) with the SDK's own test signer. Prints "ok" and exits 0 when every step behaved; any other
// outcome prints what went wrong on stderr and exits 1.
using Tamga.Sdk;
using Tamga.Sdk.Offline;
using Tamga.Sdk.Testing;

using var key = TestSigningKey.FromSeed(new byte[32].Select((_, i) => (byte)(i + 1)).ToArray());
var directory = Path.Combine(Path.GetTempPath(), "tamga-aot-offline-" + Guid.NewGuid().ToString("N"));

try
{
    RoundTrip(new MemoryOfflineStateBackend());

    // The file backend as well: atomic writes, the lock file, the entry-type checks and the sealed record all run for real.
    RoundTrip(new FileOfflineStateBackend(directory));

    Console.WriteLine("ok");
    return 0;
}
catch (Exception ex)
{
    Console.Error.WriteLine($"offline AOT check failed: {ex.GetType().Name}: {ex.Message}");
    return 1;
}
finally
{
    if (Directory.Exists(directory))
    {
        Directory.Delete(directory, recursive: true);
    }
}

void RoundTrip(IOfflineStateBackend state)
{
    var activator = new OfflineActivator(new OfflineConfig
    {
        AccountId = TestDefaults.AccountId,
        ProductId = TestDefaults.ProductId,
        LicenseKey = TestDefaults.LicenseKey,
        Fingerprint = TestDefaults.Fingerprint,
        TrustedKeys = TestSigningKey.CreateKeySet(key),
        State = state,
        PageBaseUrl = "https://console.example.test",
    });

    var request = activator.CreateRequest(OfflineRequestKind.Activate, new OfflineMachineInfo { Hostname = "aot-check" });
    var bundle = TestOfflineBundles.Bundle(key, request.Text, new TestOfflineBundleOptions { IssuedAt = DateTimeOffset.UtcNow });

    var imported = activator.ImportBundle(bundle);
    var verified = activator.VerifyInstalled();
    if (imported.Bundle.Jti != verified.Bundle.Jti || activator.Status().State != OfflineStatusState.Installed)
    {
        throw new InvalidOperationException("the installed bundle does not verify as the imported one");
    }

    var receipt = activator.CreateDeactivationReceipt();
    if (activator.PendingReceipts().Count != 1 || !receipt.Text.StartsWith("tor1.", StringComparison.Ordinal))
    {
        throw new InvalidOperationException("the deactivation receipt is missing");
    }
}

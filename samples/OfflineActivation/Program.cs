// OfflineActivation — activate a licence on a machine that never reaches the network (module 21).
//
// The machine makes a request file, a person carries it to the Tamga activation page on a connected device, the page returns a
// bundle file, and the machine imports it. Every later start calls VerifyInstalled, which needs no network either.
//
// Run: dotnet run --project samples/OfflineActivation -- <account-id> <product-id> <ml-dsa-87-public-key-spki-base64> <command> [file]
//   commands: status | request | import <bundle-file> | verify | renew | deactivate | receipts | clear <jti>
//
// The licence key is read from the TAMGA_LICENSE_KEY environment variable, or from standard input when that is unset. It is
// never a command-line flag, because a flag shows up in the process list.
using Tamga.Sdk;
using Tamga.Sdk.Checkout;
using Tamga.Sdk.Offline;

if (args.Length < 4 || !Guid.TryParse(args[0], out var accountId) || !Guid.TryParse(args[1], out var productId))
{
    Console.Error.WriteLine("Usage: OfflineActivation <account-id> <product-id> <ml-dsa-87-public-key-spki-base64> <command> [file]");
    return 2;
}

var licenseKey = Environment.GetEnvironmentVariable("TAMGA_LICENSE_KEY");
if (string.IsNullOrWhiteSpace(licenseKey))
{
    Console.Error.Write("License key: ");
    licenseKey = Console.ReadLine();
}

if (string.IsNullOrWhiteSpace(licenseKey))
{
    Console.Error.WriteLine("No licence key given.");
    return 2;
}

var activator = new OfflineActivator(new OfflineConfig
{
    AccountId = accountId,
    ProductId = productId,
    LicenseKey = licenseKey.Trim(),

    // The trust anchor: the account's key, compiled into the application. Never fetch it from the channel the bundle came on.
    TrustedKeys = SigningKeySet.FromPublicKeys(args[2]),

    // The hardware fingerprint is derived from this machine; the licence key never leaves it.
    DetectedFingerprint = MachineFingerprint.Detect(accountId),

    // Where the "open this page" link of a request points (the console that serves /<account>/activate).
    PageBaseUrl = Environment.GetEnvironmentVariable("TAMGA_CONSOLE_URL"),
});

try
{
    switch (args[3])
    {
        case "status":
            return Show(activator);

        case "request":
            var request = activator.CreateRequest(OfflineRequestKind.Activate, new OfflineMachineInfo { Hostname = Environment.MachineName });
            return Carry(request);

        case "renew":
            return Carry(activator.CreateRequest(OfflineRequestKind.Renew));

        case "import" when args.Length > 4:
            var verified = activator.ImportBundle(File.ReadAllText(args[4]));
            Console.WriteLine($"Installed. Licence {verified.Bundle.LicenseId}, machine {verified.Bundle.MachineId}.");
            return 0;

        case "verify":
            // The call a real application makes at every start.
            var current = activator.VerifyInstalled();
            Console.WriteLine($"Licensed (bundle {current.Bundle.Jti}).");
            return 0;

        case "deactivate":
            return Carry(activator.CreateDeactivationReceipt());

        case "receipts":
            foreach (var receipt in activator.PendingReceipts())
            {
                Console.WriteLine($"Receipt for bundle {receipt.Jti}:");
                Carry(receipt.Request);
            }

            return 0;

        case "clear" when args.Length > 4:
            activator.ClearDeactivationReceipt(args[4]);
            return 0;

        default:
            Console.Error.WriteLine("Unknown command or missing file argument.");
            return 2;
    }
}
catch (StateTamperedException ex)
{
    // The saved state is damaged, or the licence key differs from the one it was made with: indistinguishable by design. An
    // activation request starts again from an empty record; anything else keeps reporting this.
    Console.Error.WriteLine($"{ex.Code}: {ex.Message}");
    Console.Error.WriteLine("Run the 'request' command to activate again.");
    return 3;
}
catch (OfflineVerificationException ex)
{
    Console.Error.WriteLine($"{ex.Code}: {ex.Message}");
    return 1;
}
catch (IOException ex)
{
    // The state lock stayed taken by another process (or the state could not be written): nothing was changed. Try again.
    Console.Error.WriteLine($"The offline state is busy or not writable: {ex.Message}");
    return 4;
}

static int Carry(OfflineRequest request)
{
    File.WriteAllBytes(request.FileName, request.FileBytes);
    Console.WriteLine($"Wrote {request.FileName}. Open the Tamga activation page on a connected device and upload it.");
    if (request.Url is not null)
    {
        Console.WriteLine(request.Url);
    }

    return 0;
}

static int Show(OfflineActivator activator)
{
    // Status never touches the network and reads the saved record once; call it first on a start to learn whether to ask for
    // a bundle or to verify.
    var status = activator.Status();
    Console.WriteLine($"{status.State}{(status.PendingKind is { } kind ? $" (waiting for a {kind} bundle)" : string.Empty)}{(status.ExpiresAt is { } at ? $", expires {at:u}" : string.Empty)}");
    if (status.ReceiptOutstanding)
    {
        Console.WriteLine("A deactivation receipt still has to reach the server: run 'receipts'.");
    }

    return 0;
}

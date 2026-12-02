// HardwareFingerprint — detect this machine's hardware fingerprint and print ONLY
// "<fingerprint hex> <source label>", so the output of the eight Tamga SDKs can be diffed.
//
// Run: dotnet run --project samples/HardwareFingerprint -- [<account-uuid>] [--allow-os-install-ids] [--sources a,b]
//
// <account-uuid> is the hash namespace; it defaults to the all-zero UUID so a conformance run needs
// no account. When no source is usable the program exits 1 and prints one "<source>: <reason>" line
// per tried source on stderr; a usage error exits 2.
using Tamga.Sdk;

const string DefaultNamespace = "00000000-0000-0000-0000-000000000000";

var accountText = DefaultNamespace;
var allowOsInstallIds = false;
List<HardwareFingerprintSource>? sources = null;

for (var i = 0; i < args.Length; i++)
{
    switch (args[i])
    {
        case "--allow-os-install-ids":
            allowOsInstallIds = true;
            break;
        case "--sources" when i + 1 < args.Length:
            sources = [];
            foreach (var label in args[++i].Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                if (!TryParseSource(label, out var source))
                {
                    return Usage($"unknown source '{label}'");
                }

                sources.Add(source);
            }

            break;
        default:
            if (args[i].StartsWith("--", StringComparison.Ordinal))
            {
                return Usage($"unknown option '{args[i]}'");
            }

            accountText = args[i];
            break;
    }
}

if (!Guid.TryParseExact(accountText, "D", out var accountId) || accountId.ToString("D") != accountText)
{
    return Usage("the account must be a UUID in lowercase hyphenated form");
}

try
{
    var fingerprint = MachineFingerprint.Detect(accountId, new HardwareFingerprintOptions
    {
        AllowOsInstallIds = allowOsInstallIds,
        Sources = sources,
    });
    Console.Out.WriteLine($"{fingerprint.Value} {fingerprint.SourceLabel}");
    return 0;
}
catch (NoUsableFingerprintSourceException ex)
{
    foreach (var tried in ex.Tried)
    {
        Console.Error.WriteLine(tried);
    }

    if (ex.Tried.Count == 0)
    {
        Console.Error.WriteLine("not-on-this-platform");
    }

    return 1;
}
catch (HardwareFingerprintException ex)
{
    // invalid-options (a bad --sources list); the namespace was checked above.
    return Usage($"{ex.Code}: {ex.Message}");
}

static int Usage(string problem)
{
    Console.Error.WriteLine(problem);
    Console.Error.WriteLine("usage: HardwareFingerprint [<account-uuid>] [--allow-os-install-ids] [--sources label,label]");
    return 2;
}

static bool TryParseSource(string label, out HardwareFingerprintSource source)
{
    foreach (var candidate in Enum.GetValues<HardwareFingerprintSource>())
    {
        if (HardwareFingerprintWire.Label(candidate) == label)
        {
            source = candidate;
            return true;
        }
    }

    source = default;
    return false;
}

using Tamga.Sdk;
using Tamga.Sdk.Models;

namespace Tamga.Sdk.CompileTests;

/// <summary>
/// Every way to call the activation methods that compiled against 2.3.1 must keep compiling, and every
/// way to call the hardware-fingerprint overloads must compile too. Nothing here is ever executed.
/// </summary>
/// <remarks>
/// ONE documented known difference is deliberately NOT here: the double-null shapes
/// <c>ActivateMachineAsync(null!, null)</c>, <c>(null!, null, false)</c> and
/// <c>ActivateMachineIdempotentAsync(null!, null)</c> compiled against 2.3.1 and are ambiguous (CS0121) now,
/// because <c>null</c> converts to both <c>HardwareFingerprint</c> and <c>CreateMachineRequest</c>. Cast the
/// request: <c>(CreateMachineRequest)null!</c>. The exact diagnostic is pinned by
/// <c>CallShapeDiagnosticsTests</c> in the main test project (it needs Roslyn, which this project avoids).
/// </remarks>
internal static class CallShapes
{
    /// <summary>The 2.3.1 shapes of ActivateMachineAsync, including every positional-null form.</summary>
    internal static async Task ActivateMachine(TamgaClient client, CreateMachineRequest request, Scope scope, CancellationToken ct)
    {
        _ = await client.ActivateMachineAsync(request);
        _ = await client.ActivateMachineAsync(request, false);
        _ = await client.ActivateMachineAsync(request, deleteOnOverLimit: false);
        _ = await client.ActivateMachineAsync(request, true, ct);
        _ = await client.ActivateMachineAsync(request, cancellationToken: ct);
        _ = await client.ActivateMachineAsync(request, null);
        _ = await client.ActivateMachineAsync(request, null, false);
        _ = await client.ActivateMachineAsync(request, null, false, ct);
        _ = await client.ActivateMachineAsync(request, null, deleteOnOverLimit: false);
        _ = await client.ActivateMachineAsync(request, scope: null);
        _ = await client.ActivateMachineAsync(request, scope: null, deleteOnOverLimit: false, cancellationToken: ct);
        _ = await client.ActivateMachineAsync(request, (Scope?)null);
        _ = await client.ActivateMachineAsync(request, scope);
        _ = await client.ActivateMachineAsync(request, scope, true, ct);
        _ = await client.ActivateMachineAsync(request, scope, deleteOnOverLimit: false);
        _ = await client.ActivateMachineAsync(request: request, scope: scope, deleteOnOverLimit: true, cancellationToken: ct);
    }

    /// <summary>The 2.3.1 shapes of ActivateMachineIdempotentAsync.</summary>
    internal static async Task ActivateMachineIdempotent(TamgaClient client, CreateMachineRequest request, Scope scope, CancellationToken ct)
    {
        _ = await client.ActivateMachineIdempotentAsync(request);
        _ = await client.ActivateMachineIdempotentAsync(request, false);
        _ = await client.ActivateMachineIdempotentAsync(request, deleteOnOverLimit: false);
        _ = await client.ActivateMachineIdempotentAsync(request, true, ct);
        _ = await client.ActivateMachineIdempotentAsync(request, null);
        _ = await client.ActivateMachineIdempotentAsync(request, null, false);
        _ = await client.ActivateMachineIdempotentAsync(request, null, false, ct);
        _ = await client.ActivateMachineIdempotentAsync(request, scope: null);
        _ = await client.ActivateMachineIdempotentAsync(request, scope: null, deleteOnOverLimit: false, cancellationToken: ct);
        _ = await client.ActivateMachineIdempotentAsync(request, (Scope?)null);
        _ = await client.ActivateMachineIdempotentAsync(request, scope);
        _ = await client.ActivateMachineIdempotentAsync(request, scope, true, ct);
    }

    /// <summary>The hardware-fingerprint overloads, in the shapes a caller can reasonably write.</summary>
    internal static async Task ActivateWithAHardwareFingerprint(
        TamgaClient client, HardwareFingerprint fingerprint, CreateMachineRequest request, Scope scope, CancellationToken ct)
    {
        _ = await client.ActivateMachineAsync(fingerprint, request);
        _ = await client.ActivateMachineAsync(fingerprint, request, false);
        _ = await client.ActivateMachineAsync(fingerprint, request, deleteOnOverLimit: false, cancellationToken: ct);
        _ = await client.ActivateMachineAsync(fingerprint, request, null);
        _ = await client.ActivateMachineAsync(fingerprint, request, null, false);
        _ = await client.ActivateMachineAsync(fingerprint, request, scope: null);
        _ = await client.ActivateMachineAsync(fingerprint, request, scope);
        _ = await client.ActivateMachineAsync(fingerprint, request, scope, true, ct);

        _ = await client.ActivateMachineIdempotentAsync(fingerprint, request);
        _ = await client.ActivateMachineIdempotentAsync(fingerprint, request, false);
        _ = await client.ActivateMachineIdempotentAsync(fingerprint, request, deleteOnOverLimit: false, cancellationToken: ct);
        _ = await client.ActivateMachineIdempotentAsync(fingerprint, request, null);
        _ = await client.ActivateMachineIdempotentAsync(fingerprint, request, scope: null);
        _ = await client.ActivateMachineIdempotentAsync(fingerprint, request, scope, true, ct);
    }

    /// <summary>The 2.4.0 shapes of ListMachinesAsync (the options overload added later must not capture any of them).</summary>
    internal static async Task ListMachines(TamgaClient client, Guid license, CancellationToken ct)
    {
        _ = await client.ListMachinesAsync();
        _ = await client.ListMachinesAsync(2);
        _ = await client.ListMachinesAsync(null);
        _ = await client.ListMachinesAsync(2, 50);
        _ = await client.ListMachinesAsync(null, null, "needle");
        _ = await client.ListMachinesAsync(null, null, null, license);
        _ = await client.ListMachinesAsync(null, null, null, null, ct);
        _ = await client.ListMachinesAsync(pageNumber: 1, pageSize: 10, search: null, licenseId: license, cancellationToken: ct);
        _ = await client.ListMachinesAsync(licenseId: license);
        _ = await client.ListMachinesAsync(cancellationToken: ct);
    }

    /// <summary>The options overload.</summary>
    internal static async Task ListMachinesWithOptions(TamgaClient client, CancellationToken ct)
    {
        _ = await client.ListMachinesAsync(new ListMachinesOptions());
        _ = await client.ListMachinesAsync(new ListMachinesOptions { FingerprintStrengths = [FingerprintStrength.Custom] }, ct);
    }

    /// <summary>The detection entry points.</summary>
    internal static void Detect(TamgaClient client, Guid account)
    {
        _ = client.DetectFingerprint();
        _ = client.DetectFingerprint(null);
        _ = client.DetectFingerprint(new HardwareFingerprintOptions { AllowOsInstallIds = true });
        _ = client.DetectFingerprint(account);
        _ = client.DetectFingerprint(account, null);
        _ = MachineFingerprint.Detect(account);
        _ = MachineFingerprint.Detect(account, null);
        _ = MachineFingerprint.Detect(account, new HardwareFingerprintOptions { Sources = [HardwareFingerprintSource.BootDiskSerial] });
    }
}

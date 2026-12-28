# Tamga.Sdk

[![CI](https://github.com/tamga-sh/tamga-dotnet/actions/workflows/ci.yml/badge.svg)](https://github.com/tamga-sh/tamga-dotnet/actions/workflows/ci.yml)
[![NuGet version](https://img.shields.io/nuget/v/Tamga.Sdk.svg)](https://www.nuget.org/packages/Tamga.Sdk)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Official .NET SDK for Tamga. Integrate license activation, offline
verification, and machine management into your .NET applications.

## Install

```bash
dotnet add package Tamga.Sdk
```

Targets `net8.0` and `net10.0`. .NET 8 left Microsoft support on 2026-11-10;
it stays a target so consumers are not forced to upgrade, and `net10.0` (LTS)
is added. Every signature Tamga produces is ML-DSA-87 (FIPS 204), which the
BCL offers only on `net10.0`, as an experimental API that is not supported on
macOS. The package therefore verifies ML-DSA-87 with its single non-BCL
dependency, `BouncyCastle.Cryptography` 2.7.0, on both targets
(`src/Tamga.Sdk/Crypto/MlDsa87.cs`). There is no `netstandard2.0` target, so
the package will not install into a .NET Framework project.

**Upgrading from 2.5 or earlier:** see [Upgrading to the ML-DSA-87
contract](#upgrading-to-the-ml-dsa-87-contract). This release needs a Tamga
server that signs with ML-DSA-87.

## Quickstart

```csharp
using Tamga.Sdk;
using Tamga.Sdk.Models;

using var client = new TamgaClient(new TamgaClientOptions
{
    AccountId = "your-account-id",
    BaseUrl = "https://api.tamga.sh",
    Auth = new AuthTransport.License("YOUR-LICENSE-KEY"),
});

ValidationResult result = await client.ValidateByKeyAsync("YOUR-LICENSE-KEY");

if (result.Code == ValidationCode.Valid)
{
    Console.WriteLine($"Valid. Machines: {result.License.MachinesCount}/{result.License.MaxMachines?.ToString() ?? "unlimited"}.");
}
else
{
    Console.WriteLine($"Not valid: {result.Code} — {result.Detail}");
}
```

Activating a machine against a license, then keeping it alive:

```csharp
using Tamga.Sdk;
using Tamga.Sdk.Models;

var (machine, validation) = await client.ActivateMachineAsync(new CreateMachineRequest
{
    Fingerprint = "a-stable-machine-fingerprint",
    LicenseId = licenseId,
    Hostname = Environment.MachineName,
});

if (!validation.Valid)
{
    // Over-limit activations are rolled back for you — and then THROWN, as
    // MachineOverLimitException (a TamgaLimitExceededException carrying the
    // ValidationResult and the deleted machine id), so you never hold a machine
    // whose row is gone. This branch is for the other invalid codes (Expired,
    // Suspended, …), where the machine is real. Pass deleteOnOverLimit: false
    // to keep the old tuple return instead.
    Console.WriteLine($"Activation rejected: {validation.Code}");
    return;
}

// Size the ping interval from the policy that actually governs the machine.
// The 600s figure DefaultInterval is derived from is only the server's
// fallback; a policy that sets heartbeat_duration to 120 needs a ~40s ping,
// and nothing detects that for you. One round trip at activation time.
TimeSpan interval = await client.GetHeartbeatIntervalAsync(licenseId);

await using var heartbeat = new HeartbeatScheduler(client, machine.Id, interval);
heartbeat.Pinged += m => Console.WriteLine($"heartbeat ok: {m.HeartbeatStatus}");
// No `heartbeat.Dead` handler on purpose: a ping response can never say DEAD
// (it writes last_heartbeat_at = NOW(), then reports on that), so such a
// handler is dead code. No heartbeat status stops the loop — only a 404 does.
heartbeat.Faulted += ex =>
{
    // A 404 from the ping is the one signal that the machine really is gone.
    if (ex is TamgaNotFoundException)
    {
        Console.WriteLine("machine deleted server-side — re-activate");
        return;
    }

    Console.WriteLine($"ping failed: {ex.Message}");
};
heartbeat.Start();
```

[`samples/`](samples/) holds seven runnable console programs covering
validation, offline license checkout and verification, machine activation
with heartbeats, offline proofs, entitlements, a product-pinned secure
integration (`samples/SecureIntegration`), and hardware fingerprint detection
(`samples/HardwareFingerprint`).

### Activation that can run twice

`ActivateMachineAsync` reports a repeat activation of the same fingerprint as
`FingerprintTakenException`, because that is what the server returns. If your
activation step can run more than once — a reinstall, a crash before the machine
id was persisted, a user clicking the button again — use the idempotent form,
which adopts the machine that already holds the fingerprint:

```csharp
MachineActivation activation = await client.ActivateMachineIdempotentAsync(
    new CreateMachineRequest
    {
        Fingerprint = "a-stable-machine-fingerprint",
        LicenseId = licenseId,
    });

if (activation.AlreadyActivated)
{
    Console.WriteLine($"already activated as {activation.Machine.Id}");
}
```

The result also says how the machine was found and what became of it:
`RolledBack` is `true` when this call created the machine, validation came back
over-limit and the row was deleted again — `Machine` is then a tombstone. Since
2.1.2 a same-license conflict is resolved by the id the server names in the
409's `meta.machineId` (one `GET /machines/{id}`, fingerprint re-checked);
without it the license-scoped search runs as before.

Two things it deliberately will not do. It never deletes an adopted machine, even
when validation comes back over-limit — that seat belongs to something this call
did not create. And it never adopts a machine from a *different* license. When
the server names the conflicting machine via `meta.machineId` (fast path), the
server's own contract ensures it is on the requested license, not verified
client-side. When no `meta.machineId` is present or that machine 404s or its
fingerprint doesn't match (fallback), the lookup is client-scoped to `LicenseId`
via `filter[license]` — so under a policy whose `MachineUniquenessStrategy` is
`UNIQUE_PER_POLICY` or `UNIQUE_PER_ACCOUNT` — the scopes where a conflict can
come from another license — the scoped search finds nothing and the original
`FingerprintTakenException` surfaces.

That is the correct outcome, not a gap. Why this matters: the machine resource
carries no `license_id` (removed in 2.1.0), so if another license's machine were
returned, a caller could never detect it and would heartbeat and check out a
machine its own license does not own while its own `machines_count` stayed at
zero — seat-sharing across licenses, the exact harm the wider uniqueness scopes
exist to prevent. The server's contract on the fast path prevents this; the
client's `filter[license]` scoping on the fallback prevents it. All three
strategies' duplicate checks do include the caller's own license rows, so a
genuine re-activation conflicts — and is found — under every one of them.
`AlreadyActivated` therefore means "this license already has this machine", the
strong reading.

### Machine fingerprints

A machine's fingerprint decides which seat it takes. There are two ways to get one.

```csharp
// Hardware: read from this machine, namespaced by your account UUID.
HardwareFingerprint fingerprint = client.DetectFingerprint();   // or MachineFingerprint.Detect(accountId)

// The fingerprint comes first, so that every existing ActivateMachineAsync call still compiles.
var (machine, validation) = await client.ActivateMachineAsync(
    fingerprint,
    new CreateMachineRequest { Fingerprint = fingerprint.Value, LicenseId = licenseId });

// Custom: you choose the components (containers, Kubernetes, CI, per-user licensing).
string custom = MachineFingerprint.Compute(("deployment", deploymentId));
```

**1. Hardware or custom.** Use detection for an installed desktop or server application that
keeps running on one physical or virtual machine. Use `MachineFingerprint.Compute` with an id
you choose for anything that has no stable hardware: containers, Kubernetes pods (use a
deployment id), auto-scaling groups, CI runners and per-user licensing. A container on a
host sees the host's firmware, so detection falls through to a MAC address and then fails;
that is deliberate. `Compute` is unchanged and remains the way to send a custom fingerprint.

**2. Sources.** One source per fingerprint, never a hash of several, so replacing one
component does not cost a seat. The result says which source was used (`Source`) and how
strong it is (`Strength`).

| Source label | Strength | Windows | macOS | Linux |
|---|---|---|---|---|
| `smbios-system-uuid` | `hardware` | default | - | **only when pinned**; root-only on the VM checked (not on a GitHub runner) |
| `smbios-serial` | `hardware` | default (system, then baseboard serial) | default (`IOPlatformSerialNumber`) | only when pinned; root-only on the machines checked |
| `platform-uuid` | `hardware` | - | default (`IOPlatformUUID`) | - |
| `boot-disk-serial` | `hardware` | default | - | default; observed readable by an unprivileged user, but many VM disks have no serial |
| `permanent-mac` | `hardware-weak` | default; virtual adapters (Hyper-V, VMware, TAP) report Ethernet and **may be selected** | - | default; changes with the NIC |
| `os-machine-id` | `os-install` | opt-in (`MachineGuid`) | - | opt-in (`/etc/machine-id`) |

The default order per platform is: Windows
`smbios-system-uuid`, `smbios-serial`, `boot-disk-serial`, `permanent-mac`; macOS
`platform-uuid`, `smbios-serial`; Linux `boot-disk-serial`, `permanent-mac`. The first
usable source wins. The privileges each source needs are **research findings, not a guarantee**:
they were checked on 2026-12-02 on one Ubuntu VMware VM (the Linux SMBIOS files were root-only and
the virtual disk had no serial) and on GitHub-hosted runners (where the unprivileged Ubuntu runner
could read the SMBIOS UUID but not the SMBIOS serial). Windows and macOS are designed not to need
administrator rights or root; your machines may still differ, so test on yours. If no source is usable, `NoUsableFingerprintSourceException.Tried`
lists every source with its reason (`not-on-this-platform`, `permission-denied`,
`missing`, `placeholder` or `io-error`); there is never a silent fallback. On a platform with
nothing to try, `Tried` is empty and `Reason` is `not-on-this-platform`.
Detection never starts a process (`wmic`, `ioreg`, `dmidecode`) and never touches the network.
iOS and Android have no readable source in this plain .NET library (their OS-install ids need a
platform API); use `Compute` with an id of your own there.

**3. Root Linux services.** The default order never reads the SMBIOS UUID, so that a root
run and a user run of the same program agree. A service that runs as root and wants it
pins it:

```csharp
var fingerprint = MachineFingerprint.Detect(accountId, new HardwareFingerprintOptions
{
    Sources = [HardwareFingerprintSource.SmbiosSystemUuid],
});
```

**4. Pin what you first detected.** On first activation, store `fingerprint.SourceLabel` in
your configuration; afterwards detect with `Sources = [thatSource]`. A disk that later
gains a serial then cannot silently change the fingerprint. This does not weaken clone
resistance: the value is re-read from the hardware every time.

**5. OS-install ids are refused by default.** `/etc/machine-id` and `MachineGuid` are copied
by a plain disk image, so two clones would share one fingerprint and one seat. They are
used only with `AllowOsInstallIds = true`, and the result then reports `Strength ==
OsInstall`. Pinning `os-machine-id` without the opt-in is an `InvalidFingerprintOptionsException` (`invalid-options`), raised before anything is read; an empty, repeated or undefined pin is too.

**6. Offline caveat.** A cached `.machine` file lets a clone keep running offline until its
`exp`, and the server never learns of it. Check machine files out with a bounded `ttl`
(for example 7 to 30 days).

**7. Detection blocks.** It is a few milliseconds of local reads. From a UI thread or an
async request path, run it on the thread pool: `await Task.Run(() => client.DetectFingerprint())`.

**8. Privacy.** Only a SHA-256 leaves the machine, namespaced by your account UUID: the same
machine has the same fingerprint across all of one vendor's products and a different one for
every other vendor. The raw serial, UUID or MAC is not logged, not stored, not cached on
disk and not in any exception message or `ToString()`; the result prints its source and
strength only. A slug is refused as the namespace (`InvalidFingerprintNamespaceException`):
pass the account UUID, to `Detect` directly or through `client.DetectFingerprint(accountId)`.

**9. Adopting detection on an installed base.** Nothing here changes a fingerprint that is
already registered: the server stores the string exactly as before and `Compute` is unchanged.
The one way to break an existing activation is to start sending a *different value* for a
machine that is already activated: the server sees a new machine, takes a second seat, and
`MACHINE_LIMIT_EXCEEDED` follows on a full license.

1. **Existing installs keep their stored fingerprint.** Do not replace it with `Detect` output
   on upgrade; persist the fingerprint you activated with and reuse it.
2. **Use `Detect` for new activations only.**
3. **If you must migrate an installed base** (for example to close the cloning hole for machines
   already in the field), activate the new fingerprint first and delete the old machine after it
   succeeds, so the license never drops to zero seats. That briefly needs one free seat: raise
   the overage allowance or release a seat beforehand.
4. The SDK never rewrites or silently upgrades a fingerprint, and `Detect` never reads a stored
   one: the fingerprint is always your explicit input.

Activation records `metadata.fingerprint` (`{"scheme", "source", "strength"}`) on the machine so
the server can see how strong a fingerprint is. That key is **reserved**: the SDK refuses a
request whose own metadata already contains it (any value, `null` included; `Fingerprint` or a
nested `fingerprint` key are not reserved), and writes `{"scheme":"custom"}` for a string
fingerprint. That second part is a behaviour change from 2.3: the existing string overloads of
`ActivateMachineAsync` and `ActivateMachineIdempotentAsync` now stamp it too. This is advisory: a patched client can send any string, and only a hardware-attested
key (a separate, future option) closes that.

`samples/HardwareFingerprint` prints `<fingerprint hex> <source label>` and nothing else.

**Migration note (2.4.0).** Every call shape of `ActivateMachineAsync` and
`ActivateMachineIdempotentAsync` that compiled against 2.3.1 still compiles, with one exception: passing
`null` for BOTH the request and the second argument, such as `client.ActivateMachineAsync(null!, null)`
(typically a null-guard test), is ambiguous (CS0121), because `null` now also converts to the new
`HardwareFingerprint` first parameter. Cast the request to keep such a call compiling, for example
`(CreateMachineRequest)null!`.

### Reading how the server rated a fingerprint

The server records the descriptor above on the machine and rates it **itself**, from the
source label alone, so a patched client cannot talk its way up. Read it back:

```csharp
using Tamga.Sdk;
using Tamga.Sdk.Models;

var machine = await client.GetMachineAsync(machineId);

// "tamga-hw-v1" / "custom" / null, then the source label, then the server's rating.
Console.WriteLine($"{machine.FingerprintScheme} {machine.FingerprintSource} {machine.FingerprintStrength}");
if (machine.FingerprintBelowMinimum)
{
    // The policy asked for a stronger fingerprint than this machine has. Warn-only:
    // the machine is still activated and validates.
}

// The weak machines of one license, whatever their policy says.
var weak = await client.ListMachinesAsync(new ListMachinesOptions
{
    LicenseId = licenseId,
    FingerprintStrengths =
    [
        FingerprintStrength.HardwareWeak,
        FingerprintStrength.OsInstall,
        FingerprintStrength.Custom,
        FingerprintStrength.Unreported,
    ],
});
```

`FingerprintStrength` is `Hardware`, `HardwareWeak`, `OsInstall`, `Custom` or `Unreported`
(wire strings `HARDWARE`, `HARDWARE_WEAK`, `OS_INSTALL`, `CUSTOM`, `UNREPORTED`, from `.Value`).
It is a value type over the wire string rather than an `enum`, so a level a newer server adds
keeps its text (`IsKnown == false`) and never makes a machine undecodable; `default` is
`Unreported`. It is **not** `HardwareFingerprintStrength`, the lower-case label this SDK
*claims* in `metadata.fingerprint`: the server ignores that claim and rates from the source.
There is deliberately no ordering; `FingerprintBelowMinimum` is the server's verdict against the
policy's *current* minimum. A policy's weakest accepted level is `Policy.FingerprintMinStrength`
(`null` = no minimum). Machines created before the server tracked this, and every response from
an older server, read as `Unreported` with no scheme and no source. A signed `.machine` file
carries the same four attributes when the server that issued it knew them. The strengths in
`ListMachinesOptions.FingerprintStrengths` go out as one comma-separated
`filter[fingerprint_strength]`; an empty list sends nothing.

### Reads

| Call | Route |
|---|---|
| `GetLicenseAsync(id)` | `GET /licenses/{id}` |
| `GetPolicyAsync(id)` | `GET /policies/{id}` — **403s on a license key** |
| `GetLicensePolicyAsync(licenseId)` | `GET /licenses/{id}/policy` — use this one |
| `GetHeartbeatIntervalAsync(licenseId)` | the above, divided by three |
| `GetMachineAsync(id)` | `GET /machines/{id}` |
| `UpdateMachineAsync(id, request)` | `PATCH /machines/{id}` |
| `ListMachinesAsync(...)` | `GET /machines` — **offset**-paginated |
| `FindMachineByFingerprintAsync(licenseId, fp)` | the above, license-scoped and exact-matched client-side |
| `ListMachineProcessesAsync(machineId, ...)` | `GET /machines/{id}/processes` — **keyset**-paginated |
| `DeleteProcessAsync(id)` | `DELETE /processes/{id}` |
| `ListReleasesAsync(options)` | `GET /releases` — **offset**-paginated |
| `GetReleaseAsync(id)` | `GET /releases/{id}` |
| `CheckForUpgradeAsync(request)` | `GET /releases/actions/upgrade` |
| `GetHealthAsync()` | `GET /v1/health` |

`ListMachinesAsync` returns an `OffsetPage<T>`, not the `Page<T>` the entitlement
and component listings use. The two paginate on different mechanisms: the machine
collection sends `meta.page{number,size,total,totalPages}` built from a real
count, so you walk it with `HasMore`; the component listing sends no pagination
metadata at all, so its cursor has to be synthesized from a full page. Reaching
for a cursor on one or a total on the other is the same mistake in opposite
directions, and both directions silently drop rows.

`GetMachineAsync` and the machine listing are also the only network calls in this
SDK whose response is built off a **read**, which is what makes
`HeartbeatStatus.Dead` reachable from them — see [Known gaps](#known-gaps).

### Entitlements and meters

An entitlement's `Kind` is `Flag` (a boolean grant — the only kind that
existed before the server's entitlement-metering migration) or `Meter` (a
named, per-license counter). Only a **meter** carries a meaningful
`MaxValue`/`CurrentValue`, and only on the license-scoped listing —
`CurrentValue` is `null` on any other scope, never `0`:

```csharp
Page<Entitlement> entitlements = await client.ListEntitlementsAsync(licenseId);
foreach (var e in entitlements.Items)
{
    if (e.Kind == EntitlementKind.Meter)
    {
        Console.WriteLine($"{e.Code}: {e.CurrentValue}/{e.MaxValue?.ToString() ?? "unlimited"}");
    }
}
```

Incrementing, decrementing and resetting a meter mirror the machine
heartbeat pair (`PingHeartbeatAsync`/`ResetHeartbeatAsync`) exactly — one
action route per verb, the full fresh resource returned so you see the new
`CurrentValue` without a second round trip:

```csharp
try
{
    Entitlement e = await client.IncrementEntitlementUsageAsync(licenseId, entitlementId);
    Console.WriteLine($"now at {e.CurrentValue}/{e.MaxValue}");
}
catch (MeterLimitExceededException ex)
{
    // ex.EntitlementId names which meter hit its cap, from meta.entitlement_id —
    // useful when a license has several meters and you need to tell them apart
    // without re-parsing the request that triggered this.
    Console.WriteLine($"meter {ex.EntitlementId} is at its limit");
}

await client.DecrementEntitlementUsageAsync(licenseId, entitlementId, decrement: 3);
await client.ResetEntitlementUsageAsync(licenseId, entitlementId);
```

All three require the entitlement to be **directly attached** to the
license — one only inherited via the policy (no `license_entitlements` row)
answers `404` on all three, because there is no counter to increment until
it is attached directly.

## Releases and updates

```csharp
OffsetPage<Release> releases = await client.ListReleasesAsync(
    new ListReleasesOptions { ProductId = productId, Channel = "stable", PageSize = 20 });
```

A license sees only the releases it may reach, and `Total` counts only those.

**Without a `Constraint` the upgrade check offers patch releases only** (`~x.y.z` of your version).
Pass one, such as `>=1.0.0`, to be offered minor and major releases. Send the version without a `v`
prefix (`422 INVALID_VERSION`). A `null` `Release` means nothing newer is offered to you.

```csharp
UpgradeCheck check = await client.CheckForUpgradeAsync(new UpgradeCheckRequest
{
    ProductId = productId,
    Platform = "linux",
    Filetype = "tar.gz",
    Version = "1.2.0",
    Channel = "stable",
    Constraint = ">=1.0.0",
});

if (check.Release is { } release)
{
    Page<Artifact> artifacts = await client.ListReleaseArtifactsAsync(release.Id);
    Artifact? build = artifacts.Items.FirstOrDefault(a =>
        a is { Platform: "linux", Arch: "x86_64", Filetype: "tar.gz", Status: "UPLOADED" });
    if (build is not null)
    {
        await client.DownloadArtifactToFileAsync(build.Id, "update.tar.gz");
    }
}
```

For container images use `Filetype = "oci"` and `Platform = "os[/arch[/variant]]"`; `Package` narrows
the search to one package key:

```csharp
UpgradeCheck image = await client.CheckForUpgradeAsync(new UpgradeCheckRequest
{
    ProductId = productId,
    Platform = "linux/amd64",
    Filetype = "oci",
    Package = "my-app",
    Version = "1.2.0",
    Constraint = ">=1.0.0",
});
```

## Downloading release artifacts

```csharp
ArtifactDownload download = await client.DownloadArtifactToFileAsync(artifactId, "installer.exe");
```

The bytes are streamed (never buffered whole) and checked against the artifact's `filesize` and
`checksum` (SHA-256, SHA-384 or SHA-512). A difference, or an artifact that publishes no checksum,
throws `ArtifactIntegrityException`; the partial file is deleted and an existing file at the path is
left as it was. `DownloadArtifactAsync(artifactId, stream)` does the same into your own stream,
removing what it appended on failure; bytes already written to a non-seekable stream must be
discarded by you. A redirect from the storage host is an error. A download URL for a license key or an
anonymous caller is valid for at most 300 seconds; vendor and product tokens may ask for up to a week. The check proves the file matches what the API published; it is not a
publisher signature.

## Environments (EE)

```csharp
var options = new TamgaClientOptions { AccountId = "…", BaseUrl = "…", Environment = "sandbox" };
```

Every API request then carries `Tamga-Environment`. Environments are an EE feature: a CE server
answers `402 EE_REQUIRED` to a request that names one, so leave it unset there.

## Licensing in containers

A container has no stable hardware, so give it an identity that lives with its data:

```csharp
var identity = InstallationIdentity.LoadOrCreate(
    FileOfflineStateBackend.ForInstallationIdentity("/var/lib/myapp"));   // a persistent volume

var activation = await client.ActivateInstallationIdempotentAsync(identity, new CreateMachineRequest
{
    Fingerprint = identity.Fingerprint,
    LicenseId = licenseId,
});

await using var heartbeat = new HeartbeatScheduler(client, activation.Machine.Id, interval)
{
    Sequence = identity.HeartbeatSequence,
};
heartbeat.SequenceNotOk += ping => logger.LogWarning("heartbeat sequence: {Status}", ping.SequenceStatus);
heartbeat.Start();
```

**Storage.** Any `IOfflineStateBackend` works (a secret store, a database row); give the identity
its own store, not the offline activator's. A damaged record throws
`InstallationIdentityException` rather than being replaced by a new identity.

**Sequence.** Each ping presents the value the server gave last time and stores the new one
before returning. If the identity cannot be read or locked, a scheduler with a `Faulted` handler
reports it there and then pings without a sequence, so the machine stays alive. The first ping answers `ENROLLED`; anything but `OK` is raised on
`SequenceNotOk`. `DUPLICATE` is normal after a lost response or a failed save. A ping without a
sequence (`PingHeartbeatAsync`, or a scheduler with no `Sequence`) behaves as before.

**Clone detection.** A restart alone is not a clone signal. What the server counts is a
*conflict*: a `DUPLICATE` or `REGRESSED` value presented by a process other than the one that
advanced it, which is what a second copy of the record does. The first conflict marks the
machine `SUSPECTED`, sustained conflicts make it `CONFIRMED`; `SUSPECTED` clears by itself after
the policy's grace period. A validation reports `CLONE_DETECTED` only when it is scoped to the
machine's fingerprint and the policy's `clone_response` is `RESTRICT`. With a licence key,
deleting a `CONFIRMED` machine is refused (`409 CLONE_STATUS_LOCKED`).

**Sharing one identity.** Create one `InstallationIdentity` per process. Several processes may
share an identity **only through shared storage whose lock works across them**: each ping holds
that lock while it reads the value, pings and stores the new one. A network file system with
unreliable locks does not qualify, and neither does a custom backend whose `AcquireLock` only
locks within one process. A custom backend's lock handle must be releasable from any thread (not a
`Mutex` or `Monitor`). Copies of the record (a cloned volume, an image with a stored identity
baked in, a restored snapshot) are what gets detected.

**Replicas.** Replicas that should each take a seat need an identity each.

**Stateless lease.** For short-lived replicas keep the identity in memory
(`new MemoryOfflineStateBackend()`), activate at start, heartbeat, and call
`DeleteMachineAsync` on shutdown. A replica that is killed never deactivates, so the policy
must require heartbeats and cull dead machines to free the seat. With a licence key, deleting a
machine that has been used counts against `max_transfers_per_year`, so such a policy should not
cap transfers.

## Auth transports

`TamgaClientOptions.Auth` accepts any one of the eight transports below
(`src/Tamga.Sdk/Transport.cs::AuthTransport`, applied by
`TamgaTransport.ApplyAuth`). `License` is the expected default for this
SDK's typical embedded/client use case; `null` sends no credentials at all.

| Transport | Constructor | Sent as |
|---|---|---|
| Bearer token | `new AuthTransport.Bearer(token)` | `Authorization: Bearer <token>` |
| Basic (email/password) | `new AuthTransport.BasicEmailPassword(email, password)` | `Authorization: Basic base64(email:password)` |
| Basic (token) | `new AuthTransport.BasicToken(token)` | `Authorization: Basic base64(token:)` |
| Basic (license) | `new AuthTransport.BasicLicense(key)` | `Authorization: Basic base64(license:key)` |
| License key | `new AuthTransport.License(key)` | `Authorization: License <key>` |
| Session cookie | `new AuthTransport.Cookie(sessionId, origin)` | `Cookie: Tamga-Session=<uuid>` + `Origin` (browser/portal only) |
| Query token | `new AuthTransport.QueryToken(token)` | `?token=<token>` |
| Query auth | `new AuthTransport.QueryAuth(token)` | `?auth=<token>` |

Tokens are opaque strings. Every issued token carries a `tok-` prefix
regardless of its documented intent (`tok-`/`prod-`/`env-`/`activ-`/`lic-`),
so this SDK never parses a prefix to infer a token's type.

A TOTP code can be attached to every authenticated request with
`TamgaClientOptions.Otp`, which is sent as the `Tamga-OTP` header.

## Secure integration checklist

One Tamga account has **one** signing key set and serves **every** product. A
signature therefore proves "this account's server issued it" and nothing more:
without the steps below, a license file, a validate answer or an offline proof
for product A is accepted by product B. The minimal correct integration (the
runnable version is [`samples/SecureIntegration`](samples/SecureIntegration)):

```csharp
using Tamga.Sdk;
using Tamga.Sdk.Checkout;
using Tamga.Sdk.Models;

// 1. Trust anchor: public keys COMPILED INTO your build (see the rule below).
SigningKeySet keys = SigningKeySet.FromPublicKeys("<account mlDsa87PublicKey, base64>");

// 3 + 4. A product-pinned client that requires signed validation answers.
using var client = new TamgaClient(new TamgaClientOptions
{
    AccountId = accountId,
    BaseUrl = "https://api.tamga.sh",
    Auth = new AuthTransport.License(licenseKey),
    ProductId = productId,                                    // merged into scope.product + asserted
    ResponseSigning = new ResponseSigningOptions(keys, Require: true),
});

// 2. Offline: verify the .lic and .machine together.
VerifiedLicenseAndMachine pair = OfflineFiles.VerifyLicenseAndMachine(
    licPem, machinePem, licenseKey, fingerprint, keys,
    new LicenseVerifyOptions
    {
        ExpectedProductId = productId,
        RequireEncrypted = true,
        RequireExpiry = true,
        RequiredEntitlements = ["pro"],                       // 5. signed entitlements only
        TimeProvider = trustedClock,                          // a clock the user cannot wind back
    });

// 6. Offline proof v3: a verifier nonce in the dataset and an explicit max age.
VerifiedProofV3 proof = machineProof.Verify(
    keys,
    new ProofV3Expectations { AccountId = Guid.Parse(accountId), MachineId = machineId, Fingerprint = fingerprint, Dataset = nonceDataset },
    ProofMaxAge.Of(TimeSpan.FromDays(1)));
```

1. **Embed the public key set; never fetch it at runtime.** `GET /signing-keys`
   needs `account.read`, which license keys do not have, and see the trust
   anchor rule below.
2. **Verify files through `OfflineFiles.VerifyLicenseAndMachine`** with
   `ExpectedProductId`, `RequireEncrypted = true`, `RequireExpiry = true` and a
   trusted clock. It also ties the `.machine` to the `.lic` (license and
   policy) and to this machine's fingerprint.
3. **Pin the client to the product** (`TamgaClientOptions.ProductId`, or
   `Scope.Product` per call). Every 2xx answer is also checked client-side and
   the check is fail-closed: a reply whose `product_id` is absent **or** different
   becomes `PRODUCT_SCOPE_MISMATCH`, so an older server that silently drops the
   scope cannot validate another product's key. `QuickValidateAsync` cannot be
   asserted (its reply is flat, with no license), so a product-bound app uses
   `ValidateByIdAsync`.
4. **Require signed validation answers** (`ResponseSigningOptions(keys,
   Require: true)`). Each validation call sends a fresh nonce and verifies the
   `meta.signed` envelope the server answers with: the SHA-512 content digest,
   then the ML-DSA-87 signature with the one key whose `kid` the signature
   names (never "any key in the set"). When the request had a body, the
   signature also covers the SHA-512 of the exact request bytes the SDK sent,
   so a relay cannot strip `scope.fingerprint` or `scope.entitlements` and
   forward the server's VALID for the unscoped call; a reply in the wrong form
   (4 vs 5 components) is refused. The application receives the decoded
   original body, never the envelope.
5. **Gate features only on the signed `Entitlements` and `Metadata` of a
   verified file** (`RequiredEntitlements` matches exactly and case-sensitively:
   `"Pro"` does not match a signed `"pro"`, unlike the online scope) — never on the unsigned `included` entitlements of an
   online response.
6. **Offline proofs** (`v3.`, the only format) are verified with a verifier
   nonce in the dataset and a required `ProofMaxAge`.

**Trust anchor rule.**

- A key set fetched at runtime (`GetSigningKeySetAsync` / `ListSigningKeysAsync`)
  is only trustworthy in a backend the vendor controls.
- An application installed on a customer's machine or site must verify **only**
  against keys compiled into its build.
- It must **never merge fetched keys into that set.** Merging lets a rogue
  host, a TLS-intercepting proxy or an edited config inject the attacker's own
  key and sign any license.
- Rotation is handled by shipping the new public key in a release *before*
  rotating, and keeping retired keys in the set.
- A `SignatureVerificationException` whose message lists your held kids,
  for a file you believe is genuine, in a client app means "ship an update
  that carries the new key" — not "fetch the set again". Re-fetching is
  advice for vendor backends only.
- Files and proofs accept retired keys. A signed validation response is
  verified only with the key its `keyid` names, and only when that key is
  live: a pinned key unless you build it with `SigningKey.RetiredStatus`, a
  fetched key only when its `status` is exactly `"active"` and it has no
  `retired` value.
- A key set built from `GET /signing-keys` computes each row's kid from its
  public key and skips a row whose served `id` differs
  (`SigningKeySet.InconsistentKeys` lists them).

## Offline verification

> **Only ML-DSA-87 files verify.** A `.lic` or `.machine` file's `alg` must be
> exactly `base64+ml-dsa-87` or `aes-256-gcm+ml-dsa-87`, and its payload must
> carry the signed `meta` claims. Any other file is rejected at `Parse` with
> no fallback path, so a caller holding an older file must check it out again
> against a current server.

Check out a license file, then verify and decrypt it with no network access:

```csharp
using Tamga.Sdk;
using Tamga.Sdk.Checkout;
using Tamga.Sdk.Models;

LicenseFile file = await client.CheckOutLicenseAsync(licenseId, encrypt: true, ttl: 3600);

// Persist file.Certificate somewhere; verify it later, offline. The key is a literal
// compiled into your build — never a value fetched or configured at runtime.
byte[] accountPublicKey = Convert.FromBase64String("<account mlDsa87PublicKey, base64>");

try
{
    License license = file.VerifyAndDecrypt(
        accountPublicKey,
        "YOUR-LICENSE-KEY",
        new LicenseVerifyOptions { ExpectedProductId = productId, RequireEncrypted = true, RequireExpiry = true });
    Console.WriteLine($"Verified license {license.Id} of product {license.ProductId}.");
}
catch (ProductMismatchException)
{
    Console.WriteLine("Valid file, but for another product.");
}
catch (LicenseSuspendedException ex) when (ex.License is not null)
{
    Console.WriteLine("Suspended — the signed limits are still readable for a grace period.");
}
catch (LicenseFileExpiredException ex)
{
    Console.WriteLine($"File expired at {ex.ExpiresAt} — check out a fresh one.");
}
catch (SignatureVerificationException)
{
    Console.WriteLine("File failed verification — treat as untrusted.");
}
```

`VerifyWithClaims` returns the signed claims alongside the license, for
`jti` replay detection or `kid` key-rotation bookkeeping, and lets you supply
the current time rather than trusting a user-controlled system clock:

```csharp
VerifiedLicenseFile verified = file.VerifyWithClaims(
    accountPublicKey,
    "YOUR-LICENSE-KEY",
    new LicenseVerifyOptions { TimeProvider = trustedClock });

Console.WriteLine($"jti={verified.Claims.Id} kid={verified.Claims.KeyId} exp={verified.Claims.ExpiresAt}");
// verified.Raw is the verified payload JSON: a signed field this SDK does not model yet is not lost.
```

Machine files work the same way, except that they are bound to one machine:

```csharp
using Tamga.Sdk.Checkout;
using Tamga.Sdk.Models;

MachineFile machineFile = await client.CheckOutMachineAsync(machineId, encrypt: true, ttl: 3600);

Machine machine = machineFile.VerifyAndDecrypt(
    accountPublicKey,
    "YOUR-LICENSE-KEY",
    "a-stable-machine-fingerprint",
    new MachineVerifyOptions { RequireEncrypted = true, RequireExpiry = true });
```

A plain (`base64+…`) machine file is **not** bound to its machine by
decryption, so the SDK compares its signed fingerprint with yours
(`FingerprintMismatchException`) and `RequireEncrypted` refuses plain files
outright. Prefer `OfflineFiles.VerifyLicenseAndMachine`, which verifies both
files together (see the checklist above).

`ttl` is validated client-side before the request is sent, mirroring the
server's `> 0 && <= 31536000` range check
(`src/Tamga.Sdk/Checkout/MachineFile.cs::MachineFile.ValidateTtl`).

## Offline activation

For a machine that never reaches the network (an air-gapped host, a ship, a plant floor), the SDK activates a licence through a
file that a person carries: the machine writes a **request**, the Tamga activation page turns it into a **bundle**, the machine
imports the bundle and from then on verifies it with no network at all. The runnable version of this section is
[`samples/OfflineActivation`](samples/OfflineActivation).

```csharp
using Tamga.Sdk.Checkout;
using Tamga.Sdk.Offline;

var activator = new OfflineActivator(new OfflineConfig
{
    AccountId = accountId,
    ProductId = productId,
    LicenseKey = licenseKey,                                       // from the user or a secret store, never from a flag
    TrustedKeys = SigningKeySet.FromPublicKeys(compiledInPublicKey), // compiled into the build
    DetectedFingerprint = MachineFingerprint.Detect(accountId),
    PageBaseUrl = "https://console.example.com",                   // optional: makes request.Url a ready link
});

// Every start: learn where the machine is before doing anything else. No network, one read of the saved record.
OfflineStatus status = activator.Status();

if (status.State == OfflineStatusState.None)
{
    // 1. Make a request. Calling it again while one waits returns the same request (idempotent).
    OfflineRequest request = activator.CreateRequest(OfflineRequestKind.Activate);
    File.WriteAllBytes(request.FileName, request.FileBytes);   // carry the file, or open request.Url, on a connected device

    // 2. The page returns "<name>.tamga". Import it on this machine, whenever it arrives.
    VerifiedOffline verified = activator.ImportBundle(File.ReadAllText("bundle.tamga"));
}

// 3. Every later start: verify the installed bundle. Throws an OfflineActivationException subclass when it is not usable.
VerifiedOffline current = activator.VerifyInstalled();
```

`VerifyInstalled` verifies two ML-DSA-87 signatures and one AES-256-GCM decryption, and reads and may rewrite the saved record:
budget **a few milliseconds**, hardware dependent. Call it at start and when a feature is first used, not in a tight loop.

**Renewing and deactivating.** `CreateRequest(OfflineRequestKind.Renew)` asks for a fresh bundle for the installed seat (it needs
an installed bundle, else `STATE_MISSING`). `CreateDeactivationReceipt()` removes the installed bundle, remembers it as revoked
and returns a receipt to carry to the page so the seat comes free; `PendingReceipts()` shows the ones not yet delivered and
`ClearDeactivationReceipt(jti)` forgets one once delivered. A receipt shown again after a week is made anew (same `jti`).
Importing an activation or renewal bundle for a machine removes that machine's pending receipts in the same locked write: the
device is enabled again, so "this device has disabled itself" is no longer true and the receipt must not reach the server.
Receipts of other machines stay.

**A receipt the server refuses is dead.** When the page or the server answers a receipt with `404` (the seat is already gone) or
with another `4xx` that cannot change on a retry, it can never succeed: call `ClearDeactivationReceipt(jti)` for it. An
uncleared receipt keeps counting toward the 16-receipt cap (`OFFLINE_RECEIPT_LIMIT`), and the 17th deactivation is refused until
one is cleared.

**State.** The record (pending request, installed bundle, receipts, the trusted-time mark) is sealed with AES-256-GCM under a key
derived from the licence key, so it cannot be read or edited without it. The default `FileOfflineStateBackend` writes
`offline-state-dotnet-v1.bin` into a per-user, per-account, per-product directory (mode 0700, file 0600) by atomic rename, under a
sibling lock file so several processes can share it without losing each other's updates. Every Tamga SDK seals its own record
layout, so each names its own file (`offline-state-<sdk>-v1.bin`); two SDKs on one host for the same account and product never
open each other's file. A path or backend you pass yourself is used as given. Pass `State = new FileOfflineStateBackend(path)`
to choose the directory, or implement `IOfflineStateBackend` (`Load`, `Store`, `AcquireLock`) to keep the record in a keychain or
a vault. On iOS and Android there is no default: the platform's own storage must be supplied.

**Blocking.** The API is synchronous (it only does local file I/O). A call that changes the record (`CreateRequest`,
`ImportBundle`, `VerifyInstalled` when it raises the time mark, `CreateDeactivationReceipt`, `ClearDeactivationReceipt`) waits
for the store lock held by another process or activator, up to 10 seconds with the file backend, then throws `IOException`:
treat that as "busy, try again". On a UI thread or in ASP.NET run those calls through `Task.Run`. `Status()`,
`PendingRequest()` and `TrustedNow()` read without the lock and never wait behind a writer. The lock relies on the operating
system's file locking: `DOTNET_SYSTEM_IO_DISABLEFILELOCKING` switches it off, and a network or FUSE file system that cannot
lock gives no exclusion; keep the state directory on a local disk.

**Recovering from damage.** When the record is unreadable, was edited, or was sealed under another licence key, `Status()`,
`VerifyInstalled()` and the other calls throw `StateTamperedException` (`STATE_TAMPERED`). The application's recovery is one
call: `CreateRequest(OfflineRequestKind.Activate)` starts again from an empty record (the seat is then re-issued by the server
page). A mis-set licence key is indistinguishable from damage by design, and recovers the same way.

```csharp
try
{
    return activator.VerifyInstalled();
}
catch (StateTamperedException)
{
    var request = activator.CreateRequest(OfflineRequestKind.Activate);   // start over
    // ... carry request.FileBytes to the page as in step 1
    throw;
}
```

**Time.** A machine with no network has no trusted clock, so the SDK keeps a high-water mark of the latest time it has seen
(raised at most once a minute while verifying) and throws `ClockRollbackException` (`CLOCK_ROLLBACK`) when the system clock
falls more than `RollbackTolerance` (default 300 s, range 60 s to 3600 s) behind it. A deactivation done by another process is
noticed by `VerifyInstalled` when it next raises the mark, at most once a minute. The mark lives in the sealed record, so
deleting the record is the only way to reset it.

**Residual risks, in plain words.**
- Someone who owns the machine and holds the licence key can delete the saved record and import an older bundle that has not
  expired, or set the clock back before the first verification of a new process. An offline check cannot prevent this; the
  bundle's own expiry (set a short one on the policy) is the bound.
- A deactivation is only as real as the receipt reaching the server. Until it does, the seat stays taken there.
- The trusted keys are the only trust anchor: whoever can replace them in your binary can mint bundles. Compile them in and
  sign your build.
- Tamper detection of the state file is for honest mistakes and casual edits; it is not a defence against a debugger.

Every refusal carries a stable `Code`: `OFFLINE_BUNDLE_INVALID` (one fixed message for anything wrong up to the signature, so it
leaks nothing), `OFFLINE_NO_PENDING_REQUEST`, `OFFLINE_NONCE_MISMATCH`, `OFFLINE_BUNDLE_OUTDATED`, `OFFLINE_BUNDLE_REVOKED`,
`OFFLINE_ALREADY_INSTALLED`, `OFFLINE_RECEIPT_LIMIT`, `OFFLINE_REQUEST_TOO_LARGE`, `CLOCK_ROLLBACK`, `STATE_TAMPERED`,
`STATE_MISSING` and `OFFLINE_CONFIG_INVALID`.

Two of these names are local to the SDK and never come from the server. A field of the request being built that is not usable
is `OFFLINE_CONFIG_INVALID` (`OfflineConfigurationException`), and a built request over the 1536-byte cap is
`OFFLINE_REQUEST_TOO_LARGE`; neither is ever reported as the server's own `OFFLINE_REQUEST_INVALID`, which is the 400 the page
answers for a request it cannot read. `FINGERPRINT_MISMATCH` is also the server's `422` for a deactivation whose fingerprint
differs from the machine's, with the same meaning as the local `FingerprintMismatchException`.

**Errors and recovery.**

| What you see | Meaning | What to do |
|---|---|---|
| The page or server answers `OFFLINE_REQUEST_EXPIRED` | The request's `iat` is more than 30 days old. | `DiscardPending()`, then `CreateRequest(...)` for a new one. |
| The page or server answers `OFFLINE_REPLAY_EXPIRED`, or `ImportBundle` fails because the bundle has already expired (`LicenseFileExpiredException`) | The request was already answered, and the bundle issued for it has expired. | `DiscardPending()`, then `CreateRequest(...)` for a new one. |
| `ImportBundle` throws `FILE_NOT_YET_VALID` | The device clock is more than 60 s behind real time, so a freshly issued bundle looks dated in the future. | Correct the device clock, then import again. A replay of the request returns the same bundle. |
| A receipt answered `404` or another non-retryable `4xx` | The receipt can never succeed. | `ClearDeactivationReceipt(jti)`; uncleared receipts count toward `OFFLINE_RECEIPT_LIMIT`. |
| `CLOCK_ROLLBACK` | The system clock is behind the highest time this machine has seen. | Import a fresh renewal bundle. |
| `STATE_TAMPERED` | The record is damaged or sealed under another key. | `CreateRequest(OfflineRequestKind.Activate)` starts again from an empty record. |

## Testing your integration

> **Test only.** `Tamga.Sdk.Testing` signs with a throwaway key that anyone running your
> tests can regenerate. Never reference it from code that ships to customers, never pin a
> test public key in a shipped build (whoever holds the test key could mint licences your
> application would accept), and never use it with real licence keys, fingerprints or
> customer data.

Every Tamga signature carries a FIPS 204 context string, so a test cannot sign its own
licence file with an arbitrary key any more. The `Tamga.Sdk.Testing` namespace (in the
`Tamga.Sdk` package, no extra dependency) builds signed artefacts in the exact format the
server issues, so the public verifiers accept them in your test suite:

| Builder | Produces |
|---|---|
| `TestSigningKey.Generate()` / `FromSeed(seed)` | a throwaway ML-DSA-87 key: `PublicKeySpki`, `PublicKeyBase64`, `KeyId`, `Sign(message, context)` |
| `TestSigningKey.CreateKeySet(current, retired…)` | a `SigningKeySet` with a live key and retired ones |
| `TestOfflineFiles.LicenseFile` / `EncryptedLicenseFile` | a `-----BEGIN LICENSE FILE-----` PEM, plain or `aes-256-gcm+ml-dsa-87` |
| `TestOfflineFiles.MachineFile` / `EncryptedMachineFile` | a `-----BEGIN MACHINE FILE-----` PEM, plain or encrypted |
| `TestOfflineFiles.LicensePayload` / `MachinePayload` | the payload JSON, for the raw-JSON overloads |
| `TestOfflineProofs.Create` | a `v3.` offline proof |
| `TestSignedResponses.CreateResponse` / `CreateEnvelope` | the `meta.signed` validation envelope for the request your client just sent |

Every `Test…Options` member has a default and every default set describes the same
account, licence, machine and fingerprint (`TestDefaults`), so a licence file and a machine
file built with no options verify together. Pass only what the test is about; the
`Customize` hook edits the whole payload for anything the typed options cannot express.

```csharp
using Tamga.Sdk.Checkout;
using Tamga.Sdk.Testing;
using Xunit;

public sealed class LicenseGateTests : IDisposable
{
    private readonly TestSigningKey _vendorKey = TestSigningKey.Generate();

    public void Dispose() => _vendorKey.Dispose();

    [Fact]
    public void AnEncryptedLicenseFile_UnlocksTheFeature_WhenItCarriesTheEntitlement()
    {
        // The production code takes its trusted keys as a parameter; the test passes the test key.
        SigningKeySet trusted = SigningKeySet.FromPublicKeys(_vendorKey.PublicKeyBase64);
        string pem = TestOfflineFiles.EncryptedLicenseFile(
            _vendorKey,
            new TestLicenseOptions { LicenseKey = "ACME-1234", Entitlements = ["export"] });

        var license = LicenseFile.Parse(pem).VerifyAndDecrypt(
            trusted,
            "ACME-1234",
            new LicenseVerifyOptions { RequiredEntitlements = ["export"], RequireEncrypted = true });

        Assert.Contains("export", license.Entitlements!);
    }

    [Fact]
    public void AFileSignedByAnotherKey_IsRefused()
    {
        using var attacker = TestSigningKey.Generate();
        SigningKeySet trusted = SigningKeySet.FromPublicKeys(_vendorKey.PublicKeyBase64);

        string forged = TestOfflineFiles.LicenseFile(attacker);

        Assert.Throws<SignatureVerificationException>(
            () => LicenseFile.Parse(forged).VerifyAndDecrypt(trusted, TestDefaults.LicenseKey));
    }
}
```

Signed validation responses are answered from a fake `HttpMessageHandler`, using the request
the client actually sent (its nonce, method, path and body are what the signature covers):

```csharp
sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
{
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
        Task.FromResult(respond(request));
}

var handler = new StubHandler(request => TestSignedResponses.CreateResponse(
    _vendorKey, request, TestSignedResponses.ValidationBody()));
using var client = new TamgaClient(
    new TamgaClientOptions
    {
        AccountId = "acct-1",
        BaseUrl = "https://api.tamga.test",
        ResponseSigning = new ResponseSigningOptions(SigningKeySet.FromPublicKeys(_vendorKey.PublicKeyBase64), Require: true),
    },
    new HttpClient(handler));

var result = await client.ValidateByKeyAsync("ACME-1234");
Assert.True(result.Valid);
```

Notes:

- `FromSeed` makes a key from a 32-byte seed, so a fixture file committed to your test
  project keeps verifying against the same public key. Signatures stay randomised, as the
  server's are: assert on the verification outcome, never on signature bytes.
- `SignWithRawContext` signs under any context string, the empty one included. It exists
  for negative tests (proving your code refuses a signature made for another format) and
  nothing else.
- A signed validation response is verified only with a *live* key; a file or proof also
  accepts retired ones. `CreateKeySet(current, retired…)` builds both cases.

## Security notes

- **Both offline file formats derive their AES-256-GCM key with
  HKDF-SHA256.** A license file uses
  `salt = "tamga:license-file-key-v1"`, `ikm = <license key>`,
  `info = "license-file"`
  (`src/Tamga.Sdk/Crypto/Hkdf.cs::Hkdf.DeriveLicenseFileKey`); a machine file
  uses `salt = "tamga:machine-file-key-v1"`, `ikm = <license key>`,
  `info = <machine fingerprint>`
  (`src/Tamga.Sdk/Crypto/Hkdf.cs::Hkdf.DeriveMachineFileKey`), which is why a
  *encrypted* machine file cannot be decrypted anywhere but on the machine it
  was issued for. A plain machine file has no such binding — the licence
  holder can request one — so the SDK compares its signed fingerprint with the
  caller's on every verify, and `RequireEncrypted` refuses it. The pre-v2 license-file transform — the license key's raw UTF-8 bytes
  zero-padded to 32 — was removed rather than deprecated; no code path can
  produce or consume it.
- **Check order on a `.lic`:** signature, encryption requirement, decode, shape,
  plain-file key compare, **product/policy**, exp/iat, license state,
  entitlements. Product and policy come before the time and state checks, so an
  expired or suspended file of another product is a `ProductMismatchException`
  and never reaches a grace-period handler; only the errors raised after that
  (`LicenseFileExpiredException`, `LicenseExpiredException`,
  `LicenseSuspendedException`) carry the verified license.
- **Expiry is enforced, not advisory — on both file formats.**
  `iat`/`exp`/`jti`/`kid` are carried inside the signed bytes
  (`src/Tamga.Sdk/Models/License.cs::LicenseFileClaims`) and checked on every
  verify, with one shared 60-second clock-skew tolerance
  (`src/Tamga.Sdk/Checkout/LicenseFile.cs::LicenseFile.VerifyWithClaims`,
  `src/Tamga.Sdk/Checkout/MachineFile.cs::MachineFile.VerifyWithClaims`). An
  expired-but-authentic file raises `LicenseFileExpiredException`, distinct
  from the `SignatureVerificationException` a forged one raises, so "fetch a
  fresh file" and "someone tampered with this" are not the same outcome. The
  server caps `exp` at the license's own expiry; a perpetual license checked
  out without a `ttl` legitimately carries no `exp` and never expires — pass a
  `ttl`, or set `RequireExpiry`, to bound the offline period. `iat` is checked
  too: a file issued in the future throws `FileNotYetValidException` (the
  clock-rollback signal), and `LicenseVerifyOptions.EnforceLicenseState`
  (on by default) refuses a suspended or expired license while letting a
  grace-period app catch the exception and read the signed limits. Each `VerifyAndDecrypt`/`VerifyWithClaims` has an overload taking
  `nowUnixSeconds`, so an application holding a server-supplied timestamp can
  use it instead of the local clock, which on an offline client is under the
  attacker's control. The `ttl`/`expiry` fields returned in the checkout
  response envelope remain metadata only — they are not signed.
- **A wrong license key is not a forgery.** After a verified signature an
  AES-256-GCM failure can only mean the wrong key material —
  `LicenseKeyMismatchException`, a `SignatureVerificationException` subclass —
  on both file formats and on both the single-key and key-set paths. The
  key-set paths verify the signature against every held key before decoding a
  byte of `enc`. When none verifies, nothing in `enc` is decoded at all: the
  error is `SignatureVerificationException` naming the kids the set holds.
- **Inputs are parsed strictly.** File certificates and payloads, offline
  proof payloads, the signed response envelope and body, and the signing-key
  list refuse duplicated keys (compared case-insensitively, because properties
  bind case-insensitively), `NaN`/`Infinity`, strings that are not valid text
  and trailing data; an out-of-range number or unreadable text is the SDK's own
  typed error, never a runtime exception. A clock before the Unix epoch fails closed, and
  `default(ProofMaxAge)` is refused: only `ProofMaxAge.Unlimited` turns the
  proof age check off.
- **`alg` is matched exactly, never sniffed.** Both file formats accept only
  `base64+ml-dsa-87` and `aes-256-gcm+ml-dsa-87`, by ordinal comparison at
  `Parse`. `alg` sits outside the signature (and outside the context string),
  so it is attacker-malleable; it only selects plain or encrypted decoding and
  can never select a different verifier.
- **An encrypted machine file's `enc` is two base64 halves, not one blob.**
  It is `<nonce_b64>.<ciphertext_b64>`, decoded independently, with the GCM
  tag already inside the second half — unlike a license file, whose encrypted
  `enc` really is a single `base64(nonce || ciphertext || tag)`. The signature
  is checked over the whole `enc` string before either half is decoded.
- **One signature algorithm: ML-DSA-87, with a context string per format.**
  Every file, proof and signed response is ML-DSA-87 (FIPS 204, pure, hedged),
  4627-byte signatures, verified under the FIPS 204 context string of its
  format (`src/Tamga.Sdk/Crypto/MlDsa87.cs`):

  | Format | Context string |
  |---|---|
  | License file | `tamga/license-file/v1` |
  | Machine file | `tamga/machine-file/v1` |
  | Offline proof | `tamga/offline-proof/v3` |
  | Signed validation response | `tamga/validation-response/v1` |

  The context comes from the API you call (`LicenseFile`, `MachineFile`,
  `ProofV3Verifier`, response signing), never from the file. The
  `-----BEGIN LICENSE FILE-----` / `-----BEGIN MACHINE FILE-----` label is
  outside the signed bytes, so it is only a gate: `LicenseFile.Parse` refuses
  a machine file and vice versa, and a relabelled file still fails, because
  its signature was made under the other context. An empty or foreign context
  never verifies.
- **Public keys are SubjectPublicKeyInfo DER.** The account's
  `mlDsa87PublicKey` (and a key-set row's `publicKey`) is standard base64 of a
  2614-byte SPKI: the fixed 22-byte prefix
  `30820a32300b060960864801650304031303820a2100` and the 2592-byte raw key.
  Anything else — another length, another prefix, a raw key, a key for another
  algorithm — is refused before it reaches the library. A key's `kid` is the lower-case hex of the first 8 bytes of
  SHA-384 over the decoded SPKI bytes.
- **Signatures cover the base64 string, not the decoded bytes.** Both file
  formats sign the UTF-8 bytes of the `enc` base64 string itself
  (`LicenseFile.Verify`, `MachineFile.Verify`). Any reimplementation that
  hashes the decoded payload will reject every genuine file.
- **Offline proofs are `v3.` only.** `GenerateOfflineProofAsync` returns a
  `MachineProof`; `Verify` checks the ML-DSA-87 signature (over the ASCII of
  the middle segment, before anything is decoded) against your key set, then
  the account, machine, fingerprint, optional license/product, `suspended`,
  `iat` and a **required** `ProofMaxAge` (`ProofMaxAge.Unlimited` is an
  explicit choice).
- **Secrets never print.** Every auth record, `License.Key`, `ValidateByKeyRequest`
  and `LicenseAttributes` redact their credential in `ToString`, and a
  transport error on `QueryToken`/`QueryAuth` auth has the query string
  stripped from its message and inner chain.
- **Activation fails closed.** `ActivateMachineAsync` deletes the machine it
  just created on any verdict other than `VALID` and throws
  (`MachineOverLimitException` for the over-limit codes,
  `ActivationRejectedException` otherwise). The one exception is
  `HEARTBEAT_NOT_STARTED`: a machine created a moment ago cannot have pinged
  yet, so it is kept and the call returns normally — start the heartbeat. A
  failed rollback is never swallowed: `ActivationRollbackFailedException`
  (`ACTIVATION_ROLLBACK_FAILED`) carries both the rejection and the delete
  failure. `CheckOutLicenseAsync`/`CheckOutMachineAsync`
  default to `encrypt: true` under license-key authentication.
- **HTTP 429 is retried with backoff.**
  `src/Tamga.Sdk/Transport.cs::TamgaTransport.SendWithRetryAsync` retries a
  rate-limited request using jittered exponential backoff
  (`TamgaTransport.RetryDelay`), preferring a parsed `Retry-After` capped at
  60 seconds (`TamgaTransport.ParseRetryAfter`). Auto-retry is scoped to
  `GET` plus seven safe `POST` actions — `validate`, `validate-key`,
  `check-in`, `check-out`, `ping`, `ping-heartbeat`, `reset-heartbeat`
  (`TamgaTransport.IsRetryable`). Creates are deliberately excluded, because a
  repeated `POST /machines` can burn a second seat. Set
  `TamgaClientOptions.MaxRetries` to `0` to handle `429` yourself.

Vulnerability reporting and the full threat model live in
[SECURITY.md](SECURITY.md).

## Live server tests

`LiveServerTests` needs a running Tamga server and runs only when `TAMGA_TEST_URL`,
`TAMGA_TEST_ACCOUNT` and `TAMGA_TEST_LICENSE_KEY` are all set (the licence's policy must allow
licence-key authentication); otherwise it is reported as skipped:

```bash
TAMGA_TEST_URL=https://api.example.test TAMGA_TEST_ACCOUNT=acme TAMGA_TEST_LICENSE_KEY=… \
  dotnet test Tamga.sln --filter LiveServerTests
```

## Upgrading to the ML-DSA-87 contract

This release follows the server's move to ML-DSA-87 (FIPS 204), a
post-quantum signature, for everything it signs. It is a breaking change for
anything signed before the server upgrade, with no transition period: the
server and the SDK must be upgraded together. This section is the only place
in this README that names the removed algorithms.

- **Removed verification paths.** Ed25519, ECDSA P-256, the never-released
  ECDSA P-384 draft, and every RSA scheme. Files carrying any `alg` other than
  `base64+ml-dsa-87` / `aes-256-gcm+ml-dsa-87` (including the `+v2` suffix)
  are refused with `UnsupportedAlgorithmException`; check them out again.
- **Removed proofs.** The `v1x0.` RSA proof and the `v2.` Ed25519 proof
  (`meta.proof_v2`). `MachineProof` and `ProofV3Verifier` handle `v3.` only.
- **Signed validation responses moved into the body.** The SDK now sends
  `Tamga-Accept-Signature: algorithm="ml-dsa-87"; nonce="…"` and verifies the
  `{"meta":{"signed":{…}}}` envelope; the `Content-Digest`, `Signature-Input`
  and `Signature` response headers are gone. Verification uses only the key
  the signature's `keyid` names, and only when that key is live (see the
  trust anchor rule).
- **Public key.** Pin the account's `mlDsa87PublicKey` (or a `GET
  /signing-keys` row with `algorithm: "ml_dsa_87"`) in your build, replacing
  the old key. On its first start after the upgrade the server generates an
  ML-DSA-87 key for every account and retires the old keys.
- **API changes.** `LicenseScheme` has one signing member, `MlDsa87Sign`
  (wire value `ML_DSA_87_SIGN`; an unset scheme means the same); any other
  wire value reads as `Unknown`. `MachineFile.Verify`, `VerifyAndDecrypt`,
  `VerifyWithClaims` and `VerifyWithKeySet` no longer take a `LicenseScheme`.
  `MachineProof.Verify` now takes a key set and `ProofV3Expectations`. Removed:
  the `Crypto.Ed25519`, `Crypto.Rsa` and `Crypto.Ecdsa` helpers;
  `ProofV2Verifier`, `ProofV2Expectations`, `VerifiedProofV2`,
  `MachineProof.ProofV2`, `VerifyV2`, `BuildSignedPayload` and
  `RawSignatureBase64`; the `SigningKey` Ed25519 members; and
  `UnpublishedSigningKeyException` / `SigningKeyNotApplicableException`, and
  `UnknownSigningKeyException` with its `SigningKeySelectionException` base
  (a key-set failure is now always `SignatureVerificationException`).
  New: `Tamga.Sdk.Crypto.MlDsa87`, `SigningContext`, `ProofV3Verifier`,
  `ProofV3Expectations`, `VerifiedProofV3` and the `SigningKey` ML-DSA-87
  members (`MlDsa87Algorithm`, `IsMlDsa87`, `IsLive`, `FromMlDsa87PublicKey`),
  `ProofMaxAge.IsUnlimited`.
- **Runtime.** Still `net8.0` and `net10.0`. `NSec.Cryptography` is replaced
  by `BouncyCastle.Cryptography` 2.7.0.

## Known gaps

Behaviors of the current server that a consumer of this SDK needs to plan
around:

- **License-key auth is off by default.** The server accepts an
  `Authorization: License <key>` credential only when the license's policy has
  `authentication_strategy` set to `LICENSE` or `MIXED` — and that column
  defaults to `TOKEN`. Against a default policy every call answers
  `401 LICENSE_NOT_ALLOWED` (`LicenseNotAllowedException`). That is a
  configuration precondition, not a transient failure: retrying or re-issuing
  the key will not help, the policy has to be changed. Suspended licenses
  (`401 LICENSE_SUSPENDED`) and expired licenses under a `REVOKE_ACCESS` policy
  (`401 LICENSE_EXPIRED`) are refused at the same front door, before any
  per-endpoint check runs.
- **19 of the 24 `ValidationCode` values are reachable.** `NotFound` is
  modeled but never emitted (the server returns HTTP 404 directly instead),
  and `Banned`, `ComponentsScopeMismatch`, `ChecksumScopeMismatch` and
  `VersionScopeMismatch` exist for forward-compatibility only. `TooManyUsers`
  (all three validate endpoints, `policy.max_users`), `HeartbeatDead` and
  `HeartbeatNotStarted` (a `Scope.Fingerprint` on a `require_heartbeat`
  policy) **are** reachable as of the API's audit patch, as are
  `EntitlementsMissing` and `FingerprintScopeMismatch` — see the next entry.
  `TooManyUses` was **removed entirely** (not just unreachable) by the
  entitlement-metering migration — the global per-license `uses`/`max_uses`
  counter it reported on no longer exists on the wire, replaced by named
  per-entitlement meters (`Kind`, `MaxValue`, `CurrentValue` — see
  [Entitlements and meters](#entitlements-and-meters)) and the
  `422 METER_LIMIT_EXCEEDED` error, mapped to `MeterLimitExceededException`.
- **`Scope`: six fields enforced, two rejected.** `Product`, `Policy`, `User`,
  `Environment`, `Entitlements` and `Fingerprint` all constrain validation.
  `Entitlements` takes entitlement **codes** (not the UUIDs the attach/detach
  bodies use), matched case-insensitively against the union of directly-attached
  and policy-inherited entitlements; `Fingerprint` matches any machine on the
  license regardless of heartbeat status. `Version` and `Checksum` are no longer
  ignored — sending either makes the server fail the entire validate call with
  `422 SCOPE_NOT_SUPPORTED`, so this SDK marks them `[Obsolete]` and never puts
  them on the wire. They are scheduled for removal in the next **major** — not
  the 2.1.0 minor that removed the phantom relationship ids, because their
  obsolete messages carried no removal notice through any shipped release. 2.1.0
  adds that notice; the removal follows it.
- **Machine `Memory` and `Disk` are MEGABYTES, not bytes.** The server stores
  and quota-checks these columns in megabytes. Reporting 16 GB as
  `17179869184` instead of `16384` inflates the license's running total by a
  factor of 1,048,576 and trips `MEMORY_LIMIT_EXCEEDED` on the next activation
  against that license.
- **Activation limits are enforced at creation time too**, not only by a later
  validation. `POST /machines` can fail with `422 MACHINE_LIMIT_EXCEEDED` /
  `CORE_` / `MEMORY_` / `DISK_LIMIT_EXCEEDED`, surfaced as
  `TamgaLimitExceededException` subclasses whose `EquivalentValidationCode`
  gives the matching `ValidationCode`. The create-time check runs through the
  policy's overage strategy, so under `ALLOW_ACCESS`/`ALLOW_1_25X_OVERAGE` the
  create still succeeds and the limit surfaces only at validate — which is why
  `ActivateMachineAsync` keeps its create→validate→rollback path as well.
- **An online deactivation with a licence key can be refused.** `DeleteMachineAsync` (`DELETE /machines/{id}`) made with
  `AuthTransport.License` can answer `422 TRANSFER_LIMIT_EXCEEDED` when the policy's `max_transfers_per_year` is used up (`0`
  refuses every licence-key deactivation). It surfaces as a `TamgaApiException` whose `Error.Code` is `TRANSFER_LIMIT_EXCEEDED`
  and is never swallowed; handle it where you let a user free a seat. The rollback inside `ActivateMachineAsync` of a machine
  that was never used is not charged by the server, so it needs no handling.
- **`GET /licenses/{id}/entitlements` cannot be paginated.** It returns a union
  of direct and policy-inherited rows, so the server ignores `page[after]` on
  this route; `limit` (max 100) is the only bound. `Page.NextCursor` is always
  `null` here, and a license with more than 100 effective entitlements cannot be
  enumerated in full — so a `false` from `HasEntitlementAsync` is authoritative
  only below that ceiling. Component listings are unaffected: their cursor
  genuinely works.
- **Quick-validate skips its `last_validated_at` write when the request carries
  an `Origin` header**, and the response is byte-identical either way.
  `AuthTransport.Cookie` is the one transport this SDK sends `Origin` on, so
  `QuickValidateAsync` transparently uses `POST .../actions/validate` instead
  when it is configured. A proxy that adds `Origin` to another transport
  defeats that; use `ValidateByIdAsync` if that is a risk.
- **A fresh policy can report enum strings that are not real variants**
  (`overage_strategy: "DENY_ACCESS"`, `heartbeat_resurrection_strategy:
  "NO_RESURRECTION"`). The server treats both as the no-restriction case, and
  so do this SDK's decoders — neither is surfaced as a distinct C# member,
  because that would imply a restriction the server does not apply.
- **`Policy.HeartbeatDuration` DOES drive the heartbeat window, and
  `HeartbeatScheduler` still does not adapt to it on its own.** The server uses
  `policy.heartbeat_duration` when it is set and falls back to 600 seconds only
  when it is null (`Policy::effective_heartbeat_duration_secs`; the culler
  measures against `COALESCE(p.heartbeat_duration, 600)`). Earlier releases of
  this SDK documented the window as a hardcoded 600s that ignored the policy —
  that was wrong. `DefaultInterval` is still ~1/3 of the 600s **fallback**, and
  on a policy with a shorter `heartbeat_duration` it pings too slowly and the
  machine lapses to `DEAD` between pings. What has changed is that you no longer
  have to find the right number yourself: `GetHeartbeatIntervalAsync(licenseId)`
  reads the governing policy and returns the matching interval, and
  `Policy.EffectiveHeartbeatDurationSeconds` applies the same 600s fallback the
  server does. **Pass an interval to the constructor** — the scheduler takes the
  value once and keeps it, so a policy changed later needs a new scheduler. A
  zero or negative interval falls back to `DefaultInterval` rather than throwing
  (`policy.heartbeat_duration` has no `CHECK` constraint server-side, so a
  hand-rolled window/3 can genuinely produce one); `Timeout.InfiniteTimeSpan`
  still means "never tick", as it always did.
- **You can also obtain the window without a policy read.** A checked-out
  `.machine` file, and now `GetMachineAsync`, both carry a read-backed
  `NextHeartbeatAt`, so `NextHeartbeatAt - LastHeartbeatAt` recovers the
  effective window. Two caveats: `next_heartbeat_at` is
  `last_heartbeat_at + window`, so it is `null` and the window unrecoverable
  until the machine has pinged at least once, and a value read out of a
  `.machine` file is a snapshot from the moment the file was issued, so a later
  policy change is not reflected in a file you already hold.
- **Do NOT derive the window from a ping response.** `CreateMachineAsync`,
  `PingHeartbeatAsync`, `ResetHeartbeatAsync` and `UpdateMachineAsync` return rows
  from statements that do not join `policies`, so their `NextHeartbeatAt` is
  computed against the 600s fallback whatever the policy says. Two responses for
  the same machine seconds apart can disagree, and the endpoint a scheduler
  naturally calls is the one that is wrong. `GetLicensePolicyAsync` and the
  read-backed machines above are the trustworthy sources.
- **"A write-backed response can never say `DEAD`" has one exception:
  `UpdateMachineAsync`.** The rule holds for the ping, the create and the reset
  because each of those writes `last_heartbeat_at` (or nulls it) and the status is
  then derived from the timestamp it just set. `PATCH /machines/{id}` touches no
  heartbeat column, so the status it reports is judged against a timestamp as old
  as it ever was, and `DEAD` is reachable from it. The discriminator is *which
  columns the write touched*, not the HTTP verb.
- **Whether `Machine.NextHeartbeatAt` reflects the real window depends on the
  route.** The value is derived from a window carried on the row, populated
  only when the loading query joined `policies`. `CreateMachineAsync`,
  `PingHeartbeatAsync` and `ResetHeartbeatAsync` return `INSERT`/`UPDATE …
  RETURNING` rows with no join, so their `NextHeartbeatAt` (and
  `HeartbeatStatus`) use the 600s fallback. The machine inside a `.machine`
  file from `CheckOutMachineAsync` **is** resolved through a joining query, so
  it carries the policy-derived value — reading
  `NextHeartbeatAt - LastHeartbeatAt` off a checked-out machine is the one way
  this SDK can observe the effective window.
- **No heartbeat-route response can report `HeartbeatStatus.Dead`, and no
  status ever stops the scheduler.** The durable rule, which survives new
  endpoints in a way a route list does not: a response the server builds off a
  **write** it just performed can never say `DEAD`, because the status is
  derived from the timestamp that write set. `ping-heartbeat` sets
  `last_heartbeat_at = NOW()` and so answers `ALIVE` or `RESURRECTED`;
  `CreateMachineAsync` leaves the column unset and `ResetHeartbeatAsync` nulls
  it, both giving `NOT_STARTED`; validation emits `HEARTBEAT_DEAD` only for a
  `Scope.Fingerprint` on a `require_heartbeat` policy, which is a read, not a
  heartbeat route. So an
  `if (status == Dead)` branch written against `HeartbeatScheduler` is
  unreachable code, and re-activation placed inside one never runs. The rule
  covers every status, not just `DEAD`: the loop ends on cancellation, on
  disposal, or on **`404 NOT_FOUND` from the ping** — surfaced on `Faulted` as
  `TamgaNotFoundException`. Hang re-activation off that and nothing else. The
  `Dead` event is kept (a machine-read method would make it live) but no
  heartbeat route can currently raise it.
- **A response built off a *read* can report `DEAD` — and three now reach you.**
  `CheckOutMachineAsync` yields a `.machine` file whose embedded machine is
  resolved server-side through a read query; `MachineFile.VerifyAndDecrypt`
  returns a `Machine` whose `HeartbeatStatus` is bound from that payload. So do
  `GetMachineAsync` and `ListMachinesAsync`, whose query joins `policies`. Even
  there it means only that the last ping is older
  than the window: the cull job early-returns unless `policy.require_heartbeat`
  is set, and that column defaults to `false`, so on a default policy **nothing
  is ever culled** and a machine can sit at `DEAD` indefinitely with its row and
  its seat still there. A later ping revives it.
- **The license and machine ids are flat signed attributes, not relationships.**
  No serializer emits a `relationships` object, but the server does send
  `policy_id`, `product_id`, `owner_id`, `group_id` and `environment_id` on a
  license and `license_id`, `policy_id`, `owner_id`, `group_id` and
  `environment_id` on a machine, next to `name` and `status`, and they are
  signed into every checkout file. `License.ProductId`/`PolicyId`/`OwnerId`/
  `GroupId`/`EnvironmentId` and `Machine.LicenseId`/`PolicyId`/… are mapped from
  those attributes. (2.1.0 removed `License.ProductId` and `Machine.LicenseId`
  after an audit that looked for a `relationships` object, found none and
  wrongly concluded the ids were never sent; they are back.) A pre-fix server
  may omit them on online responses — they are nullable there, and required on
  a verified file.
  `CreateMachineRequest.LicenseId` is a live request field and is unaffected.
- **`ResetHeartbeatAsync` and `GenerateOfflineProofAsync` always `403` on a
  license key.** Both are role-gated (admin / developer / product token /
  environment token, plus sales/support agents for proofs) rather than
  permission-gated, and the license-key role is not on either list — even though
  it holds `machine.proofs.generate`. `PingHeartbeatAsync` is permission-gated
  and works fine. This matters most for reset: it is the only server-side way to
  unstick a wedged heartbeat job, so an embedded client cannot self-recover.
- **`Policy.MaxMemory` and `Policy.MaxDisk` are absent from `GET` responses**
  even though both are enforced during validation, so they cannot be
  introspected client-side — only observed as `TooMuchMemory`/`TooMuchDisk`
  on a failed validation. They are modelled anyway and were deliberately kept
  when the phantom relationship ids were removed in 2.1.0: unlike those, these
  are real wire bindings on a type deserialized straight from `attributes`, so
  they start working with no SDK change the day the server's policy serializer
  projects the two columns it already has. Every one of the other 30 policy
  attributes the serializer emits is modelled; 14 of them were silently missing
  before.
- **`GetPolicyAsync` always `403`s on a license key; `GetLicensePolicyAsync` does
  not.** `GET /policies/{id}` is gated on the `policy.read` permission, which is
  not in the `LicenseToken` role's set — no policy setting turns it on.
  `GET /licenses/{id}/policy` returns the identical resource and is gated on
  `license.read`, which a license key does hold. Embedded clients want that one;
  `GetPolicyAsync` is for admin / developer / product-token / environment-token
  credentials, or when you hold a policy id and no license id.
- **The read routes are not scoped to the caller's own license, and neither are
  the machine writes.** `GET /licenses/{id}`, `GET /policies/{id}` and
  `GET /licenses/{id}/policy` check a permission plus the account on the verified
  credential, but not — unlike validate and check-out — that the id being read is
  the credential's own. A client holding one license key can therefore read every
  license in the account including each one's plaintext `key`. The same omission
  covers machines: `LicenseToken` holds `machine.read`, `machine.update` and
  `machine.delete`, and no machine route applies the per-license scope check, so a
  license key can `PATCH` or `DELETE` any machine in the account. This SDK cannot
  fix any of that; it is reported upstream. Do not expose these routes to an
  untrusted client, and do not build a UI that assumes a license key can only
  reach its own rows.
- **`policy.check_in_interval` is stored in the adverbial form**
  (`daily`/`weekly`/`monthly`/`yearly`), not the noun form this SDK's
  documentation previously claimed. The decoder accepts both, and an unknown
  value falls back to the shortest interval so a policy it cannot read is
  over-served rather than under-served. Read it together with
  `Policy.CheckInIntervalCount` — the period is `count × unit`.
- **There is no exact-match fingerprint filter on the machine collection.** The
  only fingerprint-aware query parameter is `filter[q]`, a case-insensitive
  substring search that also covers `name` and `hostname`.
  `FindMachineByFingerprintAsync` narrows with `filter[license]` plus the
  fingerprint as a search term and then re-checks equality client-side; anything
  that trusted the server's result set directly could return a machine whose
  hostname merely contained the fingerprint.
- **The unfiltered machine listing is account-wide, not license-scoped**, because
  no machine route applies the per-license scope check and `LicenseToken` holds
  `machine.read`. Pass `licenseId` to `ListMachinesAsync` whenever the answer is
  meant to be about one license — the server will not narrow it for you, and the
  machine resource carries no `license_id` to narrow it afterwards. This is why
  `FindMachineByFingerprintAsync` requires a license id rather than offering an
  account-wide convenience overload.
- **Nothing on the server deletes process rows.** The process reaper is not
  wired up, so a process row outlives the process it represents until a client
  removes it — and those rows count against `policy.max_processes`. Call
  `DeleteProcessAsync`, or set `ProcessHeartbeatScheduler.DeleteOnDispose`.
  Machines are different: they do get culled, but only when
  `policy.require_heartbeat` is set, which is not the default.
- **Checkout `includes` is always empty**, and each checkout mints a fresh
  certificate: the call is not idempotent.
- **`x-ratelimit-*` response headers ARE set, and are read back** — this README
  said the opposite until 2.1.0. The rate-limit middleware attaches all four
  (`limit`, `remaining`, `reset`, `window`) to the response it returns, on the
  request it lets through as well as on the `429` it refuses. Read them with
  `TamgaTransport.ReadRateLimitInfo(response)`. Two traps worth knowing:
  `reset` is an **absolute Unix time in seconds**, not a delay, so use
  `ResetAt`; and **absent is not exhausted** — a server with no rate limiter
  configured sets no headers at all, so check `IsPresent` before reading
  `Remaining` as a budget rather than concluding you have none left. This is
  independent of surviving a `429`, which the transport already handles on its
  own.
- **`GetHealthAsync` is a differential diagnostic, not just a ping.**
  `GET /v1/health` is exempt from two gates every other request passes: it is on
  the server's public-route list, so it needs no credential, and it skips the
  `Host`-header check. So if every ordinary call is failing with `403` and *"The
  Host header does not match any configured host"* while this one succeeds, the
  problem is the deployment's allowed-hosts configuration — not your token, not
  your account id, and not anything re-issuing credentials will fix. Note it is a
  liveness probe: the handler never touches the database, so a healthy answer
  does not promise licensing calls will work. Its body is a plain
  `{status, version, uptime_secs}` object, not a JSON:API document.
- **The machine `group` and `owner` sub-resources are not exposed.** Both need
  `groups` and `users` resource models that a licensing client has no use for.
  `/machines/{id}/components` and `/machines/{id}/processes` are both exposed.
- **Component and process REQUEST bodies are flat; their RESPONSES are not.**
  `POST /components` and `POST /processes` take `{machine_id, fingerprint, name,
  metadata}` at the root, unlike the enveloped `POST /machines` — that asymmetry
  is real and deliberate. It is request-only: every response on these routes is
  an ordinary JSON:API `{type, id, attributes}` document. Releases up to and
  including 2.0.x decoded those responses flat, so `CreateComponentAsync`,
  `CreateProcessAsync` and `PingProcessAsync` returned objects with empty ids and
  empty strings, and `ListComponentsAsync` returned the right number of blank
  components. Fixed; if you were working around it by re-fetching, you can stop.

## Documentation

- [tamga.sh](https://tamga.sh) — product documentation and the API reference.
- [`samples/`](samples/) — six runnable end-to-end console programs.
- [CONTRIBUTING.md](CONTRIBUTING.md) — local dev setup, build/test commands,
  coding standards.
- [SECURITY.md](SECURITY.md) — threat model and vulnerability reporting.
- XML doc comments ship in the package, so IntelliSense carries the
  per-endpoint notes inline.

## License

MIT — see [LICENSE](LICENSE).

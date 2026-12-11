using System.Text.Json.Nodes;

namespace Tamga.Sdk.Testing;

/// <summary>
/// The fixed identifiers and secrets the test builders use when an option is left unset, so a
/// licence file, a machine file and a proof built with defaults describe the same account,
/// licence, machine and fingerprint and verify together.
/// </summary>
/// <remarks>Test-only values. None of them is, or resembles, a real credential.</remarks>
public static class TestDefaults
{
    /// <summary>The default account id.</summary>
    public static readonly Guid AccountId = Guid.Parse("01936f3e-0000-7000-8000-00000000a001");

    /// <summary>The default licence id.</summary>
    public static readonly Guid LicenseId = Guid.Parse("01936f3e-0000-7000-8000-00000000b001");

    /// <summary>The default policy id.</summary>
    public static readonly Guid PolicyId = Guid.Parse("01936f3e-0000-7000-8000-00000000c001");

    /// <summary>The default product id.</summary>
    public static readonly Guid ProductId = Guid.Parse("01936f3e-0000-7000-8000-00000000d001");

    /// <summary>The default machine id.</summary>
    public static readonly Guid MachineId = Guid.Parse("01936f3e-0000-7000-8000-00000000e001");

    /// <summary>The default licence key. It keys the encrypted file formats, so a wrong key in a test fails authentication.</summary>
    public const string LicenseKey = "TEST-ONLY-LICENSE-KEY-0001";

    /// <summary>The default machine fingerprint.</summary>
    public const string Fingerprint = "test-only-fingerprint-0001";

    /// <summary>How long a built file stays valid when <see cref="TestFileOptions.ExpiresAt"/> is unset: one hour.</summary>
    public static readonly TimeSpan Ttl = TimeSpan.FromHours(1);
}

/// <summary>
/// The signed claims (<c>meta</c>) every licence file and machine file carries, shared by
/// <see cref="TestLicenseOptions"/> and <see cref="TestMachineOptions"/>. <b>Test only.</b>
/// </summary>
public abstract record TestFileOptions
{
    /// <summary>The licence key. For an encrypted file it derives the AES key, and a plain file is checked against it on verification.</summary>
    public string LicenseKey { get; init; } = TestDefaults.LicenseKey;

    /// <summary>The signed <c>iat</c>; the current time when unset.</summary>
    public DateTimeOffset? IssuedAt { get; init; }

    /// <summary>How long after <see cref="IssuedAt"/> the file expires, when <see cref="ExpiresAt"/> and <see cref="NeverExpires"/> are unset. Defaults to <see cref="TestDefaults.Ttl"/>.</summary>
    public TimeSpan Ttl { get; init; } = TestDefaults.Ttl;

    /// <summary>The signed <c>exp</c>, overriding <see cref="Ttl"/>. Set it in the past to build an expired file.</summary>
    public DateTimeOffset? ExpiresAt { get; init; }

    /// <summary>Omit <c>exp</c> altogether, as a checkout made without a <c>ttl</c> does.</summary>
    public bool NeverExpires { get; init; }

    /// <summary>The signed <c>jti</c>; a random GUID when unset.</summary>
    public string? Jti { get; init; }

    /// <summary>The signed <c>kid</c>; the signing key's own id when unset. Override it to test how a file naming a foreign key is treated.</summary>
    public string? KeyId { get; init; }

    /// <summary>
    /// A last-step hook over the whole payload (<c>data</c> and <c>meta</c>), for shapes the typed
    /// options cannot express: remove a field, add an unknown one, change a type.
    /// </summary>
    public Action<JsonObject>? Customize { get; init; }
}

/// <summary>What to put in a test licence file payload. Every member has a default; set only what the test cares about. <b>Test only.</b></summary>
public sealed record TestLicenseOptions : TestFileOptions
{
    /// <summary>The licence resource id.</summary>
    public Guid LicenseId { get; init; } = TestDefaults.LicenseId;

    /// <summary>The signed <c>policy_id</c> attribute.</summary>
    public Guid PolicyId { get; init; } = TestDefaults.PolicyId;

    /// <summary>The signed <c>product_id</c> attribute.</summary>
    public Guid ProductId { get; init; } = TestDefaults.ProductId;

    /// <summary>The licence <c>name</c> attribute; omitted when unset.</summary>
    public string? Name { get; init; }

    /// <summary>Whether the licence is suspended.</summary>
    public bool Suspended { get; init; }

    /// <summary>The entitlement codes the licence holds. Empty by default.</summary>
    public IReadOnlyList<string> Entitlements { get; init; } = [];

    /// <summary>The licence's own expiry (the <c>expiry</c> attribute), distinct from the file's <c>exp</c>; omitted when unset.</summary>
    public DateTimeOffset? Expiry { get; init; }
}

/// <summary>What to put in a test machine file payload. Every member has a default. <b>Test only.</b></summary>
public sealed record TestMachineOptions : TestFileOptions
{
    /// <summary>The machine resource id.</summary>
    public Guid MachineId { get; init; } = TestDefaults.MachineId;

    /// <summary>The <c>license_id</c> attribute: the licence the machine belongs to.</summary>
    public Guid LicenseId { get; init; } = TestDefaults.LicenseId;

    /// <summary>The <c>policy_id</c> attribute.</summary>
    public Guid PolicyId { get; init; } = TestDefaults.PolicyId;

    /// <summary>The machine fingerprint. For an encrypted file it is the HKDF <c>info</c>, so the file opens only for this fingerprint.</summary>
    public string Fingerprint { get; init; } = TestDefaults.Fingerprint;

    /// <summary>The machine <c>name</c> attribute.</summary>
    public string Name { get; init; } = "test-machine";
}

/// <summary>What to put in a test <c>v3.</c> offline proof payload. Every member has a default. <b>Test only.</b></summary>
public sealed record TestProofOptions
{
    /// <summary>The account the proof was issued for.</summary>
    public Guid AccountId { get; init; } = TestDefaults.AccountId;

    /// <summary>The machine the proof was issued for.</summary>
    public Guid MachineId { get; init; } = TestDefaults.MachineId;

    /// <summary>The fingerprint the proof names.</summary>
    public string Fingerprint { get; init; } = TestDefaults.Fingerprint;

    /// <summary>The licence id.</summary>
    public Guid LicenseId { get; init; } = TestDefaults.LicenseId;

    /// <summary>The licence's policy id.</summary>
    public Guid PolicyId { get; init; } = TestDefaults.PolicyId;

    /// <summary>The licence's product id.</summary>
    public Guid ProductId { get; init; } = TestDefaults.ProductId;

    /// <summary>Whether the signed licence state is suspended.</summary>
    public bool Suspended { get; init; }

    /// <summary>The licence <c>status</c> the proof states. <c>active</c> by default.</summary>
    public string Status { get; init; } = "active";

    /// <summary>The licence's own expiry as the proof states it; <c>null</c> (never expires) when unset.</summary>
    public DateTimeOffset? Expiry { get; init; }

    /// <summary>The signed <c>iat</c>; the current time when unset.</summary>
    public DateTimeOffset? IssuedAt { get; init; }

    /// <summary>The signed <c>kid</c>; the signing key's own id when unset.</summary>
    public string? KeyId { get; init; }

    /// <summary>The signed <c>dataset</c> (a verifier-chosen nonce, for instance). An empty object when unset, as the server sends it.</summary>
    public JsonNode? Dataset { get; init; }

    /// <summary>A last-step hook over the whole payload, for shapes the typed options cannot express.</summary>
    public Action<JsonObject>? Customize { get; init; }
}

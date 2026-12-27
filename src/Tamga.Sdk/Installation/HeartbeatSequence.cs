using System.Security.Cryptography;
using Tamga.Sdk.Models;

namespace Tamga.Sdk;

/// <summary>
/// The sequence a machine presents with each heartbeat. The server advances it on every ping, so two
/// copies of one installation fall out of step and are noticed.
/// </summary>
/// <remarks>
/// The latest value is stored with the <see cref="InstallationIdentity"/> before the ping returns. The boot
/// nonce sent with it is random per process and is never stored. Pings through one instance run one at a
/// time, so two of them never present the same value by accident.
/// </remarks>
public sealed class HeartbeatSequence
{
    // One per process, not per instance: two values from one process would read as two copies running.
    internal static readonly string Boot = Convert.ToBase64String(RandomNumberGenerator.GetBytes(18)).Replace('+', '-').Replace('/', '_');

    private readonly InstallationIdentity _identity;

    internal HeartbeatSequence(InstallationIdentity identity) => _identity = identity;

    internal SemaphoreSlim Gate { get; } = new(1, 1);

    /// <summary>The value to present for <paramref name="machineId"/>: <see langword="null"/> before its first ping.</summary>
    internal string? ValueFor(Guid machineId)
    {
        var record = _identity.Read();
        return record.MachineId == machineId ? record.Sequence : null;
    }

    internal void Save(Guid machineId, string sequence) => _identity.SaveSequence(machineId, sequence);
}

/// <summary>What the server made of the heartbeat sequence it was given.</summary>
public enum HeartbeatSequenceStatus
{
    /// <summary>A value this SDK does not know.</summary>
    Unrecognized,

    /// <summary><c>ENROLLED</c>: the first sequence for this machine.</summary>
    Enrolled,

    /// <summary><c>OK</c>: the value was the current one.</summary>
    Ok,

    /// <summary><c>DUPLICATE</c>: the value was the one before the last advance (a retry, or a second copy).</summary>
    Duplicate,

    /// <summary><c>REGRESSED</c>: the value is older; the machine is at least suspected of being cloned.</summary>
    Regressed,

    /// <summary><c>UNKNOWN</c>: the value was never issued; the machine is at least suspected of being cloned.</summary>
    Unknown,

    /// <summary><c>RESET</c>: no value was sent although the machine has one (the stored value was lost).</summary>
    Reset,
}

/// <summary>The answer to a heartbeat that carried a sequence.</summary>
public sealed record HeartbeatPing
{
    /// <summary>The machine after the ping.</summary>
    public required Machine Machine { get; init; }

    /// <summary>The server's verdict on the sequence, or <see langword="null"/> when the server sent none (it predates sequences).</summary>
    public HeartbeatSequenceStatus? SequenceStatus { get; init; }

    internal static HeartbeatSequenceStatus ParseStatus(string value) => value switch
    {
        "ENROLLED" => HeartbeatSequenceStatus.Enrolled,
        "OK" => HeartbeatSequenceStatus.Ok,
        "DUPLICATE" => HeartbeatSequenceStatus.Duplicate,
        "REGRESSED" => HeartbeatSequenceStatus.Regressed,
        "UNKNOWN" => HeartbeatSequenceStatus.Unknown,
        "RESET" => HeartbeatSequenceStatus.Reset,
        _ => HeartbeatSequenceStatus.Unrecognized,
    };
}

using System.Buffers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Tamga.Sdk.Offline;

namespace Tamga.Sdk;

/// <summary>
/// An identity that belongs to this installation's data rather than to its hardware, for containers,
/// virtual machines and other places where no hardware identifier is stable.
/// </summary>
/// <remarks>
/// <para>
/// A random installation id is generated once and kept in the storage you supply, together with the
/// latest heartbeat sequence, so a copy of the application's data carries both (which is how the
/// server can notice a clone). Activate with <see cref="Fingerprint"/> through the
/// <see cref="TamgaClient.ActivateInstallationAsync(InstallationIdentity, Models.CreateMachineRequest, bool, CancellationToken)"/>
/// methods and ping with <see cref="HeartbeatSequence"/>.
/// </para>
/// <para>
/// One record keeps a sequence per machine (the 16 most recently pinged). Create <b>one identity object per
/// process</b>. Several processes may share an identity only through shared storage whose lock really excludes
/// the others: each ping holds that lock from reading the sequence to storing the new one. Copies of the record
/// are what the server detects.
/// </para>
/// <para>
/// The storage is the offline activator's <see cref="IOfflineStateBackend"/> interface, but it must be a
/// <b>separate store</b> from the activator's: each keeps one record of its own format. For a file, use
/// <see cref="FileOfflineStateBackend.ForInstallationIdentity(string)"/>. The record is not secret
/// enough to encrypt, but whoever can copy it can copy the identity.
/// </para>
/// </remarks>
public sealed class InstallationIdentity
{
    internal const string SchemeName = "tamga-install-v1";
    internal const string SourceName = "installation-id";
    private const int MaxRecordBytes = 8192;
    private const int MaxMachines = 16;

    private InstallationIdentity(IOfflineStateBackend storage, string installationId)
    {
        Storage = storage;
        InstallationId = installationId;
        Fingerprint = ComputeFingerprint(installationId);
        HeartbeatSequence = new HeartbeatSequence(this);
    }

    /// <summary>The installation id: a lower-case version 4 UUID string.</summary>
    public string InstallationId { get; }

    /// <summary>The machine fingerprint derived from <see cref="InstallationId"/>.</summary>
    public string Fingerprint { get; }

    /// <summary>The heartbeat sequence kept with this identity.</summary>
    public HeartbeatSequence HeartbeatSequence { get; }

    internal IOfflineStateBackend Storage { get; }

    /// <summary>Loads the stored identity, or generates and stores a new one.</summary>
    /// <param name="storage">Where the identity record is kept.</param>
    /// <exception cref="ArgumentNullException"><paramref name="storage"/> is <see langword="null"/>.</exception>
    /// <exception cref="InstallationIdentityException">
    /// The stored record is not an identity record. It is never overwritten: a silently regenerated id would be
    /// a new machine on the license.
    /// </exception>
    public static InstallationIdentity LoadOrCreate(IOfflineStateBackend storage)
    {
        ArgumentNullException.ThrowIfNull(storage);
        using var storeLock = Guard(storage.AcquireLock);

        if (Guard(storage.Load) is { } blob)
        {
            return new InstallationIdentity(storage, Parse(blob).InstallationId);
        }

        var id = NewInstallationId();
        Guard(() => storage.Store(Write(new Record(id, []))));
        return new InstallationIdentity(storage, id);
    }

    /// <summary>Lower-case hex of <c>SHA-256("tamga-install-v1:" + installationId)</c>.</summary>
    /// <param name="installationId">The installation id, exactly as stored.</param>
    public static string ComputeFingerprint(string installationId)
    {
        ArgumentException.ThrowIfNullOrEmpty(installationId);
        var digest = SHA256.HashData(Encoding.ASCII.GetBytes($"{SchemeName}:{installationId}"));
        return Convert.ToHexString(digest).ToLowerInvariant();
    }

    /// <summary>Takes the store's lock off the calling thread, so the wait honours cancellation.</summary>
    internal async Task<IDisposable> AcquireLockAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var acquire = Task.Run(() => Guard(Storage.AcquireLock), CancellationToken.None);
        try
        {
            return await acquire.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // The wait is abandoned, not the attempt: whatever it takes later is given straight back.
            _ = acquire.ContinueWith(
                late =>
                {
                    if (late.IsCompletedSuccessfully)
                    {
                        late.Result.Dispose();
                    }
                    else
                    {
                        _ = late.Exception;
                    }
                },
                CancellationToken.None,
                TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);
            throw;
        }
    }

    /// <summary>The stored sequence for a machine. The caller holds the store's lock.</summary>
    internal string? SequenceFor(Guid machineId) =>
        Read().Machines.FirstOrDefault(entry => entry.MachineId == machineId).Sequence;

    /// <summary>Stores a machine's sequence. The caller holds the store's lock.</summary>
    internal void SaveSequence(Guid machineId, string sequence)
    {
        var machines = Read().Machines.Where(entry => entry.MachineId != machineId).Append((machineId, sequence)).TakeLast(MaxMachines);
        Guard(() => Storage.Store(Write(new Record(InstallationId, [.. machines]))));
    }

    private Record Read()
    {
        var blob = Guard(Storage.Load)
            ?? throw new InstallationIdentityException("The stored installation identity is gone.");
        var record = Parse(blob);
        if (!string.Equals(record.InstallationId, InstallationId, StringComparison.Ordinal))
        {
            throw new InstallationIdentityException("The stored installation identity was replaced.");
        }

        return record;
    }

    private static T Guard<T>(Func<T> storageCall)
    {
        try
        {
            return storageCall();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or StateTamperedException)
        {
            throw new InstallationIdentityException("The installation identity storage failed.", ex);
        }
    }

    private static void Guard(Action storageCall) => Guard(() =>
    {
        storageCall();
        return true;
    });

    private static string NewInstallationId()
    {
        var bytes = RandomNumberGenerator.GetBytes(16);
        bytes[6] = (byte)((bytes[6] & 0x0F) | 0x40);
        bytes[8] = (byte)((bytes[8] & 0x3F) | 0x80);
        var hex = Convert.ToHexString(bytes).ToLowerInvariant();
        return $"{hex[..8]}-{hex[8..12]}-{hex[12..16]}-{hex[16..20]}-{hex[20..]}";
    }

    private static byte[] Write(Record record)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteNumber("v", 1);
            writer.WriteString("installation_id", record.InstallationId);
            if (record.Machines.Length > 0)
            {
                writer.WriteStartObject("machines");
                foreach (var (machineId, sequence) in record.Machines)
                {
                    writer.WriteString(machineId.ToString(), sequence);
                }

                writer.WriteEndObject();
            }

            writer.WriteEndObject();
        }

        return buffer.WrittenSpan.ToArray();
    }

    private static Record Parse(byte[] blob)
    {
        const string Damaged = "The stored record is not an installation identity.";
        if (blob.Length is 0 or > MaxRecordBytes)
        {
            throw new InstallationIdentityException(Damaged);
        }

        try
        {
            using var document = JsonDocument.Parse(blob);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object
                || root.GetProperty("v").GetInt32() != 1
                || root.GetProperty("installation_id").GetString() is not { } id
                || !Guid.TryParseExact(id, "D", out _))
            {
                throw new InstallationIdentityException(Damaged);
            }

            var machines = new List<(Guid MachineId, string Sequence)>();
            // The single-pair form written before the record kept one sequence per machine.
            if (root.TryGetProperty("machine_id", out var machine) && root.TryGetProperty("sequence", out var single))
            {
                machines.Add((machine.GetGuid(), single.GetString() ?? throw new InstallationIdentityException(Damaged)));
            }

            if (root.TryGetProperty("machines", out var map))
            {
                foreach (var entry in map.EnumerateObject())
                {
                    machines.Add((Guid.Parse(entry.Name), entry.Value.GetString() ?? throw new InstallationIdentityException(Damaged)));
                }
            }

            return new Record(id, [.. machines]);
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or KeyNotFoundException or FormatException)
        {
            throw new InstallationIdentityException(Damaged, ex);
        }
    }

    private sealed record Record(string InstallationId, (Guid MachineId, string Sequence)[] Machines);
}

/// <summary>The stored installation identity cannot be used.</summary>
public sealed class InstallationIdentityException : Exception
{
    /// <summary>Creates the exception.</summary>
    /// <param name="message">What is wrong.</param>
    /// <param name="innerException">The underlying parse failure, if any.</param>
    public InstallationIdentityException(string message, Exception? innerException = null)
        : base(message, innerException)
    {
    }
}

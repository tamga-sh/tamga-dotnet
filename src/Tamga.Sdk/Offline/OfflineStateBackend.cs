namespace Tamga.Sdk.Offline;

/// <summary>
/// Stores the one sealed offline-state record of an (account, product). The record is opaque, already encrypted and
/// authenticated bytes: a backend only has to keep them and give them back.
/// </summary>
/// <remarks>
/// <para>
/// The default is <see cref="FileOfflineStateBackend"/>. An application can plug in the operating system's keychain
/// (or any other store) by implementing this interface; a store the user cannot copy or restore from a backup closes
/// the "restore an older state file" gap that a plain file leaves open (see the README, "Offline activation").
/// </para>
/// <para>
/// Every change of the record is a read-modify-write: the activator takes <see cref="AcquireLock"/>, loads the record again,
/// changes it and stores it before it lets go, so two activators (in one process or in two) sharing one store never lose
/// each other's update.
/// </para>
/// </remarks>
public interface IOfflineStateBackend
{
    /// <summary>Returns the stored record, or <see langword="null"/> when nothing has been stored yet.</summary>
    /// <exception cref="StateTamperedException">The stored entry is not a usable record (oversize, not a regular file, a symbolic link).</exception>
    public byte[]? Load();

    /// <summary>Replaces the record. It must be atomic: after a crash a later <see cref="Load"/> returns the old record or the new one, never a mixture.</summary>
    public void Store(byte[] data);

    /// <summary>
    /// Takes the store's exclusive lock and returns the handle that gives it up again. The lock must exclude every other
    /// holder, in this process and in others, until it is disposed; a backend whose store only one process can reach may use
    /// its own mutex (the in-memory backend does). The activator never takes it twice at once.
    /// </summary>
    /// <remarks>
    /// Not re-entrant: a caller that already holds the lock must not take it again (the file backend would wait out its bound, the
    /// memory backend would wait forever). The handle must be releasable from <b>any</b> thread: a heartbeat with a sequence
    /// holds it across its request and may dispose it on another thread than took it, so a <c>Mutex</c> or <c>Monitor</c>
    /// cannot back it (use a semaphore, or a lock on a file or a row). May block: the file backend waits up to 10 seconds for another holder. Read-only calls of the activator do not take it.
    /// </remarks>
    /// <exception cref="IOException">The lock could not be taken (it stayed taken past the backend's bound, or the store cannot lock).</exception>
    /// <exception cref="UnauthorizedAccessException">The store is not writable by this account.</exception>
    public IDisposable AcquireLock();
}

/// <summary>
/// Keeps the record in memory only. For tests and examples: a real application loses its trusted-time mark with the
/// process. Safe for concurrent use.
/// </summary>
public sealed class MemoryOfflineStateBackend : IOfflineStateBackend
{
    private readonly object _gate = new();
    private readonly SemaphoreSlim _writers = new(1, 1);
    private byte[]? _data;

    /// <inheritdoc/>
    public IDisposable AcquireLock()
    {
        _writers.Wait();
        return new Releaser(_writers);
    }

    /// <inheritdoc/>
    public byte[]? Load()
    {
        lock (_gate)
        {
            return (byte[]?)_data?.Clone();
        }
    }

    /// <inheritdoc/>
    public void Store(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);
        lock (_gate)
        {
            _data = (byte[])data.Clone();
        }
    }

    // A semaphore, not a monitor: the lock may be let go from another thread than the one that took it (an async caller).
    private sealed class Releaser(SemaphoreSlim writers) : IDisposable
    {
        private int _released;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _released, 1) == 0)
            {
                writers.Release();
            }
        }
    }
}

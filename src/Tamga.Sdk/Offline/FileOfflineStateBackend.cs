using System.Diagnostics;
using System.Formats.Tar;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;

namespace Tamga.Sdk.Offline;

/// <summary>
/// Keeps the record in one file in a directory it owns. A write goes to a temporary file in the same directory, is
/// flushed to disk, and is renamed over the record, so an interrupted write leaves the previous record intact; leftover
/// temporary files of an interrupted write (older than a minute) are removed by the next <see cref="Store"/>.
/// </summary>
/// <remarks>
/// <para>
/// On Unix the file mode is 0600 and a directory this backend creates is 0700; a directory that already exists is
/// never re-chmodded (its mode is the caller's). On Windows the directory's ACL applies. A write succeeds once the
/// rename has landed. Managed .NET cannot fsync a directory, so durability of the rename itself is the file system's
/// (journalling file systems make it durable); the file's own contents are flushed before the rename. On Windows a rename that
/// fails transiently with access-denied or a sharing violation (a virus scanner or indexer holding the target) is
/// retried 5 times, 50 ms apart.
/// </para>
/// <para>
/// A directory or other non-regular entry at the state path is damage (<see cref="StateTamperedException"/> on
/// <see cref="Load"/>) that the backend never deletes: <see cref="Store"/> names the path and asks for its removal.
/// A symbolic link, a directory, a handle that cannot seek and anything over 2 MiB is refused when read. Only the opened
/// handle is judged: a record that a concurrent <see cref="Store"/> renamed over the old one is read, not reported as
/// tampering. Managed .NET cannot open a path without following links or without blocking, so a named pipe planted at the
/// path can still block a <see cref="Load"/>; the directory this backend owns is private (0700) for that reason.
/// </para>
/// <para>
/// <see cref="AcquireLock"/> holds an exclusive lock on <c>offline-state.lock</c> for as long as its handle lives (an open file
/// with no sharing, plus a byte lock where the platform has one), so nothing is left behind by a crash and there is no stale
/// lock to break. A lock that stays taken for 10 seconds is an <see cref="IOException"/>. Two cautions: .NET switches the
/// open-file lock off when the environment variable <c>DOTNET_SYSTEM_IO_DISABLEFILELOCKING</c> is set, and a network or FUSE file
/// system that cannot lock gives no exclusion (the byte lock fails loudly on most; the open-file lock on macOS does not). Put the
/// state directory on a local disk. On Windows a lock file that was deleted while another process still has it open (delete
/// pending) cannot be opened and surfaces as <see cref="UnauthorizedAccessException"/> until that process lets go.
/// </para>
/// </remarks>
public sealed class FileOfflineStateBackend : IOfflineStateBackend
{
    internal const string StateFileName = "offline-state-dotnet-v1.bin";
    internal const string LockFileName = "offline-state.lock";
    internal static readonly TimeSpan DefaultLockTimeout = TimeSpan.FromSeconds(10);
    internal static readonly TimeSpan LockRetryDelay = TimeSpan.FromMilliseconds(20);
    internal const int MaxStateFileBytes = 2 << 20;
    internal const int RenameAttempts = 5;
    internal static readonly TimeSpan RenameRetryDelay = TimeSpan.FromMilliseconds(50);
    internal static readonly TimeSpan StaleTempAge = TimeSpan.FromMinutes(1);
    private const string TempPrefix = ".state-";
    private const string TempSuffix = ".tmp";

    internal const string IdentityFileName = "installation-identity-dotnet-v1.bin";
    internal const string IdentityLockFileName = "installation-identity.lock";

    private string _stateFileName = StateFileName;
    private string _lockFileName = LockFileName;
    private readonly string _directory;
    private readonly TimeProvider _time;
    private readonly Action<TimeSpan> _sleep;
    private readonly Func<bool> _isWindows;
    private readonly Action<string, string> _move;
    private readonly Action<FileStream> _lockByte;

    /// <summary>Creates a backend that stores its record in <paramref name="directory"/>. Nothing is touched on disk: the directory is created by the first <see cref="Store"/>.</summary>
    /// <exception cref="OfflineConfigurationException"><paramref name="directory"/> is empty.</exception>
    public FileOfflineStateBackend(string directory)
        : this(directory, TimeProvider.System, Thread.Sleep, OperatingSystem.IsWindows, null, null)
    {
    }

    internal FileOfflineStateBackend(string directory, TimeProvider time, Action<TimeSpan> sleep, Func<bool> isWindows, Action<string, string>? move = null, Action<FileStream>? lockByte = null)
    {
        if (string.IsNullOrWhiteSpace(directory))
        {
            throw new OfflineConfigurationException("The state directory is empty.");
        }

        _directory = Path.GetFullPath(directory);
        _time = time;
        _sleep = sleep;
        _isWindows = isWindows;
        _move = move ?? ((from, to) => File.Move(from, to, overwrite: true));
        _lockByte = lockByte ?? LockByte;
    }

    /// <summary>
    /// A backend for an <see cref="InstallationIdentity"/> record in <paramref name="directory"/>. It uses its own
    /// file and lock, so it may share a directory with the activator's store.
    /// </summary>
    /// <param name="directory">The directory, typically on the application's persistent volume.</param>
    /// <exception cref="OfflineConfigurationException"><paramref name="directory"/> is empty.</exception>
    public static FileOfflineStateBackend ForInstallationIdentity(string directory) =>
        new(directory) { _stateFileName = IdentityFileName, _lockFileName = IdentityLockFileName, LockWait = IdentityLockWait };

    // A heartbeat holds the identity lock across its request, retries included.
    private static readonly TimeSpan IdentityLockWait = TimeSpan.FromMinutes(2);

    internal TimeSpan LockWait { get; init; } = DefaultLockTimeout;

    /// <summary>Runs between <see cref="Load"/>'s look at the path and its open: where a test lets a writer replace the file.</summary>
    internal Action? AfterLook { get; init; }

    /// <summary>Asks whether an empty entry is a regular file (default: the tar writer's typing). A seam for tests.</summary>
    internal Func<string, bool>? TypeProbe { get; init; }

    /// <summary>Opens the state file for reading (default: a shared read-only open). A seam for tests of an I/O failure on open.</summary>
    internal Func<string, SafeFileHandle>? Opener { get; init; }

    private static SafeFileHandle OpenForRead(string path) =>
        File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, FileOptions.SequentialScan);

    /// <summary>The path of the state file.</summary>
    public string StatePath => Path.Combine(_directory, _stateFileName);

    /// <summary>
    /// Where the default backend keeps the record: Linux <c>$XDG_DATA_HOME/tamga/&lt;account&gt;/&lt;product&gt;</c> (falling
    /// back to <c>~/.local/share</c>), macOS <c>~/Library/Application Support/tamga/...</c>, Windows
    /// <c>%LOCALAPPDATA%\tamga\...</c>. iOS and Android have no default: pass a directory (on Android, the app's
    /// no-backup files directory, so a backup restore cannot bring an old record back).
    /// </summary>
    /// <exception cref="OfflineConfigurationException">This platform has no default directory, or the environment names none.</exception>
    public static string DefaultDirectory(Guid accountId, Guid productId) =>
        DefaultDirectory(
            OperatingSystem.IsWindows() ? "windows" : OperatingSystem.IsMacOS() ? "macos" : OperatingSystem.IsIOS() ? "ios" : OperatingSystem.IsAndroid() ? "android" : "linux",
            Environment.GetEnvironmentVariable,
            () => Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            accountId.ToString("D"),
            productId.ToString("D"));

    internal static string DefaultDirectory(string os, Func<string, string?> getenv, Func<string> home, string accountId, string productId)
    {
        var sub = Path.Combine("tamga", accountId, productId);
        switch (os)
        {
            case "ios":
            case "android":
                throw new OfflineConfigurationException($"{os} has no default state directory: pass one (on Android, the app's no-backup files directory).");
            case "windows":
                return getenv("LOCALAPPDATA") is { Length: > 0 } local
                    ? Path.Combine(local, sub)
                    : throw new OfflineConfigurationException("LOCALAPPDATA is not set: pass a state directory.");
        }

        if (os != "macos" && getenv("XDG_DATA_HOME") is { Length: > 0 } xdg && Path.IsPathRooted(xdg))
        {
            return Path.Combine(xdg, sub);
        }

        var userHome = home();
        if (string.IsNullOrEmpty(userHome))
        {
            throw new OfflineConfigurationException("There is no home directory: pass a state directory.");
        }

        return os == "macos"
            ? Path.Combine(userHome, "Library", "Application Support", sub)
            : Path.Combine(userHome, ".local", "share", sub);
    }

    /// <inheritdoc/>
    public byte[]? Load()
    {
        var info = new FileInfo(StatePath);
        switch (Entry.KindOf(info, TypeProbe, Opener))
        {
            case EntryKind.Missing:
                return null;
            case EntryKind.Regular:
                break;
            default:
                throw new StateTamperedException("the state path is not a regular file");
        }

        // The path was judged above only to refuse what must never be opened (a link, a directory, a pipe, a device).
        // Everything after is judged on the opened handle alone: the earlier look is never compared with it, so a file that a
        // concurrent Store legitimately renamed over the record in between is read, not reported as tampering. (FileShare.Delete
        // lets a writer's rename replace the file while this handle is open on Windows.)
        AfterLook?.Invoke();
        using var handle = (Opener ?? OpenForRead)(StatePath);
        using var stream = new FileStream(handle, FileAccess.Read, bufferSize: 1, isAsync: false);
        RequireSeekable(stream, () => new StateTamperedException("the state path is not a regular file"));

        using var record = new MemoryStream();
        var chunk = new byte[8192];
        int read;
        while ((read = stream.Read(chunk)) > 0)
        {
            if (record.Length + read > MaxStateFileBytes)
            {
                throw new StateTamperedException($"the state file is larger than {MaxStateFileBytes} bytes");
            }

            record.Write(chunk, 0, read);
        }

        return record.ToArray();
    }

    /// <inheritdoc/>
    public void Store(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);

        CreateDirectory();
        // A symbolic link at the path is replaced by the rename below (the link itself, never its target), which is how a
        // planted one is recovered from. A directory or any other entry that is not a file is never touched.
        if (Entry.KindOf(new FileInfo(StatePath), TypeProbe, Opener) is EntryKind.Directory or EntryKind.Other)
        {
            throw new IOException($"The offline state path {StatePath} is not a file. Remove it and try again: this SDK never deletes it.");
        }

        SweepStaleTemps();
        var temp = Path.Combine(_directory, TempPrefix + Convert.ToHexString(RandomNumberGenerator.GetBytes(8)).ToLowerInvariant() + TempSuffix);
        try
        {
            WriteTemp(temp, data);
            RetryRename(() => _move(temp, StatePath));
        }
        catch
        {
            TryDelete(temp);
            throw;
        }
    }

    /// <inheritdoc/>
    public IDisposable AcquireLock()
    {
        CreateDirectory();
        var path = Path.Combine(_directory, _lockFileName);
        var deadline = Stopwatch.GetTimestamp() + (long)(Stopwatch.Frequency * LockWait.TotalSeconds);
        while (true)
        {
            RequireNotLinkOrDirectory(path);
            FileStream? stream = null;
            try
            {
                // Everything about the lock file is judged on this one handle: opening and closing the path anywhere else while
                // a lock is held would, on POSIX, drop the byte locks this process holds on it.
                stream = OpenLockFile(path);
                RequireSeekable(stream, () => new IOException(NotRegularLockFile(path)));

                // The path is looked at again (by attributes only: opening it a second time and closing that handle would drop the
                // byte locks this process holds on the file) so a link swapped in after the first look is not taken for the file.
                RequireNotLinkOrDirectory(path);

                try
                {
                    _lockByte(stream);
                }
                catch (IOException ex) when (!IsBusy(ex))
                {
                    // Not another holder: a file system that has no byte locks (or runs out of them). Failing closed beats
                    // changing the record unprotected, and retrying would not help.
                    throw new IOException($"The file system of {_directory} cannot lock {_lockFileName}, so the offline state cannot be changed safely.", ex);
                }

                return stream;
            }
            catch (Exception ex) when (IsBusy(ex))
            {
                stream?.Dispose();
                if (Stopwatch.GetTimestamp() >= deadline)
                {
                    throw new IOException($"The offline state lock {path} stayed taken for {LockWait.TotalSeconds} seconds.", ex);
                }

                _sleep(LockRetryDelay);
            }
            catch (Exception ex) when (ex is NotSupportedException or PlatformNotSupportedException)
            {
                stream?.Dispose();
                throw new IOException($"The file system of {_directory} cannot lock {_lockFileName}, so the offline state cannot be changed safely.", ex);
            }
            catch
            {
                stream?.Dispose();
                throw;
            }
        }
    }

    // Another holder: the open with no sharing (flock on Unix, a sharing violation on Windows) or the byte lock refused for now.
    // .NET puts the operating system's own code in IOException.HResult: the errno on Unix, a Win32 code wrapped as 0x8007xxxx on
    // Windows. Anything else is not worth waiting for.
    internal static readonly int WouldBlock = OperatingSystem.IsMacOS() ? 35 : 11;
    internal const int Win32SharingViolation = unchecked((int)0x80070020);
    internal const int Win32LockViolation = unchecked((int)0x80070021);

    private static bool IsBusy(Exception ex) =>
        ex is IOException { HResult: var code } && (code == WouldBlock || code == Win32SharingViolation || code == Win32LockViolation);

    // The lock file is the one thing in the state directory this SDK opens for writing without renaming over it, so it is held to
    // the same rule as the record. Managed .NET cannot open without following a link, so a link or a directory is refused before the
    // open; whether what was opened is a regular file is asked of the handle itself.
    private static void RequireNotLinkOrDirectory(string path)
    {
        var info = new FileInfo(path);
        if (info.LinkTarget is not null || (info.Attributes != (FileAttributes)(-1) && info.Attributes.HasFlag(FileAttributes.Directory)))
        {
            throw new IOException(NotRegularLockFile(path));
        }
    }

    // What was opened, not what the path looked like a moment ago: a pipe, socket or device handle cannot seek.
    internal static void RequireSeekable(FileStream stream, Func<Exception> refusal)
    {
        if (!stream.CanSeek)
        {
            throw refusal();
        }
    }

    private static string NotRegularLockFile(string path) =>
        $"The offline state lock path {path} is not a regular file. Remove it and try again: this SDK never deletes it.";

    // macOS has no byte-range lock on a FileStream; there the open with no sharing is the whole lock.
    private static void LockByte(FileStream stream)
    {
        if (!OperatingSystem.IsMacOS())
        {
            stream.Lock(0, 1);
        }
    }

    // No sharing, and 0600 where the file system has modes.
    private static FileStreamOptions PrivateFile(FileMode mode, FileAccess access)
    {
        var options = new FileStreamOptions { Mode = mode, Access = access, Share = FileShare.None, BufferSize = 1 };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        return options;
    }

    private static FileStream OpenLockFile(string path)
    {
        var options = PrivateFile(FileMode.OpenOrCreate, FileAccess.ReadWrite);
        return new FileStream(path, options);
    }

    internal void RetryRename(Action rename)
    {
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                rename();
                return;
            }
            catch (Exception ex) when (attempt < RenameAttempts && _isWindows() && IsTransientRenameFailure(ex))
            {
                _sleep(RenameRetryDelay);
            }
        }
    }

    // Windows reports a file another process briefly holds as ERROR_ACCESS_DENIED (5), ERROR_SHARING_VIOLATION (32)
    // or ERROR_LOCK_VIOLATION (33).
    internal static bool IsTransientRenameFailure(Exception ex) =>
        ex is UnauthorizedAccessException || (ex is IOException io && (io.HResult & 0xFFFF) is 5 or 32 or 33);

    private void CreateDirectory()
    {
        if (OperatingSystem.IsWindows())
        {
            Directory.CreateDirectory(_directory);
            return;
        }

        Directory.CreateDirectory(_directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
    }

    private static void WriteTemp(string path, byte[] data)
    {
        var options = PrivateFile(FileMode.CreateNew, FileAccess.Write);

        using var stream = new FileStream(path, options);
        stream.Write(data);
        stream.Flush(flushToDisk: true);
    }

    // A leftover is clutter, never a wrong record: failures are ignored, and a temp file a concurrent writer may
    // still be filling (younger than a minute) is left alone.
    private void SweepStaleTemps()
    {
        try
        {
            var now = _time.GetUtcNow().UtcDateTime;
            foreach (var path in Directory.EnumerateFiles(_directory, TempPrefix + "*" + TempSuffix))
            {
                var info = new FileInfo(path);
                if (now - info.LastWriteTimeUtc >= StaleTempAge && Entry.KindOf(info, TypeProbe, Opener) == EntryKind.Regular)
                {
                    TryDelete(path);
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }

    private static void TryDelete(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }

    private enum EntryKind
    {
        Missing,
        Regular,
        Symlink,
        Directory,
        Other,
    }

    private static class Entry
    {
        private const int GenericIoError = unchecked((int)0x80131620);
        // errno values of opening a socket: ENXIO on Linux, ENOTSUP on macOS; EOPNOTSUPP is the same family on both.
        private const int NoSuchDeviceOrAddress = 6;
        private const int MacNotSupported = 45;
        private const int LinuxOpNotSupported = 95;
        private const int MacOpNotSupported = 102;

        // What is at the path, without following a link. A missing path (and a link to nothing is not missing) reads as
        // attributes -1. Only a symbolic link or a junction counts as a link (LinkTarget): a cloud placeholder or another
        // reparse point that Windows resolves itself is a file like any other.
        public static EntryKind KindOf(FileInfo info, Func<string, bool>? typeProbe = null, Func<string, SafeFileHandle>? open = null)
        {
            var attributes = info.Attributes;
            if (attributes == (FileAttributes)(-1))
            {
                return EntryKind.Missing;
            }

            if (info.LinkTarget is not null)
            {
                return EntryKind.Symlink;
            }

            if (attributes.HasFlag(FileAttributes.Directory))
            {
                return EntryKind.Directory;
            }

            // A pipe, socket or device reports no size; so does an empty file. Only then is the type asked of the tar writer,
            // which looks at the entry (lstat) without opening it, so a pipe cannot block the caller.
            return info.Length > 0 || IsRegular(info.FullName, typeProbe ?? IsRegularByTar, open ?? OpenForProbe) ? EntryKind.Regular : EntryKind.Other;
        }

        // A failure to find out is not an answer: only an entry confirmed to be a socket or the like is "not regular" (which the
        // caller reports as damage and answers with a recovery that replaces the record). Any other I/O failure propagates as the
        // IOException it is, so a flaky mount can never be taken for tampering.
        private static bool IsRegular(string path, Func<string, bool> typeProbe, Func<string, SafeFileHandle> open)
        {
            try
            {
                return typeProbe(path);
            }
            catch (IOException ex) when (ex.HResult == GenericIoError)
            {
                // The writer refuses a socket (or another entry type it cannot archive) with a plain IOException; a failure to open
                // a file carries the operating system's own code instead. Ask the file system itself: opening a socket is ENXIO, ENOTSUP or EOPNOTSUPP.
                try
                {
                    using var handle = open(path);
                    return true;
                }
                catch (IOException probe) when (probe.HResult is NoSuchDeviceOrAddress or MacNotSupported or LinuxOpNotSupported or MacOpNotSupported)
                {
                    return false;
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // The writer only opens an entry it takes for a regular file; a pipe or device is typed without being opened.
                // So any other failure to open (a lock held by another handle, a permission) means there is a file there.
                return true;
            }
        }

        private static SafeFileHandle OpenForProbe(string path) => File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);

        private static bool IsRegularByTar(string path)
        {
            using var archive = new MemoryStream();
            using (var writer = new TarWriter(archive, TarEntryFormat.Ustar, leaveOpen: true))
            {
                writer.WriteEntry(path, "entry");
            }

            archive.Position = 0;
            using var reader = new TarReader(archive);
            return reader.GetNextEntry()?.EntryType == TarEntryType.RegularFile;
        }
    }
}

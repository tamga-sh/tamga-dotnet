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
/// </remarks>
public sealed class FileOfflineStateBackend : IOfflineStateBackend
{
    internal const string StateFileName = "offline-state.bin";
    internal const string LockFileName = "offline-state.lock";
    internal static readonly TimeSpan DefaultLockTimeout = TimeSpan.FromSeconds(10);
    internal static readonly TimeSpan LockRetryDelay = TimeSpan.FromMilliseconds(20);
    internal const int MaxStateFileBytes = 2 << 20;
    internal const int RenameAttempts = 5;
    internal static readonly TimeSpan RenameRetryDelay = TimeSpan.FromMilliseconds(50);
    internal static readonly TimeSpan StaleTempAge = TimeSpan.FromMinutes(1);
    private const string TempPrefix = ".state-";
    private const string TempSuffix = ".tmp";

    private readonly string _directory;
    private readonly TimeProvider _time;
    private readonly Action<TimeSpan> _sleep;
    private readonly Func<bool> _isWindows;

    /// <summary>Creates a backend that stores its record in <paramref name="directory"/>. Nothing is touched on disk: the directory is created by the first <see cref="Store"/>.</summary>
    /// <exception cref="OfflineConfigurationException"><paramref name="directory"/> is empty.</exception>
    public FileOfflineStateBackend(string directory)
        : this(directory, TimeProvider.System, Thread.Sleep, OperatingSystem.IsWindows)
    {
    }

    internal FileOfflineStateBackend(string directory, TimeProvider time, Action<TimeSpan> sleep, Func<bool> isWindows)
    {
        if (string.IsNullOrWhiteSpace(directory))
        {
            throw new OfflineConfigurationException("The state directory is empty.");
        }

        _directory = Path.GetFullPath(directory);
        _time = time;
        _sleep = sleep;
        _isWindows = isWindows;
    }

    internal TimeSpan LockWait { get; init; } = DefaultLockTimeout;

    /// <summary>The path of the state file.</summary>
    public string StatePath => Path.Combine(_directory, StateFileName);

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
        switch (Entry.KindOf(info))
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
        // concurrent Store legitimately renamed over the record in between is read, not reported as tampering.
        SafeFileHandle handle;
        try
        {
            handle = File.OpenHandle(StatePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, FileOptions.SequentialScan);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return null;
        }

        using (handle)
        {
            return ReadAll(handle);
        }
    }

    private static byte[] ReadAll(SafeFileHandle handle)
    {
        long length;
        try
        {
            length = RandomAccess.GetLength(handle);
        }
        catch (NotSupportedException)
        {
            // A pipe or other handle that cannot seek is not a regular file.
            throw new StateTamperedException("the state path is not a regular file");
        }

        if (length > MaxStateFileBytes)
        {
            throw new StateTamperedException($"the state file is larger than {MaxStateFileBytes} bytes");
        }

        var data = new byte[length];
        var read = 0;
        while (read < data.Length)
        {
            var n = RandomAccess.Read(handle, data.AsSpan(read), read);
            if (n == 0)
            {
                throw new StateTamperedException("the state file shrank while it was being read");
            }

            read += n;
        }

        if (RandomAccess.Read(handle, new byte[1], length) > 0)
        {
            throw new StateTamperedException("the state file grew while it was being read");
        }

        return data;
    }

    /// <inheritdoc/>
    public void Store(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);

        CreateDirectory();
        // A symbolic link at the path is replaced by the rename below (the link itself, never its target), which is how a
        // planted one is recovered from. A directory or any other entry that is not a file is never touched.
        if (Entry.KindOf(new FileInfo(StatePath)) is EntryKind.Directory or EntryKind.Other)
        {
            throw new IOException($"The offline state path {StatePath} is not a file. Remove it and try again: this SDK never deletes it.");
        }

        SweepStaleTemps();
        var temp = Path.Combine(_directory, TempPrefix + Convert.ToHexString(RandomNumberGenerator.GetBytes(8)).ToLowerInvariant() + TempSuffix);
        try
        {
            WriteTemp(temp, data);
            RetryRename(() => File.Move(temp, StatePath, overwrite: true));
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
        var path = Path.Combine(_directory, LockFileName);
        var deadline = Stopwatch.GetTimestamp() + (long)(Stopwatch.Frequency * LockWait.TotalSeconds);
        while (true)
        {
            RequireRegularLockFile(path);
            try
            {
                var stream = OpenLockFile(path);
                try
                {
                    // Opening with no sharing is the cross-process lock; locking the byte as well makes a file system that
                    // cannot lock at all fail here, loudly, instead of silently leaving the store unprotected.
                    RequireRegularLockFile(path);
                    if (!OperatingSystem.IsMacOS())
                    {
                        stream.Lock(0, 1);
                    }

                    return stream;
                }
                catch (Exception ex) when (ex is IOException or NotSupportedException or PlatformNotSupportedException)
                {
                    stream.Dispose();
                    throw new LockUnsupportedException($"The file system of {_directory} cannot lock {LockFileName}, so the offline state cannot be changed safely.", ex);
                }
            }
            catch (IOException ex) when (ex is not LockUnsupportedException && Stopwatch.GetTimestamp() < deadline && IsContention(path))
            {
                _sleep(LockRetryDelay);
            }
            catch (IOException ex) when (ex is not LockUnsupportedException && IsContention(path))
            {
                throw new IOException($"The offline state lock {path} stayed taken for {LockWait.TotalSeconds} seconds.", ex);
            }
        }
    }

    // The lock file is the one thing in the state directory this SDK opens for writing without renaming over it, so it is held to
    // the same rule as the record: a regular file, never a link that leads somewhere else (managed .NET cannot open without following
    // one, so the path is judged before and after the open).
    private static void RequireRegularLockFile(string path)
    {
        if (Entry.KindOf(new FileInfo(path)) is EntryKind.Symlink or EntryKind.Directory or EntryKind.Other)
        {
            throw new IOException($"The offline state lock path {path} is not a regular file. Remove it and try again: this SDK never deletes it.");
        }
    }

    private static FileStream OpenLockFile(string path)
    {
        var options = new FileStreamOptions { Mode = FileMode.OpenOrCreate, Access = FileAccess.ReadWrite, Share = FileShare.None, BufferSize = 1 };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        return new FileStream(path, options);
    }

    // A taken lock is an IOException from the open; a refused path or a file system without locks is also one, but must not be waited for.
    private static bool IsContention(string path) => Entry.KindOf(new FileInfo(path)) is EntryKind.Regular or EntryKind.Missing;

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
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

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
                if (info.Exists && info.LinkTarget is null && now - info.LastWriteTimeUtc >= StaleTempAge)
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

    private sealed class LockUnsupportedException(string message, Exception inner) : IOException(message, inner);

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
        // What is at the path, without following a link. A missing path (and a link to nothing is not missing) reads as
        // attributes -1.
        public static EntryKind KindOf(FileInfo info)
        {
            var attributes = info.Attributes;
            if (attributes == (FileAttributes)(-1))
            {
                return EntryKind.Missing;
            }

            if (info.LinkTarget is not null || attributes.HasFlag(FileAttributes.ReparsePoint))
            {
                return EntryKind.Symlink;
            }

            if (attributes.HasFlag(FileAttributes.Directory))
            {
                return EntryKind.Directory;
            }

            // A pipe, socket or device reports no size; so does an empty file. Only then is the type asked of the tar writer,
            // which looks at the entry (lstat) without opening it, so a pipe cannot block the caller.
            return info.Length > 0 || IsRegularByTar(info.FullName) ? EntryKind.Regular : EntryKind.Other;
        }

        private static bool IsRegularByTar(string path)
        {
            if (OperatingSystem.IsWindows())
            {
                return true;
            }

            try
            {
                using var archive = new MemoryStream();
                using (var writer = new TarWriter(archive, TarEntryFormat.Ustar, leaveOpen: true))
                {
                    writer.WriteEntry(path, "entry");
                }

                archive.Position = 0;
                using var reader = new TarReader(archive);
                return reader.GetNextEntry()?.EntryType is TarEntryType.RegularFile or TarEntryType.V7RegularFile;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // The writer only opens an entry that is a regular file; a pipe, socket or device is typed without being opened.
                // So a failure to open (a lock held by another handle, a permission) means there is a file there.
                return true;
            }
            catch (Exception ex) when (ex is InvalidDataException or NotSupportedException or ArgumentException)
            {
                return false;
            }
        }
    }
}

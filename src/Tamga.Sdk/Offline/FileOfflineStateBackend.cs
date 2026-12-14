using System.Globalization;
using System.Security.Cryptography;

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
/// A symbolic link, a file that is not regular and anything over 2 MiB is refused when read; the file is inspected
/// before it is opened and again afterwards, so one swapped in between is noticed.
/// </para>
/// </remarks>
public sealed class FileOfflineStateBackend : IOfflineStateBackend
{
    internal const string StateFileName = "offline-state.bin";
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

        _directory = directory;
        _time = time;
        _sleep = sleep;
        _isWindows = isWindows;
    }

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
        if (!Directory.Exists(_directory) || !Entry.Exists(info))
        {
            return null;
        }

        Entry.RequireRegular(info);
        if (info.Length > MaxStateFileBytes)
        {
            throw new StateTamperedException($"the state file is larger than {MaxStateFileBytes} bytes");
        }

        using var stream = new FileStream(StatePath, FileMode.Open, FileAccess.Read, FileShare.Read, bufferSize: 1, FileOptions.SequentialScan);
        var after = new FileInfo(StatePath);
        if (!Entry.Exists(after) || !Entry.SameFile(info, after, stream.Length))
        {
            throw new StateTamperedException("the state file changed while it was being read");
        }

        var data = new byte[stream.Length];
        stream.ReadExactly(data);
        if (stream.ReadByte() >= 0)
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
        var existing = new FileInfo(StatePath);
        if (Entry.Exists(existing) && !Entry.IsRegular(existing))
        {
            throw new IOException($"The offline state path {StatePath} is not a regular file. Remove it and try again: this SDK never deletes it.");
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
                if (Entry.IsRegular(info) && now - info.LastWriteTimeUtc >= StaleTempAge)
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

    private static class Entry
    {
        // Any entry, a directory or a dangling symbolic link included: a missing path reads as attributes -1.
        public static bool Exists(FileInfo info) => info.Attributes != (FileAttributes)(-1);

        public static bool IsRegular(FileInfo info) => info.Exists && info.LinkTarget is null && !info.Attributes.HasFlag(FileAttributes.ReparsePoint);

        public static void RequireRegular(FileInfo info)
        {
            if (!IsRegular(info))
            {
                throw new StateTamperedException("the state path is not a regular file");
            }
        }

        public static bool SameFile(FileInfo before, FileInfo after, long openedLength) =>
            IsRegular(after) && before.Length == after.Length && after.Length == openedLength
            && before.LastWriteTimeUtc == after.LastWriteTimeUtc
            && before.CreationTimeUtc.ToString("O", CultureInfo.InvariantCulture) == after.CreationTimeUtc.ToString("O", CultureInfo.InvariantCulture);
    }
}

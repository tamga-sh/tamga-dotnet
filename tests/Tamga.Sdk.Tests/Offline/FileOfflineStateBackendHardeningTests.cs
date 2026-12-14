using System.Diagnostics;
using System.IO.Pipes;
using System.Net.Sockets;
using Microsoft.Win32.SafeHandles;
using Tamga.Sdk.Offline;
using Tamga.Sdk.Testing;
using Tamga.Sdk.Tests.Support;
using Xunit;

namespace Tamga.Sdk.Tests.Offline;

/// <summary>Lock contention, odd entries at the state path and the one look-then-open race of the file backend.</summary>
public sealed class FileOfflineStateBackendHardeningTests : IDisposable
{
    private static readonly int Eagain = OperatingSystem.IsWindows() ? FileOfflineStateBackend.Win32LockViolation : FileOfflineStateBackend.WouldBlock;
    private readonly string _root = Path.Combine(Path.GetTempPath(), "tamga-offline-hard-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (!OperatingSystem.IsWindows() && Directory.Exists(_root))
        {
            foreach (var dir in Directory.EnumerateDirectories(_root, "*", SearchOption.AllDirectories).Prepend(_root))
            {
                File.SetUnixFileMode(dir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }
        }

        if (Directory.Exists(_root))
        {
            Directory.Delete(_root, recursive: true);
        }
    }

    private string Dir(string name) => Path.Combine(_root, name);

    private static FileOfflineStateBackend With(string dir, Action<TimeSpan>? sleep = null, Action<FileStream>? lockByte = null, TimeSpan? wait = null) =>
        new(dir, TimeProvider.System, sleep ?? (_ => { }), () => false, null, lockByte) { LockWait = wait ?? FileOfflineStateBackend.DefaultLockTimeout };

    [Fact]
    public void AByteLockThatAnotherHolderTakesIsWaitedForNotReportedAsUnsupported()
    {
        var sleeps = 0;
        var attempts = 0;
        var backend = With(
            Dir("eagain"),
            _ => sleeps++,
            _ =>
            {
                if (++attempts < 4)
                {
                    throw new IOException("contended", Eagain);
                }
            });

        using var held = backend.AcquireLock();

        Assert.Equal(4, attempts);
        Assert.Equal(3, sleeps);
    }

    [Fact]
    public void AByteLockThatStaysTakenIsAnIoErrorAfterTheBoundNamingTheLock()
    {
        var backend = With(Dir("eagain-forever"), lockByte: _ => throw new IOException("contended", Eagain), wait: TimeSpan.FromMilliseconds(100));

        var ex = Assert.Throws<IOException>(() => backend.AcquireLock());

        Assert.Contains("stayed taken", ex.Message, StringComparison.Ordinal);
        Assert.Contains(FileOfflineStateBackend.LockFileName, ex.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(37)]
    [InlineData(13)]
    [InlineData(5)]
    [InlineData(unchecked((int)0x80131620))]
    public void AnotherByteLockFailureIsReportedAsALockThatCannotBeTakenAtOnce(int hresult)
    {
        var sleeps = 0;
        var backend = With(Dir("enolck"), _ => sleeps++, _ => throw new IOException("no locks", hresult));

        var ex = Assert.Throws<IOException>(() => backend.AcquireLock());

        Assert.Contains("cannot lock", ex.Message, StringComparison.Ordinal);
        Assert.Equal(0, sleeps);
    }

    [Fact]
    public void AnUnreadableLockFileIsAnAccessErrorNotAMislabelledLockProblem()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        var dir = Dir("readonly");
        Directory.CreateDirectory(dir);
        File.SetUnixFileMode(dir, UnixFileMode.UserRead | UnixFileMode.UserExecute);
        if (CanWriteIn(dir))
        {
            return; // permissions are not enforced for this account (root)
        }

        Assert.Throws<UnauthorizedAccessException>(() => new FileOfflineStateBackend(dir).AcquireLock());
    }

    [Fact]
    public async Task ASocketAtTheStatePathIsTamperingAndNeverDeleted()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        // A socket path is limited to 104 characters on macOS, which the temp directory there already nearly fills.
        var dir = Path.Combine("/tmp", "tg" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(dir);
        try
        {
            await SocketAtTheStatePath(dir);
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    private static async Task SocketAtTheStatePath(string dir)
    {
        var path = Path.Combine(dir, FileOfflineStateBackend.StateFileName);
        using var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        socket.Bind(new UnixDomainSocketEndPoint(path));
        var backend = new FileOfflineStateBackend(dir);

        var ex = await Task.Run(() => Assert.Throws<StateTamperedException>(() => backend.Load())).WaitAsync(TimeSpan.FromSeconds(10));
        var store = Assert.Throws<IOException>(() => backend.Store([1]));

        Assert.Equal("STATE_TAMPERED", ex.Code);
        Assert.Contains(path, store.Message, StringComparison.Ordinal);
        Assert.True(File.GetAttributes(path) != (FileAttributes)(-1));
    }

    private static readonly IOException GenericIo = new("not supported for tar archiving", unchecked((int)0x80131620));

    [Fact]
    public void ARegularStateFileThatFailsToOpenIsAnIoErrorNeverDamage()
    {
        var dir = Dir("flaky-open");
        var writer = new FileOfflineStateBackend(dir);
        writer.Store([1, 2, 3]);
        var flaky = new FileOfflineStateBackend(dir, TimeProvider.System, _ => { }, () => false) { Opener = _ => throw new IOException("network mount dropped", 5) };

        var ex = Assert.Throws<IOException>(() => flaky.Load());

        Assert.IsNotType<StateTamperedException>(ex);
        Assert.Equal([1, 2, 3], writer.Load());
    }

    [Fact]
    public void AnInstalledRecordIsNeverReplacedByTheRecoveryWhenTheOpenFailsWithAnIoError()
    {
        var dir = Dir("flaky-recovery");
        var failing = false;
        var h = new OfflineHarness(configure: c => new OfflineConfig
        {
            AccountId = c.AccountId,
            ProductId = c.ProductId,
            LicenseKey = c.LicenseKey,
            Fingerprint = c.Fingerprint,
            TrustedKeys = c.TrustedKeys,
            TimeProvider = c.TimeProvider,
            State = new FileOfflineStateBackend(dir, TimeProvider.System, _ => { }, () => false)
            {
                Opener = path => failing
                    ? throw new IOException("network mount dropped", 5)
                    : File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete),
            },
        });
        h.Activate();
        var before = File.ReadAllBytes(Path.Combine(dir, FileOfflineStateBackend.StateFileName));
        failing = true;

        var ex = Assert.Throws<IOException>(() => h.Activator.CreateRequest(OfflineRequestKind.Activate));

        Assert.IsNotType<StateTamperedException>(ex);
        Assert.Equal(before, File.ReadAllBytes(Path.Combine(dir, FileOfflineStateBackend.StateFileName)));
    }

    [Fact]
    public void AnEmptyRegularFileWhoseTypeCannotBeAskedAndWhoseOpenFailsIsAnIoErrorNeverDamage()
    {
        var dir = Dir("empty-flaky");
        Directory.CreateDirectory(dir);
        File.WriteAllBytes(Path.Combine(dir, FileOfflineStateBackend.StateFileName), []);
        var backend = new FileOfflineStateBackend(dir, TimeProvider.System, _ => { }, () => false)
        {
            TypeProbe = _ => throw GenericIo,
            Opener = _ => throw new IOException("network mount dropped", 5),
        };

        var ex = Assert.Throws<IOException>(() => backend.Load());

        Assert.IsNotType<StateTamperedException>(ex);
    }

    [Fact]
    public void AnEmptyRegularFileWhoseTypeCannotBeAskedButOpensIsStillARegularFile()
    {
        var dir = Dir("empty-opens");
        Directory.CreateDirectory(dir);
        File.WriteAllBytes(Path.Combine(dir, FileOfflineStateBackend.StateFileName), []);
        var backend = new FileOfflineStateBackend(dir, TimeProvider.System, _ => { }, () => false) { TypeProbe = _ => throw GenericIo };

        Assert.Empty(backend.Load()!);
    }

    [Theory]
    [InlineData(6)]
    [InlineData(45)]
    [InlineData(95)]
    [InlineData(102)]
    public void AnEntryThatTheFileSystemReportsAsNotOpenableIsDamage(int errno)
    {
        var dir = Dir("empty-enxio");
        Directory.CreateDirectory(dir);
        File.WriteAllBytes(Path.Combine(dir, FileOfflineStateBackend.StateFileName), []);
        var backend = new FileOfflineStateBackend(dir, TimeProvider.System, _ => { }, () => false)
        {
            TypeProbe = _ => throw GenericIo,
            Opener = _ => throw new IOException("Operation not supported", errno),
        };

        Assert.Throws<StateTamperedException>(() => backend.Load());
    }

    [Fact]
    public void ARecordReplacedBetweenTheLookAndTheOpenIsReadNotReportedAsTampering()
    {
        var dir = Dir("race");
        var writer = new FileOfflineStateBackend(dir);
        writer.Store([1, 1, 1]);
        var reader = new FileOfflineStateBackend(dir, TimeProvider.System, _ => { }, () => false) { AfterLook = () => writer.Store([2, 2]) };

        Assert.Equal([2, 2], reader.Load());
    }

    [Fact]
    public void AHandleThatCannotSeekIsNotAFile()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        using var pipe = new AnonymousPipeServerStream(PipeDirection.Out);
        using var stream = new FileStream(new SafeFileHandle(pipe.SafePipeHandle.DangerousGetHandle(), ownsHandle: false), FileAccess.Write, bufferSize: 1);

        var ex = Assert.Throws<StateTamperedException>(() => FileOfflineStateBackend.RequireSeekable(stream, () => new StateTamperedException("not a file")));

        Assert.Equal("STATE_TAMPERED", ex.Code);
    }

    [Fact]
    public async Task OnlyRegularStaleTempFilesAreSweptNeverAPipe()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        var dir = Dir("sweep");
        Directory.CreateDirectory(dir);
        var stale = Path.Combine(dir, ".state-aaaa.tmp");
        var pipe = Path.Combine(dir, ".state-bbbb.tmp");
        File.WriteAllBytes(stale, [1]);
        using (var mkfifo = Process.Start(new ProcessStartInfo("mkfifo", pipe) { UseShellExecute = false }))
        {
            Assert.NotNull(mkfifo);
            await mkfifo.WaitForExitAsync();
            Assert.Equal(0, mkfifo.ExitCode);
        }

        var old = DateTime.UtcNow - TimeSpan.FromHours(1);
        File.SetLastWriteTimeUtc(stale, old);
        File.SetLastWriteTimeUtc(pipe, old);

        new FileOfflineStateBackend(dir).Store([9]);

        Assert.False(File.Exists(stale));
        Assert.True(File.GetAttributes(pipe) != (FileAttributes)(-1));
    }

    [Fact]
    public void AReadOnlyStateDirectoryWithNoLockFileNeverHidesAReceipt()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        var dir = Dir("receipts");
        var h = new OfflineHarness(configure: c => new OfflineConfig
        {
            AccountId = c.AccountId,
            ProductId = c.ProductId,
            LicenseKey = c.LicenseKey,
            Fingerprint = c.Fingerprint,
            TrustedKeys = c.TrustedKeys,
            TimeProvider = c.TimeProvider,
            State = new FileOfflineStateBackend(dir),
        });
        h.Activate();
        var receipt = h.Activator.CreateDeactivationReceipt();
        h.Clock.Unix += (8 * 24 * 3600) + 1;
        File.Delete(Path.Combine(dir, FileOfflineStateBackend.LockFileName));
        File.SetUnixFileMode(dir, UnixFileMode.UserRead | UnixFileMode.UserExecute);
        if (CanWriteIn(dir))
        {
            return; // permissions are not enforced for this account (root)
        }

        var listed = h.Activator.PendingReceipts();
        var shown = h.Activator.CreateDeactivationReceipt();

        Assert.Single(listed);
        Assert.Equal(listed[0].Request.Text, shown.Text);
        Assert.NotEqual(receipt.Text, shown.Text);
    }

    private static bool CanWriteIn(string dir)
    {
        try
        {
            var probe = Path.Combine(dir, "probe-" + Guid.NewGuid().ToString("N"));
            File.WriteAllBytes(probe, [1]);
            File.Delete(probe);
            return true;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
    }
}

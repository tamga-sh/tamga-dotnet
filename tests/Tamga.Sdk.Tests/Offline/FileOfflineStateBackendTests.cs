using Tamga.Sdk.Offline;
using Xunit;

namespace Tamga.Sdk.Tests.Offline;

/// <summary>The file backend: atomic writes, permissions, the read caps and the way it refuses to touch anything but its own file.</summary>
public sealed class FileOfflineStateBackendTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "tamga-offline-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_root))
        {
            Directory.Delete(_root, recursive: true);
        }
    }

    private string Dir(string name = "state") => Path.Combine(_root, name);

    private FileOfflineStateBackend Backend(string? dir = null, TimeProvider? time = null, Action<TimeSpan>? sleep = null, bool windows = false) =>
        new(dir ?? Dir(), time ?? TimeProvider.System, sleep ?? (_ => { }), () => windows);

    [Fact]
    public void LoadOfAMissingDirectoryOrFileIsNull()
    {
        Assert.Null(Backend().Load());

        Directory.CreateDirectory(Dir());
        Assert.Null(Backend().Load());
    }

    [Fact]
    public void WhatIsStoredIsWhatIsLoaded_AndAStoreReplacesTheRecord()
    {
        var backend = Backend();

        backend.Store([1, 2, 3]);
        backend.Store([9, 8]);

        Assert.Equal([9, 8], backend.Load());
        Assert.Equal(StatePathOf(backend), backend.StatePath);
        Assert.Equal([StatePathOf(backend)], Directory.GetFiles(Dir()));
    }

    private static string StatePathOf(FileOfflineStateBackend backend) => Path.Combine(Path.GetDirectoryName(backend.StatePath)!, FileOfflineStateBackend.StateFileName);

    [Fact]
    public void StoreCreatesNestedDirectoriesPrivately()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        var nested = Path.Combine(Dir(), "a", "b");

        Backend(nested).Store([1]);

        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(Path.Combine(nested, FileOfflineStateBackend.StateFileName)));
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute, File.GetUnixFileMode(nested));
    }

    [Fact]
    public void AnExistingDirectoryKeepsItsMode()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        Directory.CreateDirectory(Dir());
        File.SetUnixFileMode(Dir(), (UnixFileMode)0b111_101_101);

        Backend().Store([1]);

        Assert.Equal((UnixFileMode)0b111_101_101, File.GetUnixFileMode(Dir()));
    }

    [Fact]
    public void ALeftoverTempFileIsIgnoredByLoad_AndSweptOnceStale()
    {
        var backend = Backend();
        backend.Store([1]);
        var young = Path.Combine(Dir(), ".state-young.tmp");
        var old = Path.Combine(Dir(), ".state-old.tmp");
        var foreign = Path.Combine(Dir(), "unrelated.tmp");
        File.WriteAllBytes(young, [0]);
        File.WriteAllBytes(old, [0]);
        File.WriteAllBytes(foreign, [0]);
        File.SetLastWriteTimeUtc(old, DateTime.UtcNow.AddMinutes(-5));
        File.SetLastWriteTimeUtc(foreign, DateTime.UtcNow.AddMinutes(-5));

        Assert.Equal([1], backend.Load());
        backend.Store([2]);

        Assert.True(File.Exists(young));
        Assert.False(File.Exists(old));
        Assert.True(File.Exists(foreign));
        Assert.Equal([2], backend.Load());
    }

    [Fact]
    public void AnOversizeFileIsTampering_AndTheLimitItselfIsAccepted()
    {
        Directory.CreateDirectory(Dir());
        var path = Path.Combine(Dir(), FileOfflineStateBackend.StateFileName);

        File.WriteAllBytes(path, new byte[FileOfflineStateBackend.MaxStateFileBytes]);
        Assert.Equal(FileOfflineStateBackend.MaxStateFileBytes, Backend().Load()!.Length);

        File.WriteAllBytes(path, new byte[FileOfflineStateBackend.MaxStateFileBytes + 1]);
        var ex = Assert.Throws<StateTamperedException>(() => Backend().Load());
        Assert.Equal("STATE_TAMPERED", ex.Code);
    }

    [Fact]
    public async Task ARecordReplacedByAConcurrentStoreIsNeverReportedAsTampering()
    {
        var backend = Backend();
        backend.Store(new byte[100]);
        using var stop = new CancellationTokenSource();
        var writer = Task.Run(() =>
        {
            for (var i = 0; i < 400 && !stop.IsCancellationRequested; i++)
            {
                backend.Store(new byte[100 + (i % 7)]);
            }
        });

        var failures = new List<Exception>();
        while (!writer.IsCompleted)
        {
            try
            {
                Assert.InRange(backend.Load()!.Length, 100, 106);

                // Windows refuses to replace a file while a handle is open on it, and answers the writer with its bounded
                // retry (5 x 50 ms). A reader that never lets go for longer than that is not the case under test (a
                // replacement landing between a reader's look and its open), so it yields between reads there.
                if (OperatingSystem.IsWindows())
                {
                    await Task.Delay(1);
                }
            }
            catch (Exception ex)
            {
                failures.Add(ex);
                stop.Cancel();
            }
        }

        await writer;
        Assert.Empty(failures);
    }

    [Fact]
    public void ASymbolicLinkAtTheStatePathIsTampering()
    {
        Directory.CreateDirectory(Dir());
        var target = Path.Combine(_root, "target.bin");
        File.WriteAllBytes(target, [1]);
        File.CreateSymbolicLink(Path.Combine(Dir(), FileOfflineStateBackend.StateFileName), target);

        Assert.Throws<StateTamperedException>(() => Backend().Load());
        Backend().Store([2]);

        // The link itself was replaced; what it pointed at was never written.
        Assert.Equal([1], File.ReadAllBytes(target));
        Assert.Equal([2], Backend().Load());
    }

    [Fact]
    public void ADanglingSymbolicLinkIsTamperingToo()
    {
        Directory.CreateDirectory(Dir());
        File.CreateSymbolicLink(Path.Combine(Dir(), FileOfflineStateBackend.StateFileName), Path.Combine(_root, "nowhere"));

        Assert.Throws<StateTamperedException>(() => Backend().Load());
    }

    [Fact]
    public void ADirectoryAtTheStatePathIsTampering_AndStoreNamesItWithoutDeletingIt()
    {
        var path = Path.Combine(Dir(), FileOfflineStateBackend.StateFileName);
        Directory.CreateDirectory(path);
        File.WriteAllBytes(Path.Combine(path, "precious"), [1]);

        Assert.Throws<StateTamperedException>(() => Backend().Load());
        var ex = Assert.Throws<IOException>(() => Backend().Store([2]));

        Assert.Contains(path, ex.Message, StringComparison.Ordinal);
        Assert.True(File.Exists(Path.Combine(path, "precious")));
    }

    [Fact]
    public void AFailedRenameLeavesNeitherTheOldRecordChangedNorATempFile()
    {
        var backend = Backend();
        backend.Store([1]);

        Assert.Throws<IOException>(() => backend.RetryRename(() => throw new IOException("disk gone")));

        Assert.Equal([1], backend.Load());
        Assert.Single(Directory.GetFiles(Dir()));
    }

    [Fact]
    public void OnWindowsATransientRenameFailureIsRetriedFiveTimesFiftyMillisecondsApart()
    {
        var sleeps = new List<TimeSpan>();
        var backend = Backend(sleep: sleeps.Add, windows: true);
        var calls = 0;

        backend.RetryRename(() =>
        {
            if (++calls < 5)
            {
                throw new UnauthorizedAccessException();
            }
        });

        Assert.Equal(5, calls);
        Assert.Equal(Enumerable.Repeat(TimeSpan.FromMilliseconds(50), 4), sleeps);
    }

    [Fact]
    public void OnWindowsTheFifthFailureIsThrown()
    {
        var backend = Backend(windows: true);
        var calls = 0;

        Assert.Throws<UnauthorizedAccessException>(() => backend.RetryRename(() =>
        {
            calls++;
            throw new UnauthorizedAccessException();
        }));

        Assert.Equal(5, calls);
    }

    [Theory]
    [InlineData(5)]
    [InlineData(32)]
    [InlineData(33)]
    public void SharingAndLockViolationsAreTransientOnWindows(int win32)
    {
        Assert.True(FileOfflineStateBackend.IsTransientRenameFailure(new IOException("x", unchecked((int)0x80070000) | win32)));
    }

    [Fact]
    public void AnotherIoFailureIsNotRetried_AndNeitherIsAnyFailureOffWindows()
    {
        var calls = 0;

        Assert.Throws<IOException>(() => Backend(windows: true).RetryRename(() =>
        {
            calls++;
            throw new IOException("x", unchecked((int)0x80070000) | 2);
        }));
        Assert.Throws<UnauthorizedAccessException>(() => Backend(windows: false).RetryRename(() =>
        {
            calls++;
            throw new UnauthorizedAccessException();
        }));

        Assert.Equal(2, calls);
        Assert.False(FileOfflineStateBackend.IsTransientRenameFailure(new InvalidOperationException()));
    }

    [Fact]
    public void ABlankDirectoryIsAConfigurationError()
    {
        Assert.Throws<OfflineConfigurationException>(() => new FileOfflineStateBackend(" "));
        Assert.Throws<ArgumentNullException>(() => Backend().Store(null!));
    }

    [Fact]
    public void ThePublicConstructorStoresInThePathItWasGiven()
    {
        var backend = new FileOfflineStateBackend(Dir("public"));

        backend.Store([4]);

        Assert.Equal([4], backend.Load());
    }

    [Theory]
    [InlineData("linux", "XDG", "/xdg/tamga/A/P")]
    [InlineData("linux", "", "/home/u/.local/share/tamga/A/P")]
    [InlineData("linux", "relative/dir", "/home/u/.local/share/tamga/A/P")]
    [InlineData("macos", "XDG", "/home/u/Library/Application Support/tamga/A/P")]
    [InlineData("windows", "LOCAL", "/local/tamga/A/P")]
    public void TheDefaultDirectoryFollowsThePlatformConvention(string os, string env, string expected)
    {
        string? Getenv(string name) => (name, env) switch
        {
            ("XDG_DATA_HOME", "XDG") => "/xdg",
            ("XDG_DATA_HOME", "relative/dir") => "relative/dir",
            ("LOCALAPPDATA", "LOCAL") => "/local",
            _ => null,
        };

        var actual = FileOfflineStateBackend.DefaultDirectory(os, Getenv, () => "/home/u", "A", "P");

        Assert.Equal(Path.GetFullPath(expected), Path.GetFullPath(actual));
    }

    [Theory]
    [InlineData("ios")]
    [InlineData("android")]
    public void MobilePlatformsHaveNoDefaultDirectory(string os)
    {
        var ex = Assert.Throws<OfflineConfigurationException>(() => FileOfflineStateBackend.DefaultDirectory(os, _ => null, () => "/home/u", "A", "P"));

        Assert.Contains(os, ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void ADefaultDirectoryNeedsAnEnvironmentToName()
    {
        Assert.Throws<OfflineConfigurationException>(() => FileOfflineStateBackend.DefaultDirectory("windows", _ => null, () => "/h", "A", "P"));
        Assert.Throws<OfflineConfigurationException>(() => FileOfflineStateBackend.DefaultDirectory("linux", _ => null, () => "", "A", "P"));
    }

    [Fact]
    public void TheRealDefaultDirectoryEndsWithAccountAndProduct()
    {
        var account = Guid.Parse("01936f3e-0000-7000-8000-00000000a001");
        var product = Guid.Parse("01936f3e-0000-7000-8000-00000000d001");

        var dir = FileOfflineStateBackend.DefaultDirectory(account, product);

        Assert.EndsWith(Path.Combine("tamga", account.ToString("D"), product.ToString("D")), dir, StringComparison.Ordinal);
    }

    [Fact]
    public void TheMemoryBackendCopiesWhatItHolds()
    {
        var backend = new MemoryOfflineStateBackend();
        var data = new byte[] { 1, 2 };

        Assert.Null(backend.Load());
        backend.Store(data);
        data[0] = 9;
        var loaded = backend.Load()!;
        loaded[1] = 9;

        Assert.Equal([1, 2], backend.Load());
        Assert.Throws<ArgumentNullException>(() => backend.Store(null!));
    }
}

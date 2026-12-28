using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Tamga.Sdk.Tests.Support;
using Xunit;

namespace Tamga.Sdk.Tests;

/// <summary>Size and checksum verification of artifact downloads.</summary>
public class ArtifactIntegrityTests
{
    private const string Content = "the installer bytes";
    private static readonly byte[] Bytes = Encoding.UTF8.GetBytes(Content);

    private static (TamgaClient Client, Guid Id) Setup(long? size, string? checksum, string served = Content)
    {
        var storage = new MockHttpMessageHandler();
        storage.Enqueue(HttpStatusCode.OK, served, "application/octet-stream");
        var api = new MockHttpMessageHandler();
        var id = Guid.NewGuid();
        var attributes = new JsonObject
        {
            ["filename"] = "app.bin",
            ["filesize"] = size,
            ["checksum"] = checksum,
            ["status"] = "UPLOADED",
            ["redirectUrl"] = "https://storage.test/blob",
        };
        api.Enqueue(HttpStatusCode.OK, new JsonObject
        {
            ["data"] = new JsonObject { ["type"] = "artifacts", ["id"] = id.ToString(), ["attributes"] = attributes },
        }.ToJsonString());
        var client = new TamgaClient(
            new TamgaClientOptions
            {
                AccountId = "acct-1",
                BaseUrl = "https://api.tamga.test",
                ArtifactDownloadHttpClient = new HttpClient(storage),
            },
            new HttpClient(api));
        return (client, id);
    }

    private static string Hex(byte[] digest) => Convert.ToHexString(digest).ToLowerInvariant();

    public static TheoryData<string> Checksums() => new()
    {
        Hex(SHA256.HashData(Bytes)),
        Hex(SHA256.HashData(Bytes)).ToUpperInvariant(),
        Convert.ToBase64String(SHA256.HashData(Bytes)),
        Convert.ToBase64String(SHA256.HashData(Bytes)).TrimEnd('='),
        Hex(SHA384.HashData(Bytes)),
        Convert.ToBase64String(SHA512.HashData(Bytes)),
    };

    [Theory]
    [MemberData(nameof(Checksums))]
    public async Task AMatchingDownload_IsAccepted(string checksum)
    {
        var (client, id) = Setup(Bytes.Length, checksum);
        using var destination = new MemoryStream();

        var download = await client.DownloadArtifactAsync(id, destination);

        Assert.True(download.ChecksumVerified);
        Assert.Equal(Bytes, destination.ToArray());
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public async Task WithoutAChecksum_TheDownloadIsRefused_BeforeAnythingIsFetched(string? checksum)
    {
        var (client, id) = Setup(Bytes.Length, checksum);
        using var destination = new MemoryStream();

        var failure = await Assert.ThrowsAsync<ArtifactIntegrityException>(() => client.DownloadArtifactAsync(id, destination));

        Assert.Equal(ArtifactIntegrityFailure.MissingChecksum, failure.Failure);
        Assert.Equal(0, destination.Length);
    }

    [Theory]
    [InlineData(HttpStatusCode.Found)]
    [InlineData(HttpStatusCode.TemporaryRedirect)]
    public async Task ARedirectFromStorage_IsAnError(HttpStatusCode status)
    {
        var storage = new MockHttpMessageHandler();
        storage.Enqueue(_ => new HttpResponseMessage(status) { Headers = { Location = new Uri("https://elsewhere.test/blob") } });
        var (client, id) = ClientFor(storage);

        await Assert.ThrowsAsync<HttpRequestException>(() => client.DownloadArtifactAsync(id, new MemoryStream()));
    }

    [Fact]
    public async Task ARedirectTheCallersClientFollowed_IsAnError()
    {
        var storage = new MockHttpMessageHandler();
        storage.Enqueue(request =>
        {
            // What HttpClientHandler leaves behind after following one.
            request.RequestUri = new Uri("https://elsewhere.test/blob");
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(Content) };
        });
        var (client, id) = ClientFor(storage);
        using var destination = new MemoryStream();

        await Assert.ThrowsAsync<HttpRequestException>(() => client.DownloadArtifactAsync(id, destination));
        Assert.Equal(0, destination.Length);
    }

    [Theory]
    [InlineData(5L, "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", ArtifactIntegrityFailure.SizeMismatch)]
    [InlineData(500L, "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", ArtifactIntegrityFailure.SizeMismatch)]
    [InlineData(19L, "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", ArtifactIntegrityFailure.ChecksumMismatch)]
    [InlineData(19L, "not-a-digest", ArtifactIntegrityFailure.UnsupportedChecksum)]
    [InlineData(19L, "d41d8cd98f00b204e9800998ecf8427e", ArtifactIntegrityFailure.UnsupportedChecksum)]
    public async Task AMismatch_IsATypedError_AndTheStreamIsRestored(long size, string? checksum, ArtifactIntegrityFailure failure)
    {
        var (client, id) = Setup(size, checksum);
        using var destination = new MemoryStream();
        destination.Write("keep"u8);

        var ex = await Assert.ThrowsAsync<ArtifactIntegrityException>(() => client.DownloadArtifactAsync(id, destination));

        Assert.Equal(failure, ex.Failure);
        Assert.Equal(id, ex.ArtifactId);
        Assert.Equal("keep"u8.ToArray(), destination.ToArray());
    }

    [Fact]
    public async Task ToFile_WritesTheVerifiedBytes()
    {
        var (client, id) = Setup(Bytes.Length, Hex(SHA256.HashData(Bytes)));
        var directory = Directory.CreateTempSubdirectory("tamga-dl-");
        try
        {
            var path = Path.Combine(directory.FullName, "app.bin");

            await client.DownloadArtifactToFileAsync(id, path);

            Assert.Equal(Bytes, await File.ReadAllBytesAsync(path));
            Assert.Single(directory.GetFiles());
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task ToFile_OnAMismatch_LeavesNoPartialFileAndKeepsTheOldOne()
    {
        var (client, id) = Setup(Bytes.Length, Hex(SHA256.HashData(Bytes)), served: "the installer byteX");
        var directory = Directory.CreateTempSubdirectory("tamga-dl-");
        try
        {
            var path = Path.Combine(directory.FullName, "app.bin");
            await File.WriteAllTextAsync(path, "previous");

            await Assert.ThrowsAsync<ArtifactIntegrityException>(() => client.DownloadArtifactToFileAsync(id, path));

            Assert.Equal("previous", await File.ReadAllTextAsync(path));
            Assert.Single(directory.GetFiles());
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task ADownloadIntoTheMiddle_KeepsWhatFollows()
    {
        var (client, id) = Setup(Bytes.Length, Hex(SHA256.HashData(Bytes)));
        using var destination = new MemoryStream();
        destination.Write(Enumerable.Repeat((byte)7, Bytes.Length + 10).ToArray());
        destination.Position = 2;

        await client.DownloadArtifactAsync(id, destination);

        Assert.Equal(Bytes.Length + 10, destination.Length);
        Assert.Equal(Bytes.Length + 2, destination.Position);
        Assert.All(destination.ToArray()[(Bytes.Length + 2)..], value => Assert.Equal(7, value));
    }

    [Fact]
    public async Task AFailedDownloadIntoTheMiddle_KeepsTheLengthAndWhatFollows()
    {
        var (client, id) = Setup(Bytes.Length, new string('0', 64));
        using var destination = new MemoryStream();
        destination.Write(Enumerable.Repeat((byte)7, Bytes.Length + 10).ToArray());
        destination.Position = 2;

        await Assert.ThrowsAsync<ArtifactIntegrityException>(() => client.DownloadArtifactAsync(id, destination));

        Assert.Equal(Bytes.Length + 10, destination.Length);
        Assert.Equal(2, destination.Position);
        Assert.All(destination.ToArray()[(Bytes.Length + 2)..], value => Assert.Equal(7, value));
    }

    [Fact]
    public async Task ADownloadAtTheEnd_Appends_AndNeedsNoSetLength()
    {
        var (client, id) = Setup(Bytes.Length, Hex(SHA256.HashData(Bytes)));
        using var destination = new FixedLengthStream();

        await client.DownloadArtifactAsync(id, destination);

        Assert.Equal(Bytes, destination.ToArray());
    }

    [Fact]
    public async Task AFailedRollback_DoesNotHideTheMismatch()
    {
        var (client, id) = Setup(Bytes.Length, new string('0', 64));
        using var destination = new FixedLengthStream();

        var failure = await Assert.ThrowsAsync<ArtifactIntegrityException>(() => client.DownloadArtifactAsync(id, destination));

        Assert.IsType<NotSupportedException>(failure.Data["RollbackFailure"]);
    }

    [Fact]
    public async Task ACancelledDownload_LeavesNoPartialFile()
    {
        using var cancel = new CancellationTokenSource();
        var storage = new MockHttpMessageHandler();
        storage.Enqueue(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(new CancellingStream(cancel)) });
        var (client, id) = ClientFor(storage);
        var directory = Directory.CreateTempSubdirectory("tamga-dl-");
        try
        {
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.DownloadArtifactToFileAsync(
                id, Path.Combine(directory.FullName, "app.bin"), cancellationToken: cancel.Token));

            Assert.Empty(directory.GetFileSystemInfos());
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task Storage_GetsNoCredentialAndNoEnvironment()
    {
        var storage = new MockHttpMessageHandler();
        storage.Enqueue(HttpStatusCode.OK, Content, "application/octet-stream");
        var (client, id) = ClientFor(storage, "staging");

        await client.DownloadArtifactAsync(id, new MemoryStream());

        Assert.Empty(Assert.Single(storage.Requests).Request.Headers);
    }

    private static (TamgaClient Client, Guid Id) ClientFor(MockHttpMessageHandler storage, string? environment = null)
    {
        var id = Guid.NewGuid();
        var api = new MockHttpMessageHandler();
        api.Enqueue(HttpStatusCode.OK, new JsonObject
        {
            ["data"] = new JsonObject
            {
                ["type"] = "artifacts",
                ["id"] = id.ToString(),
                ["attributes"] = new JsonObject
                {
                    ["filename"] = "app.bin",
                    ["status"] = "UPLOADED",
                    ["checksum"] = Hex(SHA256.HashData(Bytes)),
                    ["redirectUrl"] = "https://storage.test/blob",
                },
            },
        }.ToJsonString());
        var client = new TamgaClient(
            new TamgaClientOptions
            {
                AccountId = "acct-1",
                BaseUrl = "https://api.tamga.test",
                Auth = new AuthTransport.License("LICENCE-KEY"),
                Environment = environment,
                ArtifactDownloadHttpClient = new HttpClient(storage),
            },
            new HttpClient(api));
        return (client, id);
    }

    [Fact]
    public async Task ANonSeekableDestination_ReceivesTheBytes()
    {
        var (client, id) = Setup(Bytes.Length, Hex(SHA256.HashData(Bytes)));
        using var sink = new MemoryStream();
        using var destination = new ForwardOnlyStream(sink);

        var download = await client.DownloadArtifactAsync(id, destination);

        Assert.True(download.ChecksumVerified);
        Assert.Equal(Bytes, sink.ToArray());
    }

    private sealed class ForwardOnlyStream(MemoryStream sink) : Stream
    {
        public override bool CanRead => false;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush() => sink.Flush();

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => sink.Write(buffer, offset, count);
    }

    private sealed class FixedLengthStream : MemoryStream
    {
        public override void SetLength(long value) => throw new NotSupportedException();
    }

    // Gives a first chunk, then cancels: what an interrupted transfer looks like halfway.
    private sealed class CancellingStream(CancellationTokenSource cancel) : MemoryStream(new byte[] { 1, 2, 3 })
    {
        private bool _served;

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (!_served)
            {
                _served = true;
                return base.ReadAsync(buffer, cancellationToken);
            }

            cancel.Cancel();
            return ValueTask.FromException<int>(new OperationCanceledException(cancel.Token));
        }
    }
}

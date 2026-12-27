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

    [Fact]
    public async Task WithoutAChecksum_TheSizeIsStillChecked_AndTheResultSaysSo()
    {
        var (client, id) = Setup(Bytes.Length, checksum: null);
        using var destination = new MemoryStream();

        var download = await client.DownloadArtifactAsync(id, destination);

        Assert.False(download.ChecksumVerified);
    }

    [Theory]
    [InlineData(5L, null, ArtifactIntegrityFailure.SizeMismatch)]
    [InlineData(500L, null, ArtifactIntegrityFailure.SizeMismatch)]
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
}

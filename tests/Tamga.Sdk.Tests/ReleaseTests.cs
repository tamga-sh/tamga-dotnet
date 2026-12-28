using System.Net;
using Tamga.Sdk.Models;
using Tamga.Sdk.Tests.Support;
using Xunit;

namespace Tamga.Sdk.Tests;

/// <summary>The release listing, the single release and the upgrade check's package filter.</summary>
public class ReleaseTests
{
    private static readonly Guid ReleaseId = Guid.Parse("01890a5d-ac96-774b-bcce-b302099a8057");

    private static readonly string Resource =
        $"{{\"type\":\"releases\",\"id\":\"{ReleaseId}\",\"attributes\":{{\"productId\":\"{Guid.Empty}\",\"version\":\"1.4.0\",\"channel\":\"stable\",\"status\":\"PUBLISHED\"}}}}";

    private static (TamgaClient Client, MockHttpMessageHandler Handler) MakeClient()
    {
        var handler = new MockHttpMessageHandler();
        var options = new TamgaClientOptions
        {
            AccountId = "acct-1",
            BaseUrl = "https://api.tamga.test",
            Auth = new AuthTransport.License("LICENCE-KEY"),
        };
        return (new TamgaClient(options, new HttpClient(handler)), handler);
    }

    private static string SentQuery(MockHttpMessageHandler handler) =>
        Uri.UnescapeDataString(handler.Requests[0].Request.RequestUri!.Query);

    [Fact]
    public async Task ListReleases_SendsPageAndFilters_AndReadsThePageMeta()
    {
        var (client, handler) = MakeClient();
        handler.Enqueue(HttpStatusCode.OK, $"{{\"data\":[{Resource}],\"meta\":{{\"page\":{{\"number\":2,\"size\":1,\"total\":3,\"totalPages\":3}}}}}}");
        var product = Guid.NewGuid();

        var page = await client.ListReleasesAsync(new ListReleasesOptions
        {
            PageNumber = 2,
            PageSize = 1,
            ProductId = product,
            Channel = "stable",
            Status = "PUBLISHED",
        });

        Assert.EndsWith("/releases", handler.Requests[0].Request.RequestUri!.AbsolutePath, StringComparison.Ordinal);
        Assert.Equal(
            $"?page[number]=2&page[size]=1&filter[product]={product}&filter[channel]=stable&filter[status]=PUBLISHED",
            SentQuery(handler));
        Assert.Equal(ReleaseId, Assert.Single(page.Items).Id);
        Assert.Equal((3, 3, true), (page.Total, page.TotalPages, page.HasMore));
    }

    [Fact]
    public async Task ListReleases_DefaultsToTheFirstPage_AndRefusesPageZero()
    {
        var (client, handler) = MakeClient();
        handler.Enqueue(HttpStatusCode.OK, "{\"data\":[]}");

        var page = await client.ListReleasesAsync();

        Assert.Equal("?page[number]=1&page[size]=100", SentQuery(handler));
        Assert.False(page.HasMore);
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => client.ListReleasesAsync(new ListReleasesOptions { PageNumber = 0 }));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => client.ListReleasesAsync(new ListReleasesOptions { PageSize = 0 }));
    }

    [Fact]
    public async Task GetRelease_ReadsOneRelease()
    {
        var (client, handler) = MakeClient();
        handler.Enqueue(HttpStatusCode.OK, $"{{\"data\":{Resource}}}");

        var release = await client.GetReleaseAsync(ReleaseId);

        Assert.EndsWith($"/releases/{ReleaseId}", handler.Requests[0].Request.RequestUri!.AbsolutePath, StringComparison.Ordinal);
        Assert.Equal("1.4.0", release.Version);
    }

    [Fact]
    public async Task UpgradeCheck_SendsThePackageForImages()
    {
        var (client, handler) = MakeClient();
        handler.Enqueue(HttpStatusCode.NoContent, "");

        var check = await client.CheckForUpgradeAsync(new UpgradeCheckRequest
        {
            ProductId = Guid.NewGuid(),
            Platform = "linux/amd64",
            Filetype = "oci",
            Version = "1.0.0",
            Package = "my-app",
        });

        Assert.False(check.UpgradeOffered);
        Assert.Contains("platform=linux/amd64&filetype=oci&version=1.0.0&package=my-app", SentQuery(handler), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(400, "INVALID_QUERY")]
    [InlineData(400, "INVALID_PATH")]
    [InlineData(400, "INVALID_REQUEST_BODY")]
    [InlineData(415, "UNSUPPORTED_MEDIA_TYPE")]
    [InlineData(422, "UNPROCESSABLE_BODY")]
    public async Task AnExtractorRejection_KeepsStatusCodeAndDetail(int status, string code)
    {
        var (client, handler) = MakeClient();
        handler.Enqueue((HttpStatusCode)status, $"{{\"errors\":[{{\"status\":\"{status}\",\"code\":\"{code}\",\"detail\":\"why\"}}]}}");

        var failure = await Assert.ThrowsAsync<TamgaApiException>(() => client.GetReleaseAsync(ReleaseId));

        Assert.Equal((status, code, "why"), (failure.Error.Status, failure.Error.Code, failure.Error.Detail));
    }

    [Fact]
    public async Task ADownloadOfAnUnfinishedArtifact_IsTyped()
    {
        var (client, handler) = MakeClient();
        handler.Enqueue(HttpStatusCode.Conflict, "{\"errors\":[{\"status\":\"409\",\"code\":\"ARTIFACT_NOT_READY\",\"detail\":\"no upload\"}]}");

        await Assert.ThrowsAsync<ArtifactNotReadyException>(() => client.GetArtifactDownloadUrlAsync(Guid.NewGuid()));
    }
}

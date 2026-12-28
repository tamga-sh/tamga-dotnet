using Tamga.Sdk.Models;
using Tamga.Sdk.Offline;
using Xunit;

namespace Tamga.Sdk.Tests;

/// <summary>
/// Needs a running Tamga server: runs only when <c>TAMGA_TEST_URL</c>, <c>TAMGA_TEST_ACCOUNT</c> and
/// <c>TAMGA_TEST_LICENSE_KEY</c> are all set.
/// </summary>
public sealed class LiveServerFactAttribute : FactAttribute
{
    public LiveServerFactAttribute()
    {
        if (new[] { "TAMGA_TEST_URL", "TAMGA_TEST_ACCOUNT", "TAMGA_TEST_LICENSE_KEY" }
            .Any(name => string.IsNullOrEmpty(Environment.GetEnvironmentVariable(name))))
        {
            Skip = "Live server test: set TAMGA_TEST_URL, TAMGA_TEST_ACCOUNT and TAMGA_TEST_LICENSE_KEY.";
        }
    }
}

public class LiveServerTests
{
    private static string Env(string name) => Environment.GetEnvironmentVariable(name)!;

    [LiveServerFact]
    public async Task AnInstallationIdentity_ActivatesPingsTwiceAndDeactivates()
    {
        using var client = new TamgaClient(new TamgaClientOptions
        {
            BaseUrl = Env("TAMGA_TEST_URL"),
            AccountId = Env("TAMGA_TEST_ACCOUNT"),
            Auth = new AuthTransport.License(Env("TAMGA_TEST_LICENSE_KEY")),
        });
        var license = (await client.ValidateByKeyAsync(Env("TAMGA_TEST_LICENSE_KEY"))).License;
        var identity = InstallationIdentity.LoadOrCreate(new MemoryOfflineStateBackend());

        var (machine, _) = await client.ActivateInstallationAsync(
            identity, new CreateMachineRequest { Fingerprint = identity.Fingerprint, LicenseId = license.Id });
        try
        {
            var first = await client.PingHeartbeatWithSequenceAsync(machine.Id, identity.HeartbeatSequence);
            var second = await client.PingHeartbeatWithSequenceAsync(machine.Id, identity.HeartbeatSequence);

            Assert.Equal(HeartbeatSequenceStatus.Enrolled, first.SequenceStatus);
            Assert.Equal(HeartbeatSequenceStatus.Ok, second.SequenceStatus);
        }
        finally
        {
            await client.DeleteMachineAsync(machine.Id);
        }
    }
}

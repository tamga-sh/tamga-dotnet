using Tamga.Sdk.Models;

namespace Tamga.Sdk.Checkout;

/// <summary>Entry points that verify a license file and its machine file TOGETHER.</summary>
public static class OfflineFiles
{
    /// <summary>
    /// The recommended single entry point for offline activation: verifies a <c>.lic</c> and a
    /// <c>.machine</c> against an embedded <see cref="SigningKeySet"/> and checks that they belong
    /// to each other and to this machine.
    /// </summary>
    /// <param name="licensePem">The <c>.lic</c> PEM text.</param>
    /// <param name="machinePem">The <c>.machine</c> PEM text.</param>
    /// <param name="licenseKey">The license key; decrypts encrypted files and must match a plain <c>.lic</c>.</param>
    /// <param name="fingerprint">This machine's fingerprint; must be the one the machine file was issued for.</param>
    /// <param name="keySet">
    /// Keys compiled into the application. An application installed on a customer's machine must
    /// never merge keys fetched at runtime into this set — see <see cref="SigningKeySet"/>.
    /// </param>
    /// <param name="options">
    /// The application's requirements for the license; <see cref="LicenseVerifyOptions.RequireEncrypted"/>,
    /// <see cref="LicenseVerifyOptions.RequireExpiry"/> and the clock apply to the machine file too.
    /// <see langword="null"/> uses the defaults, which is NOT what a production app should do —
    /// set <see cref="LicenseVerifyOptions.ExpectedProductId"/>.
    /// </param>
    /// <returns>Both verified files.</returns>
    /// <remarks>
    /// On top of each file's own checks it requires <c>machine.license_id == license.id</c>
    /// (<see cref="LicenseMismatchException"/>), <c>machine.policy_id == license.policy_id</c>
    /// (<see cref="PolicyMismatchException"/>) and the machine file's fingerprint to equal the
    /// caller's (<see cref="FingerprintMismatchException"/>). Machine files verify with
    /// <see cref="LicenseScheme.Ed25519Sign"/>, the only scheme the key-set path accepts.
    /// </remarks>
    public static VerifiedLicenseAndMachine VerifyLicenseAndMachine(
        string licensePem,
        string machinePem,
        string licenseKey,
        string fingerprint,
        SigningKeySet keySet,
        LicenseVerifyOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(licensePem);
        ArgumentNullException.ThrowIfNull(machinePem);
        ArgumentNullException.ThrowIfNull(keySet);
        options ??= new LicenseVerifyOptions();

        var license = LicenseFile.Parse(licensePem).VerifyWithKeySet(keySet, licenseKey, options);

        var machineOptions = new MachineVerifyOptions
        {
            RequireEncrypted = options.RequireEncrypted,
            RequireExpiry = options.RequireExpiry,
            ExpectedLicenseId = license.License.Id,
            ExpectedPolicyIds = [license.License.PolicyId!.Value],
            TimeProvider = options.TimeProvider,
        };
        var machine = MachineFile.Parse(machinePem)
            .VerifyWithKeySet(LicenseScheme.Ed25519Sign, keySet, licenseKey, fingerprint, machineOptions);

        if (!string.Equals(machine.Machine.Fingerprint, fingerprint, StringComparison.Ordinal))
        {
            throw new FingerprintMismatchException();
        }

        return new VerifiedLicenseAndMachine(license, machine);
    }
}

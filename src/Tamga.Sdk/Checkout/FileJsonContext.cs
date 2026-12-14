using System.Text.Json.Serialization;
using Tamga.Sdk.Models;

namespace Tamga.Sdk.Checkout;

/// <summary>
/// Source-generated JSON metadata for the licence and machine file formats, so reading a file needs no runtime reflection and
/// stays trimming- and Native AOT-safe (offline verification runs on machines the application ships to). The options match
/// <see cref="TamgaJsonOptions.Default"/>, which the reflection path used before.
/// </summary>
[JsonSourceGenerationOptions(
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    PropertyNameCaseInsensitive = true,
    NumberHandling = JsonNumberHandling.AllowReadingFromString)]
[JsonSerializable(typeof(LicenseFileCertificate))]
[JsonSerializable(typeof(LicenseFilePayload))]
[JsonSerializable(typeof(MachineFileCertificate))]
[JsonSerializable(typeof(MachineFilePayload))]
internal sealed partial class FileJsonContext : JsonSerializerContext;

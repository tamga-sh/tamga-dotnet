using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Xunit;

namespace Tamga.Sdk.Tests.Hardware;

/// <summary>
/// The ONE call shape that compiled against 2.3.1 and does not compile on this branch, pinned so it cannot
/// change silently. <c>client.ActivateMachineAsync(null!, null)</c> is ambiguous (CS0121) because
/// <c>null</c> converts to <see cref="HardwareFingerprint"/> (new overload, fingerprint first) as well as to
/// <c>CreateMachineRequest</c> (old). It is a degenerate shape, in practice a consumer's null-guard test, and
/// the fix at the call site is a cast: <c>(CreateMachineRequest)null!</c>. Documented in the README and the PR.
/// Every OTHER old call shape is compiled by <c>tests/Tamga.Sdk.CompileTests</c>.
/// </summary>
public class CallShapeDiagnosticsTests
{
    private static IReadOnlyList<Diagnostic> Compile(string statement)
    {
        var source = $$"""
            #nullable enable
            using System.Threading;
            using System.Threading.Tasks;
            using Tamga.Sdk;
            using Tamga.Sdk.Models;

            internal static class Shapes
            {
                internal static async Task Run(TamgaClient client, CreateMachineRequest request, Scope scope, CancellationToken ct)
                {
                    {{statement}}
                    await Task.CompletedTask;
                }
            }
            """;

        var trusted = ((string)AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES")!).Split(Path.PathSeparator);
        var references = trusted
            .Append(typeof(TamgaClient).Assembly.Location)
            .Distinct()
            .Select(static path => (MetadataReference)MetadataReference.CreateFromFile(path));
        var compilation = CSharpCompilation.Create(
            "CallShape",
            [CSharpSyntaxTree.ParseText(source, new CSharpParseOptions(LanguageVersion.Latest))],
            references,
            new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary, nullableContextOptions: NullableContextOptions.Enable));

        return [.. compilation.GetDiagnostics().Where(static d => d.Severity == DiagnosticSeverity.Error)];
    }

    [Fact]
    public void TheHarness_CompilesAnOrdinaryShapeCleanly() =>
        Assert.Empty(Compile("_ = await client.ActivateMachineAsync(request, null);"));

    [Theory]
    [InlineData("_ = await client.ActivateMachineAsync(null!, null);")]
    [InlineData("_ = await client.ActivateMachineAsync(null!, null, false);")]
    [InlineData("_ = await client.ActivateMachineIdempotentAsync(null!, null);")]
    public void ADoubleNull_IsAmbiguous_ExactlyCS0121(string statement)
    {
        var diagnostics = Compile(statement);

        Assert.Equal(["CS0121"], diagnostics.Select(static d => d.Id));
    }

    [Theory]
    [InlineData("_ = await client.ActivateMachineAsync((CreateMachineRequest)null!, null);")]
    [InlineData("_ = await client.ActivateMachineAsync((CreateMachineRequest)null!, null, false);")]
    [InlineData("_ = await client.ActivateMachineIdempotentAsync((CreateMachineRequest)null!, null);")]
    [InlineData("_ = await client.ActivateMachineAsync(null!, request);")]
    public void CastingTheRequest_RestoresTheShape(string statement) =>
        Assert.Empty(Compile(statement));
}

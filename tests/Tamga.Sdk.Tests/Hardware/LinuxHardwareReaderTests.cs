using System.Text;
using System.Text.Json;
using Xunit;

namespace Tamga.Sdk.Tests.Hardware;

public sealed class LinuxHardwareReaderTests
{
    private static IEnumerable<string> TreeFiles =>
        Directory.EnumerateFiles(Path.Combine(HardwareVectors.Directory, "linux-tree"), "*.json")
            .Select(static path => Path.GetFileName(path))
            .Order(StringComparer.Ordinal);

    public static TheoryData<string> Trees
    {
        get
        {
            var data = new TheoryData<string>();
            foreach (var file in TreeFiles)
            {
                data.Add(file);
            }

            return data;
        }
    }

    /// <summary>A temp directory holding one materialised tree; removed (links, not their targets) on dispose.</summary>
    private sealed class MaterialisedTree : IDisposable
    {
        internal MaterialisedTree(JsonElement manifest)
        {
            Root = Path.Combine(Path.GetTempPath(), "tamga-hwfp-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(Root);

            if (manifest.TryGetProperty("dirs", out var dirs))
            {
                foreach (var dir in dirs.EnumerateArray())
                {
                    Directory.CreateDirectory(Path.Join(Root, dir.GetString()));
                }
            }

            if (manifest.TryGetProperty("files", out var files))
            {
                foreach (var file in files.EnumerateObject())
                {
                    Write(file.Name, Encoding.UTF8.GetBytes(file.Value.GetString()!));
                }
            }

            if (manifest.TryGetProperty("files_hex", out var filesHex))
            {
                foreach (var file in filesHex.EnumerateObject())
                {
                    Write(file.Name, Convert.FromHexString(file.Value.GetString()!));
                }
            }

            if (manifest.TryGetProperty("symlinks", out var links))
            {
                foreach (var link in links.EnumerateObject())
                {
                    var path = Path.Join(Root, link.Name);
                    Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                    File.CreateSymbolicLink(path, link.Value.GetString()!);
                }
            }
        }

        internal string Root { get; }

        private void Write(string relative, byte[] bytes)
        {
            var path = Path.Join(Root, relative);
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllBytes(path, bytes);
        }

        public void Dispose()
        {
            try
            {
                Directory.Delete(Root, recursive: true);
            }
            catch (IOException)
            {
                // A leftover temp directory is not a test failure; the OS temp cleaner removes it.
            }
        }
    }

    [UnixOnlyTheory]
    [MemberData(nameof(Trees))]
    public void EverySourceOfTheTree_MatchesTheVectors(string file)
    {
        var manifest = HardwareVectors.Load(Path.Combine("linux-tree", file));
        using var tree = new MaterialisedTree(manifest);
        var reader = new LinuxHardwareReader(tree.Root);

        foreach (var expected in manifest.GetProperty("expect").EnumerateObject())
        {
            Assert.True(HardwareVectors.TryParseSource(expected.Name, out var source), expected.Name);
            Assert.Equal(
                HardwareVectors.Describe(expected.Value),
                HardwareVectors.Describe(reader.Read(source)));
        }
    }

    [UnixOnlyTheory]
    [MemberData(nameof(Trees))]
    public void EveryDetectOfTheTree_MatchesTheVectors(string file)
    {
        var manifest = HardwareVectors.Load(Path.Combine("linux-tree", file));
        if (!manifest.TryGetProperty("detect", out var detects))
        {
            return;
        }

        using var tree = new MaterialisedTree(manifest);
        var reader = new LinuxHardwareReader(tree.Root);
        foreach (var detect in detects.EnumerateArray())
        {
            if (!HardwareVectors.TryReadPin(detect.GetProperty("sources"), out var pin))
            {
                continue; // an unknown label cannot be expressed through the typed API
            }

            var options = new HardwareFingerprintOptions { Sources = pin, AllowOsInstallIds = detect.GetProperty("allow_os_install_ids").GetBoolean() };
            var ns = detect.GetProperty("namespace").GetString()!;
            var expect = detect.GetProperty("expect");
            var label = $"{file} / {HardwareVectors.Name(detect)}";

            if (expect.TryGetProperty("fingerprint", out var fingerprint))
            {
                var result = HardwareDetector.Detect(ns, options, HardwarePlatform.Linux, reader);
                Assert.True(fingerprint.GetString() == result.Value, label);
                Assert.Equal(expect.GetProperty("source").GetString(), result.SourceLabel);
                Assert.Equal(expect.GetProperty("strength").GetString(), result.StrengthLabel);
                continue;
            }

            switch (expect.GetProperty("error").GetString())
            {
                case "no-usable-source":
                    var ex = Assert.Throws<NoUsableFingerprintSourceException>(() => HardwareDetector.Detect(ns, options, HardwarePlatform.Linux, reader));
                    Assert.True(
                        expect.GetProperty("reasons").EnumerateArray().Select(r => $"{r.GetProperty("source").GetString()}={r.GetProperty("reason").GetString()}")
                            .SequenceEqual(ex.Tried.Select(t => $"{HardwareFingerprintWire.Label(t.Source)}={HardwareFingerprintWire.Label(t.Reason)}")),
                        label);
                    break;
                case "invalid-namespace":
                    Assert.Throws<InvalidFingerprintNamespaceException>(() => HardwareDetector.Detect(ns, options, HardwarePlatform.Linux, reader));
                    break;
                case "invalid-options":
                    Assert.Throws<InvalidFingerprintOptionsException>(() => HardwareDetector.Detect(ns, options, HardwarePlatform.Linux, reader));
                    break;
                case var other:
                    Assert.Fail($"{label}: unknown expected error '{other}'.");
                    break;
            }
        }
    }

    [Fact]
    public void TheTreeVectors_AreFound()
    {
        // Guards the iteration itself: an empty glob would make the two theories above pass vacuously.
        Assert.True(TreeFiles.Count() >= 100);
    }
}

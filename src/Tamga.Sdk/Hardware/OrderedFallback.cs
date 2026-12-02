namespace Tamga.Sdk;

/// <summary>
/// The "X, then Y" rule inside one source (contract 3.3): a candidate that does not exist is
/// skipped; the first existing candidate whose value is usable wins, so an empty, invalid or
/// placeholder candidate falls through; if none is usable the reason is the FIRST existing
/// candidate's, or <c>missing</c> if none exists.
/// </summary>
internal static class OrderedFallback
{
    /// <summary>
    /// Resolves lazily, in order: a later candidate is evaluated only if every earlier one was
    /// absent or unusable. A candidate returns <see langword="null"/> when it does not exist.
    /// </summary>
    internal static SourceRead Resolve(IEnumerable<Func<SourceRead?>> candidates)
    {
        SourceRead? firstExisting = null;
        foreach (var candidate in candidates)
        {
            var result = candidate();
            if (result is not { } read)
            {
                continue;
            }

            if (read.IsUsable)
            {
                return read;
            }

            firstExisting ??= read;
        }

        return firstExisting ?? SourceRead.Fail(HardwareFingerprintUnavailableReason.Missing);
    }
}

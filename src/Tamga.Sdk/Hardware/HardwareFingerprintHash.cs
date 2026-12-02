namespace Tamga.Sdk;

/// <summary>
/// The §3.6 hash: the existing v1 <see cref="MachineFingerprint.Compute(IEnumerable{KeyValuePair{string, string}})"/>
/// over four labelled components. There is deliberately no hashing code of its own.
/// </summary>
internal static class HardwareFingerprintHash
{
    private const int UuidLength = 36;

    /// <summary>The namespaced fingerprint of one normalised value read from <paramref name="source"/>.</summary>
    public static string Compute(string namespaceUuid, HardwareFingerprintSource source, string normalisedValue)
    {
        ValidateNamespace(namespaceUuid);
        return MachineFingerprint.Compute(
            ("scheme", HardwareFingerprintWire.Scheme),
            ("ns", namespaceUuid),
            ("source", HardwareFingerprintWire.Label(source)),
            ("value", normalisedValue));
    }

    /// <summary>The namespace of a detected fingerprint: <paramref name="accountId"/> as lowercase hyphenated text.</summary>
    public static string NamespaceOf(Guid accountId) => accountId.ToString("D");

    /// <summary>
    /// Requires a UUID in lowercase hyphenated <c>8-4-4-4-12</c> form and nothing else — not an
    /// uppercase one, not braces, not a slug, not the empty string.
    /// </summary>
    /// <exception cref="InvalidFingerprintNamespaceException">The text is not in that form.</exception>
    public static void ValidateNamespace(string? text)
    {
        if (text is null || text.Length != UuidLength || !IsLowerHyphenatedUuid(text))
        {
            // The text is the caller's own configuration, not a value read from the machine, but
            // it is still not echoed: a slug a caller pasted may be a secret by another name.
            throw new InvalidFingerprintNamespaceException(
                "The fingerprint namespace must be a UUID in lowercase hyphenated form (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx). " +
                "A slug is refused; pass the account UUID.");
        }
    }

    private static bool IsLowerHyphenatedUuid(string text)
    {
        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (i is 8 or 13 or 18 or 23)
            {
                if (c != '-')
                {
                    return false;
                }
            }
            else if (!(c is >= '0' and <= '9' || c is >= 'a' and <= 'f'))
            {
                return false;
            }
        }

        return true;
    }
}

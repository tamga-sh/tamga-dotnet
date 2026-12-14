using System.Text;

namespace Tamga.Sdk.Offline;

/// <summary>What an offline request asks the server for.</summary>
public enum OfflineRequestKind
{
    /// <summary>Activate this machine: a new seat, or the same machine adopted again.</summary>
    Activate,

    /// <summary>Issue a fresh bundle for the machine that already holds one.</summary>
    Renew,

    /// <summary>
    /// Hand this machine's seat back. Build it with <c>OfflineActivator.CreateDeactivationReceipt</c>,
    /// never with <c>OfflineActivator.CreateRequest</c>.
    /// </summary>
    Deactivate,
}

/// <summary>
/// The optional description of this machine the console shows next to the seat. Every member is
/// optional and is left out of the request when <see langword="null"/>.
/// </summary>
public sealed record OfflineMachineInfo
{
    /// <summary>A display name, 1 to 255 bytes of UTF-8 under the free-text rule of the request format.</summary>
    public string? Name { get; init; }

    /// <summary>The host name, 1 to 255 bytes under the free-text rule.</summary>
    public string? Hostname { get; init; }

    /// <summary>The platform label (for example <c>linux</c>), 1 to 255 bytes under the free-text rule.</summary>
    public string? Platform { get; init; }

    /// <summary>Logical cores, 0 to <see cref="int.MaxValue"/>.</summary>
    public int? Cores { get; init; }

    /// <summary>Memory in MEGABYTES, like the online API (not bytes), 0 or more.</summary>
    public long? Memory { get; init; }

    /// <summary>Disk in MEGABYTES, like the online API (not bytes), 0 or more.</summary>
    public long? Disk { get; init; }
}

/// <summary>A built <c>tor1</c> offline request, ready to be shown, scanned or saved.</summary>
public sealed class OfflineRequest
{
    internal OfflineRequest(OfflineRequestKind kind, string text, string fileName, string? url)
    {
        Kind = kind;
        Text = text;
        FileName = fileName;
        Url = url;
    }

    /// <summary>What the request asks for.</summary>
    public OfflineRequestKind Kind { get; }

    /// <summary>
    /// The request: <c>"tor1."</c> plus base64url (no padding) of the payload, at most 1536 bytes. Its
    /// SHA-256 is the request digest the bundle echoes. Never edit or trim it: the digest binds the text
    /// exactly as transmitted.
    /// </summary>
    public string Text { get; }

    /// <summary><c>tamga-&lt;kind&gt;-&lt;first 8 hex of SHA-256(fingerprint)&gt;.req</c>.</summary>
    public string FileName { get; }

    /// <summary>
    /// The URL of the offline activation page with the request in the URL fragment (browsers never send
    /// a fragment to a server), <c>&lt;page base URL&gt;/&lt;account id&gt;/activate#r=&lt;text&gt;</c>.
    /// <see langword="null"/> unless the configuration names a page base URL. Libraries do not render QR
    /// codes: the application renders this string.
    /// </summary>
    public string? Url { get; }

    /// <summary>The content of the <c>.req</c> file: <see cref="Text"/> plus one <c>\n</c>.</summary>
    public byte[] FileBytes => Encoding.ASCII.GetBytes(Text + "\n");

    /// <inheritdoc/>
    public override string ToString() => $"OfflineRequest {{ Kind = {Kind}, FileName = {FileName}, Length = {Text.Length} }}";
}

using Tamga.Sdk.Crypto;
using Tamga.Sdk.Models;

namespace Tamga.Sdk.Checkout;

/// <summary>
/// The trusted ML-DSA-87 keys an offline file is allowed to have been signed by, indexed by the
/// <c>kid</c> its claims name.
/// </summary>
/// <remarks>
/// <para>
/// <b>Why a set.</b> Verifying against one embedded public key strands every file signed before
/// the account's last key rotation. A set holds the current key and the retired ones, so a file
/// that predates a rotation still verifies.
/// </para>
/// <para>
/// <b>How keys are tried.</b> Every usable key in the set is tried against the signature
/// <em>before</em> a byte of the signed input is decoded. A file or proof that verifies against
/// any held key is good, and the key that verified it is returned. When none verifies, the result
/// is <see cref="SignatureVerificationException"/> listing the <c>kid</c>s the set holds; the
/// unverified payload is never decoded, decrypted or parsed to say which key it claims, because
/// nothing read from it may influence the outcome. Files and proofs accept retired keys: they are
/// long-lived. A signed validation response is live, so it is verified only with the one key its
/// <c>keyid</c> names, and only when that key is <see cref="SigningKey.IsLive">live</see>.
/// </para>
/// <para>
/// <b>Trust anchor rule.</b> A client application installed on a customer's machine or site must
/// verify only against keys compiled into its build, built with <see cref="FromPublicKeys(string[])"/>,
/// and must never merge keys fetched at runtime (<c>GetSigningKeySetAsync</c>,
/// <see cref="FromResources"/>) into that set: merging lets a rogue host, a TLS-intercepting proxy
/// or an edited config inject the attacker's own key and sign any license. Rotation is handled by
/// shipping the new public key in a release before rotating, and keeping retired keys in the set.
/// Fetching and refreshing the set when no held key verifies are for vendor backends only.
/// </para>
/// <para>
/// <b>ML-DSA-87 only.</b> Every key the server publishes is ML-DSA-87, and every <c>.lic</c>,
/// <c>.machine</c>, offline proof and signed response is signed by the account's active key, so one
/// set verifies all four — each under its own FIPS 204 context string (<see cref="SigningContext"/>),
/// so a signature made for one format never verifies as another. A file whose <c>alg</c> is not one
/// of the two ML-DSA-87 values is refused before any key is tried, and a key set row of another
/// algorithm is never usable.
/// </para>
/// <para>
/// <b>An empty set is not an error, but it is no longer the norm.</b> An account created before
/// the server's key-set backfill may still answer <c>{"data": []}</c> from a server that has not
/// run its startup sweep; after it, every account publishes its active key from creation. Pin the
/// account's published key with <see cref="SigningKey.FromMlDsa87PublicKey"/> and verification
/// works before the backfill as well as after it.
/// </para>
/// </remarks>
public sealed class SigningKeySet
{
    private readonly IReadOnlyList<SigningKey> _keys;

    /// <summary>A set holding no keys. Every verification through it reports <see cref="SignatureVerificationException"/>.</summary>
    public static SigningKeySet Empty { get; } = new(Array.Empty<SigningKey>());

    /// <summary>
    /// Builds a set from keys the caller already holds. In a client application these are
    /// constants compiled into the build — see the trust anchor rule on <see cref="SigningKeySet"/>.
    /// </summary>
    /// <remarks>
    /// Keys whose <see cref="SigningKey.Algorithm"/> is not ML-DSA-87, or whose
    /// <see cref="SigningKey.PublicKey"/> is not a 2614-byte ML-DSA-87 SubjectPublicKeyInfo, are kept in
    /// <see cref="Keys"/> but never returned by <see cref="Find"/> — see <see cref="UsableKeys"/>.
    /// </remarks>
    /// <param name="keys">The keys to index.</param>
    public SigningKeySet(IEnumerable<SigningKey> keys)
    {
        ArgumentNullException.ThrowIfNull(keys);
        _keys = keys.ToList();
    }

    /// <summary>
    /// Builds a set from public keys pinned by the caller, each the standard base64 of an ML-DSA-87
    /// SubjectPublicKeyInfo DER (the account's <c>mlDsa87PublicKey</c>), deriving each <c>kid</c>
    /// locally so this works with no network access at all.
    /// </summary>
    /// <remarks>
    /// <b>Strict on purpose</b>, unlike <see cref="FromResources"/>: a key that is not a valid ML-DSA-87
    /// SubjectPublicKeyInfo (wrong base64, wrong length, another algorithm's prefix) throws
    /// rather than being skipped. A typo in a key pinned in an
    /// application binary must fail loudly at startup, not silently produce a set that reports
    /// every genuine file in the field as failing verification.
    /// </remarks>
    /// <param name="publicKeys">The base64 public keys to pin.</param>
    /// <exception cref="ArgumentException">A key is not a valid ML-DSA-87 SubjectPublicKeyInfo.</exception>
    public static SigningKeySet FromPublicKeys(params string[] publicKeys)
        => FromPublicKeys((IEnumerable<string>)publicKeys);

    /// <inheritdoc cref="FromPublicKeys(string[])"/>
    public static SigningKeySet FromPublicKeys(IEnumerable<string> publicKeys)
    {
        ArgumentNullException.ThrowIfNull(publicKeys);

        var keys = new List<SigningKey>();
        foreach (var publicKey in publicKeys)
        {
            if (publicKey is null)
            {
                throw new ArgumentException("A pinned signing key was null.", nameof(publicKeys));
            }

            SigningKey key;
            try
            {
                key = SigningKey.FromMlDsa87PublicKey(publicKey);
            }
            catch (FormatException ex)
            {
                throw new ArgumentException($"Pinned signing key '{publicKey}' is not valid base64.", nameof(publicKeys), ex);
            }

            if (!key.TryGetPublicKeyBytes(out _))
            {
                throw new ArgumentException(
                    $"Pinned signing key '{publicKey}' is not a {SigningKey.MlDsa87PublicKeyLength}-byte ML-DSA-87 SubjectPublicKeyInfo. " +
                    "A mistyped pinned key must fail at startup — skipping it would make every genuine file fail verification.",
                    nameof(publicKeys));
            }

            keys.Add(key);
        }

        return new SigningKeySet(keys);
    }

    /// <summary>
    /// Builds a set from the account's published key set, as returned by
    /// <c>TamgaClient.ListSigningKeysAsync</c>.
    /// </summary>
    /// <remarks>
    /// <b>Lenient where <see cref="FromPublicKeys(string[])"/> is strict, and for the opposite reason:</b>
    /// this input is the server's whole key history, and one unusable row — a future non-ML-DSA-87
    /// algorithm, a legacy key that does not decode — must not strand every file the account has
    /// already signed. Such rows are retained in <see cref="Keys"/> for diagnostics but excluded
    /// from <see cref="UsableKeys"/> and never tried.
    ///
    /// Each row's <c>kid</c> is computed locally from its SPKI; a row whose served <c>id</c> differs
    /// is skipped (listed in <see cref="InconsistentKeys"/>, never used), so a served id can never
    /// make a key answer to a <c>kid</c> that is not its own. A row's <c>status</c> and
    /// <c>retired</c> decide only whether it is <see cref="SigningKey.IsLive">live</see> for signed
    /// validation responses; files and proofs accept every usable key.
    /// </remarks>
    /// <param name="resources">The JSON:API resources from the key-set endpoint.</param>
    public static SigningKeySet FromResources(IEnumerable<SigningKeyResource> resources)
    {
        ArgumentNullException.ThrowIfNull(resources);
        return new SigningKeySet(resources.Select(SigningKey.FromResource));
    }

    /// <summary>Every key the set was built from, usable or not, in the order supplied.</summary>
    public IReadOnlyList<SigningKey> Keys => _keys;

    /// <summary>
    /// The keys that can actually verify something: ML-DSA-87, with a public key that is a
    /// 2614-byte ML-DSA-87 SubjectPublicKeyInfo, and an id equal to the <c>kid</c> computed from
    /// that key.
    /// </summary>
    /// <remarks>
    /// Compare against <see cref="Keys"/> when you need to know that something was dropped — a set
    /// that fetched ten rows and can use none of them is a very different situation from an empty
    /// account, and both are silent otherwise.
    /// </remarks>
    public IReadOnlyList<SigningKey> UsableKeys => _keys.Where(IsUsable).ToList();

    /// <summary>
    /// Keys that are otherwise usable but whose id disagrees with the <c>kid</c> computed from their
    /// public key. They are skipped, never used.
    /// </summary>
    /// <remarks>
    /// Always empty against a correct server. Non-empty means either the server labelled a key
    /// inconsistently or this SDK's <see cref="Crypto.MlDsa87.KeyId(string)"/> has drifted from
    /// the server's <c>key_material::key_id</c> — worth reporting upstream either way.
    /// </remarks>
    public IReadOnlyList<SigningKey> InconsistentKeys =>
        _keys.Where(k => HasUsableShape(k) && !k.KeyIdIsSelfConsistent).ToList();

    /// <summary>The <c>kid</c>s this set can verify against. Useful in a log line beside a failure.</summary>
    public IReadOnlyList<string> KeyIds => UsableKeys.Select(k => k.KeyId).ToList();

    /// <summary>How many usable keys the set holds.</summary>
    public int Count => UsableKeys.Count;

    /// <summary>Whether the set holds no usable key at all.</summary>
    /// <remarks>Not an error in itself — every verification through such a set reports <see cref="SignatureVerificationException"/> — but it is almost always a sign that the fetch or the pinned key list is wrong: after the server's key-set backfill every account publishes at least its active key. See the type-level note.</remarks>
    public bool IsEmpty => Count == 0;

    /// <summary>
    /// The usable key this set holds under <paramref name="keyId"/>, or <see langword="null"/>.
    /// </summary>
    /// <remarks>
    /// Matching is exact and case-sensitive: the server emits lowercase hex. A usable key's id is
    /// always the <c>kid</c> computed from its public key (see <see cref="UsableKeys"/>). The key
    /// may be retired; check <see cref="SigningKey.IsLive"/> where that matters.
    /// </remarks>
    /// <param name="keyId">The <c>kid</c> to look up.</param>
    public SigningKey? Find(string keyId)
    {
        if (string.IsNullOrEmpty(keyId))
        {
            return null;
        }

        foreach (var key in _keys)
        {
            if (IsUsable(key) && string.Equals(key.KeyId, keyId, StringComparison.Ordinal))
            {
                return key;
            }
        }

        return null;
    }

    /// <summary>
    /// The first usable key for which <paramref name="verifiesWith"/> answers
    /// <see langword="true"/> when handed its SubjectPublicKeyInfo DER bytes, or <see langword="null"/>
    /// when none does. Keys are tried in the order supplied; unusable rows are skipped.
    /// </summary>
    internal SigningKey? FindVerifyingKey(Func<byte[], bool> verifiesWith)
    {
        foreach (var key in _keys)
        {
            if (IsUsable(key) && key.TryGetPublicKeyBytes(out var publicKey) && verifiesWith(publicKey))
            {
                return key;
            }
        }

        return null;
    }

    /// <summary>
    /// The error for "no usable key in this set verified the signature". It names the <c>kid</c>s
    /// the set holds and nothing from the unverified input: an unverified payload is never decoded,
    /// decrypted or parsed, not even to label a failure.
    /// </summary>
    /// <param name="what">"License file", "Machine file" or "Offline proof", for the message.</param>
    internal SignatureVerificationException NoKeyVerified(string what) =>
        new($"{what} signature verification failed against every usable key in the supplied key set ({DescribeHeldKeys()}). " +
            "The input is forged, corrupted, or signed by a key this set does not hold (a vendor backend refreshes its set; " +
            "a client application ships a release carrying the new key).");

    private string DescribeHeldKeys() => Count == 0 ? "the set held no usable key" : $"had: {string.Join(", ", KeyIds)}";

    private static bool IsUsable(SigningKey key) => HasUsableShape(key) && key.KeyIdIsSelfConsistent;

    private static bool HasUsableShape(SigningKey key) =>
        !string.IsNullOrEmpty(key.KeyId) && key.IsMlDsa87 && key.TryGetPublicKeyBytes(out _);
}

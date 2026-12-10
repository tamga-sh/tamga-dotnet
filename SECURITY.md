# Security Policy

## Scope

`tamga-dotnet` reimplements every cryptographic verification primitive natively in C# rather than binding to `tamga-c`. The highest-risk code lives in:

- [`src/Tamga.Sdk/Crypto/`](src/Tamga.Sdk/Crypto/) — ML-DSA-87 verification with a FIPS 204 context string (BouncyCastle.Cryptography), AES-256-GCM, and the HKDF-SHA256 key derivation used by both offline file formats.
- [`src/Tamga.Sdk/ResponseSigning.cs`](src/Tamga.Sdk/ResponseSigning.cs) — the signed validation response envelope (RFC 9421 subset).
- [`src/Tamga.Sdk/Checkout/`](src/Tamga.Sdk/Checkout/) — `.lic`/`.machine` file parse/verify/decrypt.
- [`src/Tamga.Sdk/Proof.cs`](src/Tamga.Sdk/Proof.cs), [`src/Tamga.Sdk/ProofV3.cs`](src/Tamga.Sdk/ProofV3.cs) — offline proof generate/verify.

## Supported Versions

The latest published minor version receives security fixes. From 1.x
onwards, the two most recent minor versions receive security patches.

## Reporting a Vulnerability

**Do not open a public GitHub issue for a suspected security vulnerability.**

Report it privately via GitHub's [private vulnerability reporting](https://github.com/tamga-sh/tamga-dotnet/security/advisories/new)
feature on this repository. Include:

- The affected file(s)/function(s) and, if possible, a minimal reproduction.
- Whether the issue is a verification bypass (a forged `.lic`/`.machine` file
  or offline proof that this SDK would incorrectly accept as valid), an
  information leak, a denial-of-service via malformed/adversarial input, or
  something else.
- The version (git commit or tagged release) you tested against.

You should receive an initial response within 5 business days. Confirmed
vulnerabilities will be fixed in a private branch and disclosed via a GitHub
Security Advisory alongside the patched release; we will credit reporters
who wish to be credited.

## What Counts as a Vulnerability Here

Given this SDK's actual attack surface (an offline file/proof verifier, not
a server), the highest-severity class of bug is **a verifier that accepts
something it should reject** — for example, a signature check computed over
the wrong bytes, a scheme dispatch that picks the wrong algorithm, or an
offline proof that verifies against a differently-serialized (but
semantically equivalent) payload.

## What the Current Implementation Guarantees

- **Both offline file formats derive their AES-256-GCM key with
  HKDF-SHA256 (RFC 5869).** A `.lic` file uses
  `salt = "tamga:license-file-key-v1"`, `ikm = <license key>`,
  `info = "license-file"`
  (`src/Tamga.Sdk/Crypto/Hkdf.cs::Hkdf.DeriveLicenseFileKey`). A `.machine`
  file uses `salt = "tamga:machine-file-key-v1"`, `ikm = <license key>`,
  `info = <machine fingerprint>`
  (`src/Tamga.Sdk/Crypto/Hkdf.cs::Hkdf.DeriveMachineFileKey`), so a machine
  file cannot be decrypted anywhere but on the machine it was issued for.
  The pre-v2 license-file transform (the license key's raw UTF-8 bytes
  zero-padded to 32) has been **removed, not deprecated** — there is no code
  path left that can produce or consume it.
- **Only ML-DSA-87 offline files are accepted.** `LicenseFile.Parse` and
  `MachineFile.Parse` reject any certificate whose `alg` is not exactly
  `base64+ml-dsa-87` or `aes-256-gcm+ml-dsa-87`, and verification rejects a
  payload with no signed `meta` object, before any payload is handed back.
- **`exp` is enforced client-side, not opt-in.** The `iat`/`exp`/`jti`/`kid`
  claims live inside the signed bytes
  (`src/Tamga.Sdk/Models/License.cs::LicenseFileClaims`) and
  `LicenseFile.VerifyWithClaims` throws
  `LicenseFileExpiredException` once `exp` has passed, allowing a fixed
  60-second clock-skew tolerance
  (`LicenseFile.ClockSkewToleranceSeconds`). An overload takes the current
  time as a parameter so an application holding a server-supplied timestamp
  can avoid trusting a user-controlled system clock.
- **Signature verification fails closed, with one algorithm.** Every
  signature is ML-DSA-87 (FIPS 204, pure), exactly 4627 bytes, verified
  against a 2614-byte SubjectPublicKeyInfo whose fixed prefix and length are
  checked before the library sees it (`src/Tamga.Sdk/Crypto/MlDsa87.cs`). A
  malformed key, signature or library refusal is `false`, never an exception
  on the verification path.
- **The caller's API picks the FIPS 204 context, never the file.** Licence
  files verify under `tamga/license-file/v1`, machine files under
  `tamga/machine-file/v1`, offline proofs under `tamga/offline-proof/v3` and
  signed validation responses under `tamga/validation-response/v1`. The
  context is passed to the library as FIPS 204 encodes it, not prepended to
  the message. The `-----BEGIN … FILE-----` label is outside the signed bytes:
  it must match the API called (a machine file given to `LicenseFile.Parse`
  is rejected, and the reverse), and a relabelled file still fails its
  signature. Empty or foreign contexts never verify.
- **Signed validation responses verify with one live key.** The envelope
  (`{"meta":{"signed":{…}}}`) is parsed strictly — no unknown or duplicated
  member at any level — and the signature is checked only with the key whose
  `kid` the signature names, and only when that key is live: status exactly
  `"active"` and no `retired` value (`src/Tamga.Sdk/ResponseSigning.cs`,
  `SigningKey.IsLive`). A failure is never downgraded to the unsigned body.
- **An unverified payload is never read.** When no trusted key verifies a
  file or proof, the error is `SignatureVerificationException` naming the
  held kids; nothing is decoded, decrypted or parsed to label it. A fetched
  key whose served id differs from the kid computed from its public key is
  never used.
- **Strict JSON and fail-closed time inputs.** Files, proofs, signed
  responses and the signing-key list refuse duplicated keys (case-insensitive),
  `NaN`/`Infinity`, strings that are not valid text and trailing data, and map
  out-of-range numbers and unreadable text to the SDK's own typed error. A pre-epoch clock
  and `default(ProofMaxAge)` fail closed; only `ProofMaxAge.Unlimited`
  disables the proof age check.
- **HTTP 429 is handled client-side.**
  `src/Tamga.Sdk/Transport.cs::TamgaTransport.SendWithRetryAsync` retries a
  rate-limited request with jittered exponential backoff
  (`TamgaTransport.RetryDelay`), preferring a parsed and capped `Retry-After`
  (`TamgaTransport.ParseRetryAfter`, capped at 60 seconds). Auto-retry is
  scoped to `GET` plus five safe `POST` actions — `validate`, `validate-key`,
  `check-in`, `check-out`, `ping` — by
  `TamgaTransport.IsRetryable`; creates are deliberately excluded so a
  retried activation cannot burn a second seat.

## Compatibility Break: ML-DSA-87 Only

Since 2.6.0 the SDK verifies ML-DSA-87 only. Files, offline proofs and signed
responses made with Ed25519, ECDSA P-256, the unreleased ECDSA P-384 draft or
any RSA scheme, and the `v1x0.` / `v2.` offline proofs, are **rejected
outright**, with no fallback path. A caller holding such a file must check it
out again against a server that signs with ML-DSA-87. This is a real
behavioral break, not a deprecation — see "Upgrading to the ML-DSA-87
contract" in the README.

## Known, Deliberate Non-Vulnerabilities

The following are intentional design decisions, not bugs, and reports about
them will be closed without action (though corrections/clarifications are
welcome):

- Auth is not currently enforced server-side on the license/machine
  validate/check-in endpoints (a server-side gap, not a client-side one) —
  this SDK still always sends its configured credentials for
  forward-compatibility
  (`src/Tamga.Sdk/Transport.cs::TamgaTransport.ApplyAuth`).
- `429 TOO_MANY_REQUESTS` has no dedicated typed exception. Once the retry
  budget in `TamgaClientOptions.MaxRetries` is exhausted, it surfaces as the
  catch-all `TamgaApiException` carrying the parsed error
  (`src/Tamga.Sdk/Errors.cs::TamgaErrorMapper.ToException`).
- The SDK does not parse `X-RateLimit-*` response headers. They are declared
  in the server's CORS allowlist but never actually set on a response, so
  there is nothing on the wire to read.

# Offline activation vectors (module 21)

Byte-for-byte copies of the shared cross-SDK vectors. Do not edit or regenerate them here.

| File | Source in `tamga-api` | SHA-256 |
|---|---|---|
| `offline-request-v1.json` | `tests/fixtures/offline-request-v1.json` | `94b914ee513ed6fb1640b34ddeaf907e1323cbfbcddf3898b846892807b4315f` |
| `offline-bundle-v1.json` | `tests/fixtures/offline-bundle-v1.json` | `081d93ee528b37dbcfef91edf20422d23e9e36b64b640211acc18a6fa2643f6e` |

- Source repository: `tamga-api-internal`, `main` at the merged PR-A1 commit
  `75d878416fa127e7bcaafadb7d57d39adb5365db`. Both files above were compared with `cmp` against
  `git show 75d878416fa127e7bcaafadb7d57d39adb5365db:tests/fixtures/<file>` and are byte-identical (same SHA-256 as the
  pre-merge head `c7fb0ae` they were first copied from), so `Offline/OfflineVectorProvenanceTests` pins the hashes in this
  table and the `Bundles/` table below.
- Generator: `tests/fixtures/generate_ml_dsa_vectors.py` in `tamga-api`, using Python `cryptography`,
  an ML-DSA implementation independent of both the server (aws-lc-rs) and this SDK (BouncyCastle).
- Verify-only: ML-DSA signing is randomised, so a test verifies the committed signatures and never
  compares a freshly made one with them. The private key in `offline-bundle-v1.json` is public by design:
  it must never appear in a production key set.

## Bundles/ (server-minted)

`Bundles/` is a byte-for-byte copy (`cp`, each file checked with `cmp`) of `tests/fixtures/offline/server-minted/` of the
Rust SDK (`tamga-rust`, branch `feat/offline-activation`, commit `7fb1adec70cd85ef8d82c8bc297326f562c5c160`; same SHA-256 as
that repository's own PROVENANCE.md). The API repository commits only the generator
(`examples/gen_offline_bundle_fixtures.rs`, `cargo run --example gen_offline_bundle_fixtures -- <dir>`); its output is made by
the server's own encoders for a known licence key, fingerprint and nonces, plus `manifest.json` listing the request each
answers and the outcome an SDK must see. ML-DSA signing is hedged and every run mints a fresh key set and fresh `jti`s, so one
run is vendored for every SDK, not reproducible bytes.

| File | SHA-256 |
|---|---|
| `Bundles/manifest.json` | `bc4eac21b99515e70421fe0a551568de79f88fbe14f651037f3389907b172ca5` |
| `Bundles/activate_valid.req` | `c98d9ecc929458ff32175caf5d992d681c56415efd52591eb59f4d63a7a68d94` |
| `Bundles/activate_valid.tamga` | `ac6cb432c92e5212fe9d8636a5e91f5c801a02551443eabb85570c9f4b8cf04e` |
| `Bundles/renew_valid.req` | `42141e4ac07ab594d2cdf4ec8c1feefd2c7c0cf41768908d69afcbef1601cbf4` |
| `Bundles/renew_valid.tamga` | `a1b9a5bd33080021a889acac6cadf447674b64b14278aba36ebb7039eedd32cd` |
| `Bundles/renew_older_than_activation.req` | `0fc08e71169944136ddf7e26631aba2b8d76bccbec46f1b651f40e1ea6f6add0` |
| `Bundles/renew_older_than_activation.tamga` | `ca7acc4e867ece8a3f9033d53acb372dadc18d3f84ac4919cd1f5fa33a85a174` |

## `offline-request-v1.json` re-synced for A41 (per-kind future bound)

`offline-request-v1.json` was re-copied byte for byte (`cp`, checked with `cmp` and SHA-256) from
`tests/fixtures/offline-request-v1.json` of the Tamga API repository (`tamga-api-internal`), `main`
at the merge commit `15af347c0a9f2cd08d52c0b3c698ad00ab567272` (PR #101, amendment A41: the server's request `iat`
future bound is now per kind, +300 s for `activate` and `renew`, +3600 s for `deactivate`). Against the
earlier copy, `max_future_skew_secs` stays 300 and a new `max_future_skew_deactivate_secs` is 3600; the
case `valid_iat_at_the_furthest_accepted` (activate) is exactly 300 s ahead; the new case
`valid_deactivate_iat_at_the_furthest_accepted` is exactly 3600 s ahead; the case `not_yet_valid`
(activate) is 301 s ahead; the new cases `not_yet_valid_renew` (301 s) and `not_yet_valid_deactivate`
(3601 s) are refused as not yet valid. The SHA-256 in the table above is the new file's. The SDK
runtime is unchanged: its own pending-request rules still use the 300 s bound.

This supersedes the earlier statements on this page that the request file is identical to the
PROVENANCE-era copy (`75d878416fa127e7bcaafadb7d57d39adb5365db`, `c7fb0aeab97ae33968c0bc517ad54e3746cea048`):
that holds for `offline-bundle-v1.json` and the server-minted bundles only, which are unchanged.

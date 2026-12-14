# Offline activation vectors (module 21)

Byte-for-byte copies of the shared cross-SDK vectors. Do not edit or regenerate them here.

| File | Source in `tamga-api` | SHA-256 |
|---|---|---|
| `offline-request-v1.json` | `tests/fixtures/offline-request-v1.json` | `1cb9793433e4b3b94ab0297e28e149255a47914adb8817965d8926829d42ec14` |
| `offline-bundle-v1.json` | `tests/fixtures/offline-bundle-v1.json` | `081d93ee528b37dbcfef91edf20422d23e9e36b64b640211acc18a6fa2643f6e` |

- Source repository: `tamga-api-internal`, branch `feat/offline-activation-contract`, commit
  `c7fb0ae` (PR-A1 head: the regenerated `valid_renew_without_exp`).
  `offline-request-v1.json` is unchanged since `c2fa94720af40891e6ac97e314a0f5057f932f56`.
- Pending: the merged PR-A1 commit. When the orchestrator sends it, this file is updated and the two
  files above are confirmed byte-equal to that commit (`Offline/OfflineVectorProvenanceTests` pins the
  hashes in this table and the `Bundles/` table below).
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

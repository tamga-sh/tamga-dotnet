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

`Bundles/` is the output of `target/debug/examples/gen_offline_bundle_fixtures <dir>` built from `tamga-api` commit `c2fa94720af40891e6ac97e314a0f5057f932f56` (`cargo run --example gen_offline_bundle_fixtures -- <dir>`): bundles made by the
server's own encoders for a known licence key, fingerprint and nonces, plus `manifest.json` listing the
request each answers and the outcome an SDK must see. The `.req` files of the output are not copied (the
manifest carries `request_text`). ML-DSA signing is hedged and every run mints a fresh key set and fresh
`jti`s, so these files are one committed run, not reproducible bytes.

| File | SHA-256 |
|---|---|
| `Bundles/manifest.json` | `a6e9aa74e9a3639d39463b4c27a0a2c4cd4596b22367e0cc5448ce2cf0307f62` |
| `Bundles/activate_valid.tamga` | `6b9267dd60185504f90ca1c384f02fd8b09d3f969e126a70007d48f0e4a74fce` |
| `Bundles/renew_valid.tamga` | `2ffa95c6610bdc599d6dfa817abdcf5bc85b2d7fa27c3bcb55f9e9c6f33bf355` |
| `Bundles/renew_older_than_activation.tamga` | `bcfd8ef989e6dcef000eba78703c783e51e2b9cb342ebc82e6c0bda777e4e653` |

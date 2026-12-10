# ML-DSA-87 conformance vectors

Byte-for-byte copies of the server's shared cross-SDK vectors. Do not edit or regenerate them here.

| File | Source in `tamga-api` |
|---|---|
| `ml_dsa_vectors.json` | `tests/fixtures/ml_dsa_vectors.json` |
| `offline-proof-v3.json` | `tests/fixtures/offline-proof-v3.json` |
| `response-signature.json` | `tests/fixtures/response-signature.json` |

- Source commit: `908f22c3dc3e5488f9db6e072230cf182b757fa1` (branch `feat/p384-signing-migration`).
- Generator: `tests/fixtures/generate_ml_dsa_vectors.py` in `tamga-api`, using Python `cryptography`
  48 or later, an ML-DSA implementation independent of both the server (aws-lc-rs) and this SDK
  (BouncyCastle).
- Algorithm: ML-DSA-87 (FIPS 204, pure, hedged) with one context string per format:
  `tamga/license-file/v1`, `tamga/machine-file/v1`, `tamga/offline-proof/v3`,
  `tamga/validation-response/v1`.

The vectors are **verify-only**. ML-DSA signing is randomised, so a signature made again from the
same key and message differs from the committed one; a test must verify the committed signatures and
never compare a fresh signature with them.

The private key in `ml_dsa_vectors.json` is a test key, public by design. It is never used to sign
anything that a deployment trusts.

To refresh after a contract change, copy the three files again from the `tamga-api` commit that
changed them and update the commit above.

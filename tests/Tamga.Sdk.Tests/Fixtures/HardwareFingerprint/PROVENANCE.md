# Provenance

Byte-for-byte copy of `tamga-sdk/docs/plans/2026-12-02-hardware-fingerprint/vectors/`, copied on
2026-12-02 after the orchestrator created `vectors/FROZEN`.

- scheme: `tamga-hw-v1`
- `MANIFEST.sha256` sha256 (from `FROZEN`): `f6796fb15f20ce90a210c60dac6cd85beb766f8637addca58ed27b48859423dd`
- verify: `cd tests/Tamga.Sdk.Tests/Fixtures/HardwareFingerprint && shasum -a 256 -c MANIFEST.sha256`
  (the manifest lists every file here except `FROZEN`, `PROVENANCE.md` and this file's own hash)
- origin: produced by `generate/` (standard-library Python, no SDK code), independently reviewed
  (M0-2, round 2).

These files are the authority. Do NOT edit, regenerate or "fix" them here: a change bumps the scheme
string and needs the owner. A vector that disagrees with this SDK is reported by case id, not edited.
The tests iterate the files (`HardwareVectors.cs`), so a case added upstream is picked up by a re-copy.
`generate/` is kept only for provenance; it is not built or run.

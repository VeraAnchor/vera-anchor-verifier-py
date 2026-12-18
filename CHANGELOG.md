# Changelog

All notable changes to the Vera Anchor Verifier SDK for Python are documented here.

The project follows semantic versioning while the public API remains pre-1.0.

## [0.2.2] - 2026-12-18

### Fixed

- `create_portable_verification_report_v1` and
  `validate_portable_verification_report_v1` no longer reject an
  `authorized_dataset_triangulation` result whose Dataset source verification
  failed while every cross-source relationship was consistent.
  `triangulate_authorized_dataset_v1` reports any failed finding, including a
  failed source check, as consistency `conflict`. The report builder and
  validator accepted `conflict` only from a relationship or resolution conflict
  and raised `Inconsistent authorized Dataset aggregate`. They now also expect
  `conflict` when any report finding failed. Report schema, digest inputs and
  digests for results that already built are unchanged. Companion to
  `@veraanchor/verifier` JavaScript v0.3.2.

## [0.2.1] - 2026-12-18

### Added

- Top-level CLI help: `vera-anchor --help`, `-h`, or `help` as the sole
  argument prints usage to stdout and exits `0`, matching the JavaScript
  verifier. Every other argument list, including a bare invocation and
  `--help extra`, still returns `CLI_INPUT_INVALID` with exit `64`.
- `LICENSE` file (MIT), included in the sdist and wheel.
- README "Library usage" section with a minimal offline Dataset example.

### Changed

- README parity target is now `@veraanchor/verifier` JavaScript v0.3.0; the
  JavaScript-only browser `@veraanchor/verifier/dataset` export (v0.3.1) is
  noted as out of scope.
- README installation, conformance fixture list, and a note on choosing between
  the JavaScript and Python `vera-anchor` commands when both are installed.

## [0.2.0] - 2026-12-17

### Breaking changes

- Dataset v1 evidence that previous versions accepted is now rejected:
  non-canonical `path_rel` (`../x`, `a/../b`, `/abs/x`, `./x`, `a//b`, `a\b`,
  `.`, control characters, a drive prefix), string `follow_symlinks` or
  `redact_paths` in bundle or receipt rules, receipt metadata nested deeper than
  8, and a receipt whose `hedera_network` contradicts its `core` records.
- `path_rel` is no longer trimmed, so a bundle whose `path_rel` has leading or
  trailing spaces is verified against exactly those bytes.

### Security

- Dataset v1 bundle parsing rejects a `path_rel` that is not already in the
  normalised form the bundle declares (`posix_rel_no_dotdot`): `../x`,
  `a/../b`, `/abs/x`, `./x`, `a//b`, `a\b`, NUL, `.`.
- Dataset v1 receipt parsing rejects a receipt whose `hedera_network` is
  contradicted by `core.dataset`, `core.version` or `core.published`
  `hedera_network` (same cross-check as the SDK and gateway).
- Dataset v1 `path_rel` also rejects control characters (U+0000-U+001F,
  U+007F) and a drive prefix (`^[A-Za-z]:`).
- `follow_symlinks` and `redact_paths` in bundle and receipt rules must be JSON
  booleans; the string `"false"` is rejected (it was previously read as
  redacted).
- Receipt metadata depth limit lowered from 16 to 8 (gateway limit; arrays
  over 256 items were already rejected).

### Fixed

- `path_rel` is read exactly as given (no trim), so SDK bundles for file names
  with leading or trailing spaces verify.
- `verify_dataset_v1_sources` compares source files against the parsed bundle,
  so upper-case digests no longer cause false mismatches.
- `verify_dataset_v1_sources` takes source paths verbatim like bundle mode, so
  an SDK bundle for a file name with leading or trailing spaces verifies in
  both modes. Ingest and CLI source paths keep the trim check.

### Added

- Shared Dataset v1 edge-case conformance vectors
  (`tests/fixtures/conformance/dataset-v1-edge-vectors.json`).

## [0.1.0] - 2026-11-17

Initial public release of the Vera Anchor Verifier SDK for Python.

### Added

- Python implementation targeting verification parity with `@veraanchor/verifier` JavaScript v0.2.0.
- Deterministic Dataset and Ingest verification.
- Public Dataset and Ingest triangulation through Vera Anchor Explorer and Hedera Mirror observations.
- Authorized Dataset and Ingest verification workflows.
- SAGE execution verification and public execution triangulation.
- Independent execution standards verification.
- Verification support for HCS-1, HCS-2, HCS-11, HCS-13, HCS-14, and HCS-26.
- Canonical portable verification reports and deterministic report digests.
- Relying-party verification policies with `allow`, `review`, and `deny` decisions.
- `vera-anchor` command-line interface for verification, report validation, and policy assessment.
- Cross-language JavaScript/Python golden-vector conformance.
- Unit, integration, and live Hedera mainnet conformance coverage.

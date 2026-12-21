# Changelog

All notable changes to the Vera Anchor Verifier SDK for Python are documented here.

The project follows semantic versioning while the public API remains pre-1.0.

## [0.5.1] - Unreleased

### Fixed

Evidence is now validated in full before it is compared with the request, so
malformed evidence is `unavailable` even when it also names another network,
topic or transaction result. Well-formed evidence that contradicts the request
is still a `conflict`, with the same reason codes.

- Dataset registry events: a decrypted event whose body or entity id is
  malformed is `unavailable` with `AUTHORIZED_DATASET_EVENT_PAYLOAD_INVALID`,
  even when it names another Hedera network. A well-formed event for another
  network stays `conflict` with `AUTHORIZED_DATASET_NETWORK_MISMATCH`.
- Hedera Mirror: a transaction with a malformed consensus timestamp is
  `unavailable` with `MIRROR_RESPONSE_INVALID`, even when its result is not
  `SUCCESS`. A well-formed failed transaction stays `conflict` with
  `MIRROR_TRANSACTION_FAILED`.
- Hedera Mirror chunk reassembly: every row returned while reassembling a
  chunked message is validated before any row's topic is compared, so a
  malformed row is `unavailable` with `MIRROR_RESPONSE_INVALID`. A well-formed
  row for another topic stays `conflict` with `MIRROR_MESSAGE_SCOPE_MISMATCH`.
- Vera Anchor Explorer publication disclosures: a returned message id that is
  not an HCS message id is `unavailable` with
  `PUBLICATION_DECRYPT_RESPONSE_INVALID` instead of `conflict`. A well-formed
  message id for another message stays `conflict` with
  `PUBLICATION_MESSAGE_MISMATCH`.
- The shared indeterminate-evidence matrix gains nine cells for these cases.

## [0.5.0] - Unreleased

### Breaking

Malformed, unusable or unavailable evidence is never a conflict. Only
well-formed evidence that contradicts the request or another observation
makes the aggregate `conflict`. This replaces the 0.4.0 rule that any invalid
resolution is a contradiction. Evidence that is now unresolved makes the
aggregate `incomplete`, or `source_failed` with a local source failure, and
policy leaves the requirement unresolved instead of returning `*_CONFLICT` or
`*_SOURCE_FAILED`.

- Authorized Core reads: a non-JSON, empty, unparseable, oversized or
  schema-invalid response, an unexpected 4xx status, or a failure while
  reading the body is now `unavailable` instead of `invalid`.
  `CORE_AUTHORIZED_RESPONSE_INVALID` is split: it now means only JSON that
  violates the response contract, including a malformed transaction id or
  network returned by Core. New reason codes:
  `CORE_AUTHORIZED_RESPONSE_NOT_JSON`, `CORE_AUTHORIZED_RESPONSE_EMPTY` and
  `CORE_AUTHORIZED_RESPONSE_UNPARSEABLE`. A well-formed response for another
  Hedera network is `invalid` with the new `CORE_AUTHORIZED_NETWORK_MISMATCH`.
  Locator and disclosure mismatches stay `invalid` and make the aggregate
  `conflict`; they are compared only after the whole response is known to be
  well-formed, and a response that omits the requested locator is
  `unavailable` with `CORE_AUTHORIZED_RESPONSE_INVALID`.
- Core anchor request rows (authorized Ingest): the same split applies, with
  the new `CORE_ANCHOR_REQUEST_RESPONSE_NOT_JSON`,
  `CORE_ANCHOR_REQUEST_RESPONSE_EMPTY` and
  `CORE_ANCHOR_REQUEST_RESPONSE_UNPARSEABLE`; these rows are `unavailable`.
  `CORE_ANCHOR_REQUEST_RESPONSE_INVALID` now means only a row that violates
  the contract. A row that withholds its id or anchor hash is `unavailable`
  with the new `CORE_ANCHOR_REQUEST_EVIDENCE_WITHHELD`. On this path
  `CORE_AUTHORIZED_REQUEST_TIMEOUT` and `CORE_AUTHORIZED_REQUEST_UNAVAILABLE`
  are renamed `CORE_ANCHOR_REQUEST_TIMEOUT` and
  `CORE_ANCHOR_REQUEST_UNAVAILABLE`. A well-formed row for another record,
  proof date or network stays `invalid`
  (`CORE_ANCHOR_REQUEST_LOCATOR_MISMATCH`,
  `CORE_ANCHOR_REQUEST_NETWORK_MISMATCH`) and is now a contradiction: the
  aggregate is `conflict`, not `source_failed`. A report with this aggregate
  does not validate under 0.4.0.
  A row whose HCS message id is longer than 256 UTF-8 bytes is
  `unavailable` with `CORE_ANCHOR_REQUEST_RESPONSE_INVALID`; it used to make
  authorized Ingest triangulation throw.
- Ingest committed receipt: a missing or malformed committed receipt, a
  malformed anchor row and an Ingest envelope that cannot be decrypted or
  parsed locally make the committed-receipt check `indeterminate`, not
  `fail`. A caller-held receipt whose explicit anchor references differ from
  the anchor is still a source failure. A well-formed committed receipt served
  by Core that is inconsistent with itself is still a contradiction.
- Hedera Mirror: a malformed transaction reference in Core or Explorer
  evidence is `unavailable` with `MIRROR_REFERENCE_INVALID`; the message
  resolver no longer returns `invalid`. A malformed caller-supplied
  transaction id or Mirror configuration (base URL or request bounds) now
  throws a `TypeError` before any request is made, from the Mirror resolvers,
  the authorized Core read and authorized and public triangulation.
- Vera Anchor Explorer: a malformed, oversized or incomplete Dataset,
  publication or execution record is `unavailable` instead of `invalid`; the
  resolvers no longer return `invalid`. A well-formed record for another
  network, dataset, transaction, entity or job is `conflict`. New reason
  codes: `PUBLIC_NETWORK_MISMATCH`, `PUBLICATION_TRANSACTION_ID_MISSING`,
  `PUBLICATION_TOPIC_ID_MISSING` and `PUBLICATION_RECEIPT_ENTITY_MISMATCH`.
- Dataset registry events: a malformed decrypted event is `unavailable`
  instead of `invalid`, with the same reason codes. A network mismatch stays
  `conflict`.
- Report builders: the authorized builders reject a Hedera Mirror, registry
  event or receipt status stated as `invalid`, and the public builder rejects
  a public resolution stated as `invalid`.

### Saved reports

Every report that validated under 0.4.0 still validates, with its recorded
statuses and findings unchanged. `aggregate_interpretation.current` follows
the new rule and `legacy_rule_applied` is `true` where it differs from the
recorded aggregate:

- a recorded `conflict` or `source_failed` that rests only on malformed or
  unavailable evidence (a saved Hedera Mirror or registry event `invalid`, or
  a failed check that records only malformed or unavailable evidence) is now
  `incomplete`, or `source_failed` with a local source failure, and policy
  leaves the requirement unresolved;
- a saved `invalid` public record, publication disclosure or authorized Core
  read stays `conflict`;
- a saved failed committed-receipt check for a Core anchor row that names
  another locator or network is now `conflict`.

Two new conformance fixtures are shared byte-for-byte by both SDKs: the
indeterminate-evidence matrix and a set of reports generated with the
published 0.4.0 JavaScript and Python packages (byte-identical between them).

### Unchanged

- HCS standards resolvers and verification (HCS-1, HCS-2, HCS-11, HCS-13,
  HCS-14 and HCS-26) keep their 0.4.0 statuses and reason codes.
- Public execution triangulation keeps treating a malformed execution Mirror
  response as unresolved, as in 0.4.0.

## [0.4.0] - 2026-12-19

From 0.4.0 the Python and JavaScript SDKs share version numbers; this release
follows 0.2.2 directly.

### Breaking

This section lists every breaking change since 0.2.2.

Reason codes no longer say `CONFLICT` for a source failure. A code that names a
conflict now always means a contradiction between independent observations. A
failure that was `deny` before is still `deny`.

Old code → new code:

- Execution `reason_code` `EXECUTION_SOURCE_OR_COMPARISON_CONFLICT` →
  `EXECUTION_COMPARISON_CONFLICT` for a comparison conflict, or
  `EXECUTION_SOURCE_VERIFICATION_FAILED` for a failed local execution check.
- `POLICY_PUBLIC_EVIDENCE_CONFLICT` for a source failure →
  `POLICY_PUBLIC_EVIDENCE_SOURCE_FAILED`.
- `POLICY_AUTHORIZED_EVIDENCE_CONFLICT` for a source failure →
  `POLICY_AUTHORIZED_EVIDENCE_SOURCE_FAILED`.
- Requirement `verification.conflict` with `POLICY_VERIFICATION_CONFLICT` for
  any failed finding → requirement `verification.source` with
  `POLICY_SOURCE_VERIFICATION_FAILED` for a failed finding that is not a
  contradiction.

Aggregates, reports and inputs:

- `POLICY_PUBLIC_EVIDENCE_CONFLICT`, `POLICY_AUTHORIZED_EVIDENCE_CONFLICT` and
  `POLICY_VERIFICATION_CONFLICT` remain for contradictions. A contradiction
  finding is a failed `triangulation.*` check, or a failed
  `standards.reference.<n>` or `standards.references_resolved` check in an
  `independent_standards` report. A report
  with both kinds of failure gets both codes.
- Public execution triangulation: a failed local execution check now gives
  `status` equal to the Mirror status (for example `resolved`) with
  `reason_code` `EXECUTION_SOURCE_VERIFICATION_FAILED`, and
  `triangulation.consistency` `source_failed`. It used to give `status`
  `conflict`.
- Public execution triangulation: a Hedera Mirror conflict now always makes
  `triangulation.consistency` `conflict`. Earlier releases could report
  `incomplete`, for example for a failed Mirror transaction. The report builder
  rejects any other aggregate alongside a Mirror conflict.
- `EvidenceConsistency` adds `source_failed`. Code that switches exhaustively
  over it must handle the new value.
- An invalid resolution is now a contradiction in the aggregate, not only in
  policy: an invalid public record, publication disclosure or authorized Core
  read, or a Hedera Mirror resolution reported `invalid` because the evidence's
  own transaction reference is malformed, makes the aggregate `conflict` in the
  triangulation result, the report builder and the validator's `current`.
  Earlier releases could label it `incomplete` or `source_failed` while policy
  already denied it as a contradiction.
- Hedera Mirror responses: well-formed Mirror data that contradicts the
  evidence is a contradiction (`conflict`); a malformed, unparseable, empty or
  error response leaves the evidence unestablished (`incomplete`, or
  `source_failed` with a source failure), never `conflict`.
  - The message resolver now reports a well-formed topic message for another
    topic or sequence as `conflict` with `MIRROR_MESSAGE_SCOPE_MISMATCH`. It used
    to report `unavailable` with `MIRROR_MESSAGE_SCOPE_INVALID`. A row is compared
    only after it is otherwise well formed; a malformed row stays `unavailable`.
  - Execution policy no longer denies a malformed execution Mirror response
    (public `status` `invalid`) as a contradiction: the requirement is
    unresolved. A Mirror conflict or a `conflict` aggregate is still a
    contradiction, and so is an invalid public record acquisition.
- The execution report builder derives the aggregate, `status` and
  `reason_code` from the Mirror status, the comparison and the findings, and
  rejects a result that states anything else, for example a caller-stated
  `conflict` for a pure source failure.
- Authorized Ingest triangulation now reads the committed receipt from Core's anchor request
  (`anchor_request: {"id", "proof_date"}`, required). It used to read the receipt from the
  decrypted HCS message, which for Core's receipt anchors carries the anchor envelope, so a real
  deployment could never resolve the receipt. `hcs_reference` is now optional.
  Core's `proof_date` is accepted only in a form that represents the requested
  date exactly (`YYYY-MM-DD`, or UTC midnight of that date); a
  timezone-shifted timestamp is rejected, never rounded to the nearest
  midnight. Shared vectors cover the accepted and rejected forms.
- `CoreAuthorizationRequestV1.path` is now `str` and `method` is `"POST"` or `"GET"`: the auth
  provider is also called for `GET /v1/merkle/anchor/requests/<id>`. `CoreAuthorizedV1Config`
  adds `get_impl`, the GET transport for that read.
- `AuthorizedIngestTriangulationV1Result` adds `payload_anchor`. Authorized
  Ingest reports with payload-anchor findings record a `payload_anchor` block in
  their context, so their digests differ from reports built without it.
- `VerificationPolicyAssuranceV1` adds `local_ledger_decryption`. Code that
  matches exhaustively over it must handle the new value.

- A failed source check is no longer reported as aggregate consistency
  `conflict`. `conflict` is now reserved for contradictions between independent
  observations: a relationship conflict, a failed `triangulation.*` finding, a
  Hedera Mirror conflict, or an invalid or conflicting registry event or
  receipt. When a source check fails and nothing contradicts, the aggregate is
  the new value `source_failed`. Precedence is `conflict` > `source_failed` >
  `incomplete` > `consistent`. Unavailable or denied evidence stays
  `incomplete`; it is never `consistent` and never `conflict`. Failed source
  findings are still reported alongside a conflict. This applies to
  `compare_evidence_triangulation_v1`, public, authorized Dataset, authorized
  Ingest and public execution triangulation.
- A single relationship status is never `source_failed`.
- Policy evaluation fails `source_failed` closed, as it does `conflict`. Policy
  reads the aggregate the current rules derive
  (`aggregate_interpretation.current`), so a saved report with an earlier label
  gets the same requirements and reason codes as one built today.

### Added

- Policy assurance `local_ledger_decryption` (requirement
  `assurance.local_ledger_decryption`), opt-in and off by default: denies an
  authorized Ingest result whose only ledger basis is `core_attested` with
  `POLICY_LEDGER_BASIS_CORE_ATTESTED`. Other results leave it unresolved.
- `payload_anchor.transaction_binding` (`mirror_bound`, `core_reported` or
  `none`): Core's transaction id is `mirror_bound` only when Mirror's
  transaction record and topic message have the same consensus timestamp. A
  different timestamp is a `ledger_metadata` contradiction. Only a
  `mirror_bound` id is used to check a held receipt's transaction reference.
- Optional `context.reconstruction_context` block in Dataset reports
  (`verification`, `public_triangulation` and `authorized_dataset_triangulation`
  with a Dataset subject), included only when the caller passes
  `reconstruction_context` to the report builder. It records
  `stored_context_used`, the trust basis
  `{"source": "core_stored", "ledger_authenticated": false}`, `context_version`
  and `context_sha3_512`, the canonical SHA3-512 digest of the context
  (`compute_dataset_reconstruction_context_digest_v1`), never the rule values.
  Reports without it keep identical digests; the validator accepts both.
- Ingest payload-anchor verification (`core-payload-anchor-v1`), integrated into authorized
  Ingest triangulation: `payload_hash`, `payload_bytes` and `anchor_hash` recomputation, a strict
  `core:merkleAnchorEventEnvelope` version 2 parser, Mirror binding of Core's ledger metadata,
  optional local AES-256-GCM decryption of the HCS message (`ledger_decrypt`) with the ledger basis
  recorded as `local_decrypt` or `core_attested`, optional `held_receipt` binding, and an always
  present claim boundary listing the keys excluded from `payload_hash`. See
  `docs/authenticated-verification.md`.
- Optional extra `decrypt` (`cryptography`) for local decryption. Without it, local decryption
  reports `unavailable` and the result stays `incomplete`; it never passes.
- `resolve_authorized_anchor_request_v1`, and the payload-anchor primitives
  (`core_canonical_stringify_v1`, `compute_core_payload_commitment_v1`,
  `compute_core_anchor_hash_v1`, `parse_merkle_anchor_envelope_v2`, `decrypt_ledger_message_v1`
  and related types).
- Shared Ingest payload-anchor vectors generated with Core's own functions, including
  cross-language hazards (large and exponent-form numbers, `-0`, key ordering by UTF-16 code
  units, escaping, nesting near Core's limits), and a decision matrix shared with the JavaScript
  SDK. Both SDKs produce identical results and report digests on them.

- Validation results for `public_triangulation`, `execution_triangulation`
  and authorized Dataset and Ingest reports carry `aggregate_interpretation`:
  `recorded` (the label in the report), `current` (the label the current rules
  derive) and `legacy_rule_applied` (`true` only when they differ, that is, when
  the label is valid only under an earlier release's rule). It is `None` for other kinds and for invalid reports.
  This is validation output only. The report schema and digest are unchanged.

### Fixed

- `create_portable_verification_report_v1` no longer raises `Inconsistent authorized
  Ingest aggregate` when Ingest source verification fails while every
  relationship agrees.
- The authorized Dataset and Ingest report builders and the validator accept
  `incomplete` when every observation agrees but a required source check is
  present and not established. They previously required `consistent` and
  rejected the result.

### Compatibility

- Authorized Ingest reports without payload-anchor findings, including every report saved by
  earlier releases, keep their context and digest and still validate. Digests of other report
  kinds are unchanged.
- Portable report schema `va.portable-verification-report.v1`, canonicalization
  and digest computation are unchanged.
- Portable reports saved by earlier releases still validate unchanged. Reports
  do not record the release that produced them, so the validator keeps every
  aggregate an earlier release could emit or accept:
  - an authorized Dataset, public or execution report that labels a source
    failure `conflict` stays valid, and so does the earlier execution code
    `EXECUTION_SOURCE_OR_COMPARISON_CONFLICT`;
  - an authorized Dataset or Ingest report labelled as releases before the
    Dataset source-failure fix did (`consistent` or `incomplete`, ignoring
    source findings) stays valid;
  - an execution report labelling a Mirror conflict `incomplete` stays valid;
  - a report labelling an invalid resolution `incomplete` or `source_failed`
    stays valid, with `current` `conflict`.

  `aggregate_interpretation` names the earlier rule in each case.
  `source_failed` is accepted only where the current rule derives it, and only
  the current builder emits it. Committed fixtures from `@veraanchor/verifier`
  0.3.1 and 0.3.2 and `vera-anchor-verifier` 0.2.1 and 0.2.2 prove this.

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

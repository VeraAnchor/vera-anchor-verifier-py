# Verification semantics

The verifier separates evidence findings, cross-source consistency and relying-party decisions. These layers are related but are not interchangeable.

## Finding outcomes

Every supported verification check has one of five normalized outcomes:

- `pass` — the available evidence satisfies the exact check.
- `fail` — the verifier demonstrated a contradiction or violation of an explicit requirement.
- `indeterminate` — the check could not be established because required evidence or an external observation was unavailable.
- `unsupported` — the requested material or operation is outside the verifier's supported contract or bounded implementation.
- `skipped` — the check was intentionally not applicable or not requested in the selected workflow.

Missing evidence and service outages are not contradictions and therefore must not be converted into `fail` unless an explicit requirement itself is violated.

## Triangulation

Cross-source relationship states are:

- `consistent` — the compared independently acquired facts agree for all required comparisons;
- `conflict` — at least one required comparison demonstrates a contradiction;
- `incomplete` — the relationship cannot be fully established because required observations are missing, indeterminate or unsupported.

The aggregate consistency of a triangulation result uses the same values plus one more:

- `source_failed` — a local source check failed (for example a source mismatch or a bundle, receipt-binding, subject or expected-commitment check) while no independent observation contradicts another.

`conflict` is reserved for well-formed evidence that contradicts other evidence: a relationship conflict, a failed `triangulation.*` finding, a Hedera Mirror conflict, a conflicting registry event or receipt, or a well-formed resolution that contradicts the request (a public record, Core authorized read or Core anchor row for another locator, disclosure or network, or a publication receipt for another entity). Well-formed Hedera Mirror data that contradicts the evidence (topic, sequence, content, transaction result or, for authorized Ingest, the consensus timestamps that bind the transaction) is a contradiction, and so is a well-formed committed receipt served by Core that is inconsistent with itself. Malformed, unusable or unavailable evidence is never `conflict`: a malformed, unparseable, empty, oversized, rejected or error response from Core, an explorer, Hedera Mirror or a registry, a missing or unparseable committed receipt, an Ingest envelope that cannot be decrypted or parsed locally, and a malformed transaction reference returned by Core or an explorer all leave the evidence unestablished (`incomplete`, or `source_failed` alongside a local source failure). A caller-held receipt whose explicit anchor references differ from the anchor is a source failure. A malformed transaction id or resolver configuration supplied by the caller is a caller error: the call throws `TypeError` before any request. The report builder, the validator's `current` aggregate and policy all apply this rule, so `aggregate_interpretation` never disagrees with policy for a report built by the current release. A failed source check never becomes `conflict` by itself. Precedence is `conflict` > `source_failed` > `incomplete` > `consistent`, so source findings are still reported alongside a conflict, and unavailable or denied evidence is `incomplete`, never `consistent` and never `conflict`. A single relationship is never `source_failed`.

In public execution triangulation a Hedera Mirror conflict always makes the aggregate `conflict`, even when the local execution check also failed. A malformed execution Mirror response (`status` `invalid`) is not a contradiction: the aggregate is `incomplete`, or `source_failed` with a source failure, and policy leaves the evidence requirement unresolved. The report builder derives the execution aggregate, `status` and `reason_code` from the Mirror status, the comparison and the findings, and rejects a result that states anything the findings do not support, such as `conflict` for a pure source failure. The result's `reason_code` is then the Mirror reason code; `EXECUTION_COMPARISON_CONFLICT` marks a comparison conflict, and `EXECUTION_SOURCE_VERIFICATION_FAILED` marks a failed local execution check with no contradiction (its `status` is the Mirror status, for example `resolved`).

A source verifier error (for example unreadable or non-canonical source material) is raised to the caller; no aggregate is produced.

Consistency is not factual truth. It means the compared evidence sources agree on the supported facts that were actually checked.

## Policy decisions

Policy decisions are separate from verification findings:

- `allow` — all requirements selected by the relying party are satisfied under the policy.
- `deny` — a required condition is contradicted or the policy otherwise requires denial.
- `review` — the evidence is unresolved under a policy that delegates unresolved cases for review.

A source failure and a contradiction both fail closed, with distinct reason codes. A code that names a conflict (`POLICY_PUBLIC_EVIDENCE_CONFLICT`, `POLICY_AUTHORIZED_EVIDENCE_CONFLICT`, `POLICY_VERIFICATION_CONFLICT`) always means a contradiction. A source failure gives `POLICY_PUBLIC_EVIDENCE_SOURCE_FAILED`, `POLICY_AUTHORIZED_EVIDENCE_SOURCE_FAILED` or `POLICY_SOURCE_VERIFICATION_FAILED` (requirement `verification.source`). A failed finding counts as a contradiction when its check is `triangulation.*`, when it is an `ingest.payload_anchor.committed_receipt` finding for a Core anchor row that names another locator or network, or when it is `standards.reference.<n>` or `standards.references_resolved` in an `independent_standards` report; the locally recomputed `standards.reference_summary` is a source failure.

Verification intent and policy must be controlled by the relying party. An untrusted receipt, bundle, execution record or standards projection cannot define its own sufficient acceptance threshold.

Policies using `on_unresolved: "deny"` may require unresolved evidence to fail closed instead of producing `review`.

## Assurance

Policy supports two assurance dimensions, both selected by the relying party in `required_assurance`:

- `mirror_corroboration`: the relevant supported fact was independently observed through the SDK's Hedera Mirror resolver path. It does not mean that the SDK authenticated Hedera consensus signatures or established control of an account, DID or publisher key.
- `local_ledger_decryption` (opt-in, off by default): for authorized Ingest, the ledger content was established by local decryption of the exact Mirror message bytes (`payload_anchor.ledger_basis` `local_decrypt`). A result whose only ledger basis is Core's attested decryption (`core_attested`) fails with `POLICY_LEDGER_BASIS_CORE_ATTESTED`. Other report kinds, and authorized Ingest reports without a payload anchor, leave the requirement unresolved (`POLICY_ASSURANCE_NOT_ESTABLISHED`).

The SDK also performs deterministic integrity and binding checks where the underlying contract supports recomputation. Those checks are represented through findings rather than being silently promoted into a broader authentication claim.

The following properties remain distinct:

```text
local consistency
!= producer authenticity
!= independent Hedera corroboration
!= policy authorization
```

A workflow satisfying one property does not implicitly satisfy another.

## Offline verification

Offline verification operates on caller-supplied evidence, source material, verification intent, receipts or other supplied verification material, and relying-party policy.

Offline workflows do not perform resolver network requests.

A successful offline result establishes only the supported properties that can be recomputed or checked from those supplied inputs.

It does not independently establish that a public record exists, that Hedera contains the claimed observation, or that the producer controls an external identity.

## Public verification

Public verification is explicit.

Supported public workflows may combine:

- local evidence recomputation;
- Vera Anchor Explorer resolution;
- Hedera Mirror observation;
- cross-source triangulation;
- portable reporting;
- relying-party policy evaluation.

Vera Anchor Explorer and Hedera Mirror are distinct observation sources.

An Explorer publication record is not automatically equivalent to an original HCS anchor, and a Mirror observation is not an authenticated Hedera consensus proof.

Public resolver origins and Hedera network selection belong to the relying party's trusted configuration. Untrusted evidence cannot select its own resolver authority or silently move verification to another network.

## Authentication boundary

Authentication determines which private evidence the verifier may acquire. It does not determine whether that evidence verifies.

Vera Anchor Core remains authoritative for authentication, tenant authorization, and permitted private-evidence retrieval. The verifier does not reproduce Core access-control logic.

When Core performs service-assisted decryption, the returned plaintext remains untrusted evidence. The SDK independently recomputes every supported Dataset or Ingest check rather than treating Core authorization, `verified` fields, hash-match fields, or other server assertions as verification proof.

Authenticated evidence retains explicit `authorized_service` provenance. That provenance is not itself an integrity or assurance result.

Where supported, the verifier separately resolves the selected Hedera message through its Mirror path and compares independently acquired message commitments with the Core-provided message binding.

Authorization failure, service unavailability, unresolved evidence, or missing Mirror corroboration does not become successful verification.

Accordingly, authenticated acquisition does not by itself establish:

- Hedera consensus-signature authentication;
- DID-controller or publisher-key authentication;
- historical ownership of an account;
- factual truth of the verified content;
- independent cryptographic proof that service-assisted plaintext decryption corresponds to a particular publication ciphertext.

These properties require separate explicit evidence or assurance. They must not be inferred from successful authorization, decryption, integrity checks, or Mirror corroboration.

## Dataset and Ingest interpretation

Dataset and Ingest workflows recompute supported commitments from caller-supplied source material and compare those commitments with the relevant evidence contract.

A matching commitment establishes the supported deterministic relationship between the supplied source material and evidence.

It does not establish:

- who originally produced the material;
- whether the material is factually correct;
- whether the producer currently controls an identity or account;
- whether a service assertion about the material should be trusted without recomputation.

Receipt verification similarly establishes only the supported deterministic receipt contract and relationships actually checked.

## Execution interpretation

Execution verification operates against independently supplied execution intent and scope.

The relying party may constrain supported properties including:

- execution profile;
- expected program;
- requested result identifier;
- Hedera network.

Execution evidence must not define the expectations under which that same evidence is accepted.

Public execution triangulation and independent standards resolution are separate assurance paths.

Successful public execution triangulation does not implicitly complete HCS standards verification.

Successful HCS standards resolution does not independently prove that the registered software executed.

## Supported standards interpretation

The standards path supports pinned verification behavior for HCS-1, HCS-2, HCS-11, HCS-13, HCS-14 and HCS-26 as exposed by the SDK.

Standards registration or profile publication is evidence of the declared record and its supported integrity relationships. It is not evidence that associated software executed, that a publisher currently controls a key, or that a claim is factually true.

HCS-26 verification resolves the selected historical discovery/version path, verifies the canonical manifest, and verifies integrity for the manifest-declared HCS-1 files within the SDK's resource bounds.

Historical resolution must remain tied to the selected historical reference. The verifier must not silently substitute a latest registry entry where an exact historical observation is required.

## Portable reports

`va.portable-verification-report.v1` is a deterministic, digest-bound representation of a verification result and its supported context.

Validating a saved portable report checks its structure and internal digests.

It does not:

- recompute the underlying evidence;
- repeat public resolver acquisition;
- repeat authenticated Core acquisition;
- authenticate the report's origin;
- establish that the report remains current;
- independently authorize `allow`.

Portable reports do not record the release that produced them. Validation therefore accepts every aggregate that an earlier release could emit or accept: reports saved before `source_failed` existed label an authorized Dataset or public source failure as `conflict`, or (for authorized Dataset and Ingest reports from earlier releases that ignored source findings in the aggregate) `consistent` or `incomplete`, and they remain valid. `source_failed` is accepted only where the current rule derives it.

Validation discloses which rule applied without changing the report or its validity. For a valid `public_triangulation`, `execution_triangulation` or authorized Dataset or Ingest report, the validation result carries `aggregate_interpretation`:

- `recorded`: the aggregate the report records;
- `current`: the aggregate the current rules derive from the same report;
- `legacy_rule_applied`: `true` only when the two differ, that is, when the recorded label is valid only under an earlier release's rule.

For example, a saved authorized Dataset report that labels a source failure `conflict` validates with `recorded: "conflict"`, `current: "source_failed"`, `legacy_rule_applied: true`. `current` is the aggregate the current rule derives from the recorded findings and resolution statuses: a contradiction is `conflict`, a source failure is `source_failed`, `consistent` with a required source check present but not established is `incomplete`, and evidence that an earlier release labelled `conflict` or `source_failed` only because it was malformed or unavailable is `incomplete`. `current` is never `consistent` unless the findings establish it. Policy evaluation uses `current`. The field is `None` for other report kinds and for invalid reports. The field is not part of the report schema or its digest.

Reports saved by releases before 0.5.0 are read under the current rule. Every report those releases could build still validates and its recorded statuses and findings are preserved; `current` follows the current rule and `legacy_rule_applied` is `true` where it differs from `recorded`. A saved Hedera Mirror, registry event or receipt `invalid` status, and a saved failed finding that records only malformed or unavailable evidence (for example `INGEST_COMMITTED_RECEIPT_INVALID` or `CORE_AUTHORIZED_RESPONSE_INVALID` on `ingest.payload_anchor.committed_receipt`, or `AUTHORIZED_DATASET_PAYLOAD_INVALID` on the registry event profile), are read as unresolved evidence: they are neither a contradiction nor a source failure, and policy leaves the requirement unresolved instead of returning a conflict code. A saved `invalid` public record, publication disclosure or Core authorized read stays `conflict`. A saved failed `ingest.payload_anchor.committed_receipt` finding for a Core anchor row that names another locator or network is a contradiction, so its `current` is `conflict`. Reports saved before the invalid-resolution rule labelled some `invalid` public records, publication disclosures or Core authorized reads `incomplete` or `source_failed`. They remain valid, with `legacy_rule_applied: true` and `current: "conflict"`.

A Dataset report (`verification`, `public_triangulation` or `authorized_dataset_triangulation` with a Dataset subject) may carry an optional `context.reconstruction_context` block, included only when the caller supplies it to the report builder. It records whether the source rebuild used the reconstruction context stored by Core (`stored_context_used`), its trust basis (`{"source": "core_stored", "ledger_authenticated": false}`), its `context_version` and `context_sha3_512`, the SHA3-512 digest of the canonical context (`compute_dataset_reconstruction_context_digest_v1`). The rule values themselves are not recorded. When the stored context was not used, the other fields are `null`. The context is not anchored on the ledger, so the block discloses which rules shaped the rebuild without authenticating them. Reports without the block keep their digests, and the validator accepts reports with or without it.

Accordingly, a saved report cannot elevate itself into an SDK-authenticated `allow` decision.

Fresh verification with independently supplied intent and policy is required when a relying party needs an SDK-computed decision over the underlying evidence.

Raw decrypted payloads and authorization credentials are not part of the portable report authority model.

## Resolver failures

A resolver failure is not positive evidence.

Timeouts, unavailable services, missing observations, malformed responses, unsupported records, and unresolved references must remain explicit through the relevant verification, triangulation, or policy outcome.

The verifier must not silently:

- substitute a different Hedera network;
- change resolver origins;
- select an unrelated public record;
- replace an exact historical reference with latest state;
- treat unavailable evidence as verified.

## Authentication and identity nonclaims

A SHA3-512 match, HCS content checksum, Explorer resolution, Core authorization, service-assisted decryption, or Mirror observation does not by itself establish:

- Hedera consensus-signature authentication;
- DID-controller authentication;
- publisher-key authentication;
- current or historical account ownership;
- factual truth of the verified content;
- independent proof that particular software executed;
- independent cryptographic binding of service-assisted decrypted plaintext to a particular publication ciphertext.

Additional assurance must be represented explicitly rather than inferred by changing the meaning of existing verification outcomes.
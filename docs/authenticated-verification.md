# Authenticated verification

The Vera Anchor Verifier SDK for Python supports optional authenticated acquisition of private Dataset and Ingest evidence through Vera Anchor Core.

Authentication controls evidence acquisition. It does not determine whether acquired evidence verifies.

The authenticated workflow preserves the same separation used elsewhere in the verifier:

```text
caller-controlled intent and policy
            |
            v
authorized Core evidence acquisition
            |
            v
local recomputation of supported evidence
            |
            v
independent Hedera Mirror corroboration
            |
            v
triangulation and portable report
            |
            v
allow / review / deny
```

## Security model

Vera Anchor Core remains authoritative for authentication, tenant authorization, and access to private evidence.

The verifier does not reproduce Core authorization logic. A successful authenticated request establishes only that Core permitted the caller to retrieve the requested evidence.

Core may also perform service-assisted decryption. Decrypted evidence remains untrusted input. The verifier independently recomputes supported Dataset or Ingest checks rather than accepting Core fields such as `verified`, hash-match indicators, or other server assertions as verification proof.

Authenticated evidence retains `authorized_service` provenance. That provenance does not by itself satisfy an integrity, consistency, or assurance requirement.

Where supported, the verifier separately resolves the referenced Hedera message through its Mirror resolver and compares the independently acquired message commitment with the Core-provided message binding.

## Credentials

Authenticated workflows use an `AuthProviderV1`.

For the current Vera Anchor bearer-token/API-key contract, applications can use `create_static_bearer_auth_provider_v1`.

```python
import os

from vera_anchor_verifier import create_static_bearer_auth_provider_v1

api_key = os.environ.get("VERA_ANCHOR_API_KEY")

if not api_key:
    raise RuntimeError("VERA_ANCHOR_API_KEY is required")

auth_provider = create_static_bearer_auth_provider_v1(api_key)
```

Applications must obtain credentials from an appropriate secret-management mechanism.

Do not commit API keys or other production credentials to source control.

Authorization material is scoped to the configured Core request. Supported authenticated resolution does not forward credentials to Hedera Mirror, Vera Anchor Explorer, redirects, or evidence-selected URLs.

Credentials are not included in portable verification reports.

## Authenticated Dataset verification

`triangulate_authorized_dataset_with_policy_v1` combines:

- local Dataset source and commitment recomputation;
- caller-authorized retrieval of the private Dataset Registry event;
- comparison of locally recomputed Dataset identity and fingerprint with the authorized registry evidence;
- independent Hedera Mirror corroboration of the referenced HCS message;
- portable report creation;
- relying-party policy evaluation.

The caller must independently supply the Dataset subject, Hedera network, HCS reference, and policy.

The lower-level `triangulate_authorized_dataset_v1` workflow is also available when an application needs the triangulation result without policy evaluation.

See `examples/authorized_dataset_policy.py`.

## Authenticated Ingest verification

`triangulate_authorized_ingest_with_policy_v1` combines:

- local Ingest material and commitment recomputation;
- caller-authorized retrieval of Core's anchor request for the receipt
  (`GET /v1/merkle/anchor/requests/<id>?proof_date=<YYYY-MM-DD>&hedera_network=<network>`);
  its stored payload is the committed receipt;
- verification of the receipt's supported deterministic contract;
- comparison of locally recomputed commitments with the committed receipt;
- the payload-anchor checks below, over the anchor request and its HCS message;
- independent Hedera Mirror corroboration of that HCS message;
- portable report creation;
- relying-party policy evaluation.

Supported comparisons include the Ingest object key, fingerprint, bundle digest, Merkle root, idempotency key, item count, and total bytes where available under the selected contract.

The caller supplies `anchor_request: {"id", "proof_date"}`. `hcs_reference` is optional; by default
the message is located from the anchor request. The Core credential must be allowed to read the
anchor request as well as to call `POST /v1/hcs/verify-decrypt`: the auth provider is called with
both requests (`CoreAuthorizationRequestV1.method` is `"GET"` or `"POST"`). The anchor request read
uses `CoreAuthorizedV1Config.get_impl` when one is supplied; `fetch_impl` remains the POST
transport.

### Payload-anchor checks (`core-payload-anchor-v1`)

The HCS message of an Ingest receipt anchor carries a `core:merkleAnchorEventEnvelope` version 2
envelope, not the receipt. The verifier:

- recomputes `payload_hash` (SHA3-512 over Core's canonical JSON of the receipt with Core's
  ignored keys removed at every depth) and `payload_bytes`, and compares both with the anchor
  request and the envelope;
- recomputes `anchor_hash`, which includes the Hedera network, from its own `payload_hash`;
- parses the envelope strictly: exact schema name, version 2, no unknown fields. Any other
  envelope, or none, is `unsupported_envelope` and leaves the result `incomplete`, never
  `conflict`;
- binds the topic, sequence number and consensus timestamp of Core's record and message evidence
  to Hedera Mirror. The transaction id is reported by Core. Mirror is asked for that transaction;
  it must exist and have succeeded, and when Mirror's transaction record carries a consensus
  timestamp, it must equal the consensus timestamp of Mirror's topic message (a mismatch is a
  `triangulation.ingest_payload_anchor.ledger_metadata` failure).

The binding of the transaction id is recorded in `payload_anchor.transaction_binding`:

- `mirror_bound`: Mirror's own transaction record and topic message have the same consensus
  timestamp. Hedera assigns each transaction a unique consensus timestamp, so Mirror's records tie
  the id to the message. This relies on Mirror, as all Mirror corroboration does; it is not a
  consensus-signature or state proof.
- `core_reported`: Core reported an id but Mirror's records do not tie it to the message (for
  example the transaction record has no consensus timestamp). The id is Core's claim only.
- `none`: Core reported no transaction id.

Only a `mirror_bound` id is used to check a held receipt's transaction reference.

`proof_date` must be the exact requested date. The verifier accepts only `YYYY-MM-DD`,
`YYYY-MM-DDT00:00:00Z` or `YYYY-MM-DDT00:00:00.000Z` for that date. Any other time, offset or
format makes the row malformed (unavailable evidence), and a UTC midnight on another date is a
locator mismatch; the nearest midnight
is never accepted. Core stores `proof_date` as a SQL `DATE`, which its database driver turns into
local midnight. On a Core server whose time zone is not UTC the response can therefore carry a
shifted timestamp, which the verifier rejects rather than reinterprets.

A contradiction in any of these is a `triangulation.ingest_payload_anchor.*` failure and makes the
aggregate `conflict`, and so does a well-formed anchor request row for another record, proof date
or network. A committed receipt that Core cannot serve or that does not parse, and an anchor
request row that is malformed or withholds required fields, are unusable evidence: the
committed-receipt check is `indeterminate` and the aggregate is `incomplete`, or `source_failed`
with a local source failure. A stored payload that is JSON but not an object is not computable, and
unavailable evidence is `incomplete`.

Ledger corroboration records its basis in the report (`payload_anchor.ledger_basis`):

- `local_decrypt`: the caller passes `ledger_decrypt=IngestLedgerDecryptV1Input(message, key)`,
  the exact HCS message bytes and the 32-byte key. The bytes must equal Mirror's bytes (SHA3-512
  and length). AES-256-GCM decryption with the authentication tag verified proves the plaintext
  is the ledger content; it is then parsed as a strict envelope and its fields are compared with
  the recomputed values and with Core's decrypted envelope. Decryption needs the optional
  `cryptography` package (`pip install "vera-anchor-verifier[decrypt]"`). Without it, or if
  decryption fails, the result is `incomplete`, never a pass.
- `core_attested`: Core's decrypted envelope is used. This is recorded as attested by Core, not as
  independent corroboration.

A relying party that must not accept Core's attested decryption can require
`required_assurance=("local_ledger_decryption",)` in its policy (requirement
`assurance.local_ledger_decryption`, off by default). A result whose ledger basis is
`core_attested` is then denied with `POLICY_LEDGER_BASIS_CORE_ATTESTED`; a result without a payload
anchor leaves the requirement unresolved.

A receipt the caller holds can be passed as `held_receipt`. It is bound to the chain only if it is
identical (after canonicalization) to the committed receipt. Otherwise it is checked for
self-consistency only, and the aggregate is unchanged, unless its `core.receipt_anchor`
references name a different anchor, which is a source failure. References are compared only with
chain values that a passing check established.

Claim boundary, always reported when `payload_hash` is computed (`payload_anchor.claim_boundary`):
the JSON path of every key excluded by Core's ignored-key rule (including `idempotency_key`; at most
200 paths are listed, beyond that `excluded_paths_truncated` is `true` and the exact count is in the
`boundary.excluded_path_count` fact), that
`payload_bytes` is not covered by `payload_hash`, and that Core's default hash limits apply (inputs
beyond them are `not_computable`; deployment overrides are not modelled).

Results and portable reports are identical to the JavaScript SDK's for the shared vectors and
decision matrix, including report digests.

The lower-level `triangulate_authorized_ingest_v1` workflow is also available when an application needs the triangulation result without policy evaluation.

See `examples/authorized_ingest_policy.py`.

## Caller-controlled authority

Authenticated evidence acquisition does not move verification intent into Vera Anchor Core.

The relying party must independently control:

- subject identity;
- Hedera network;
- HCS reference;
- source material;
- expected commitments where applicable;
- verification policy;
- required checks;
- required assurance.

An authorized service response cannot define the conditions under which that same response is accepted.

## Policy behavior

Authenticated policy workflows preserve the normal verifier decisions:

- `allow` means the required verification checks, authenticated evidence relationships, and requested assurance were established.
- `deny` means a required condition was contradicted or the policy otherwise requires denial.
- `review` means required evidence remains unresolved under a policy that delegates unresolved cases for review.

Authorization failure, service unavailability, or missing Mirror evidence does not become a successful verification result.

Policies using `on_unresolved: "deny"` can require unresolved evidence to fail closed instead of returning `review`.

Authenticated verification therefore preserves the same distinction used throughout the SDK:

```text
authorized acquisition
!= evidence integrity
!= Hedera corroboration
!= policy authorization
```

Each property must be established independently where the selected workflow requires it.

## Portable reports

Authenticated workflows produce the same digest-bound portable report contract used by the rest of the SDK.

Raw decrypted payloads and authorization credentials are not included in portable reports.

A saved portable report remains unauthenticated input when loaded later. Validating its structure and digest does not recreate the authenticated acquisition step, so a saved report cannot independently promote itself into a fresh SDK-authorized `allow`.

Applications requiring a fresh decision over the underlying evidence should rerun the authenticated verification workflow with independently supplied intent and policy.

## Service-assisted decryption boundary

The current authenticated workflow uses Core for authorized private-evidence recovery where required.

The verifier independently checks supported content and commitment relationships after acquisition, but it does not claim an independent cryptographic proof that Core's returned plaintext was decrypted from a particular ciphertext.

Authenticated acquisition therefore provides authorized private-evidence access and cross-source verification without changing the meaning of existing integrity or Mirror-assurance claims.

A successful authenticated workflow does not by itself establish:

- Hedera consensus-signature authentication;
- DID-controller authentication;
- publisher-key authentication;
- historical account ownership;
- factual truth of the recovered content;
- independent cryptographic proof that the recovered plaintext corresponds to a particular ciphertext.

Future acquisition mechanisms may extend the evidence-recovery boundary without changing the deterministic verification, report, or policy contracts.

## Network and resolver boundaries

Authenticated verification requires an explicit Hedera network.

The verifier does not silently try another network if evidence cannot be resolved.

Core origin configuration belongs to the caller. Evidence cannot redirect the authenticated resolver to an arbitrary service.

Hedera Mirror remains a separate observation source and does not receive Core authorization material.

Vera Anchor Explorer is also a separate resolver boundary and does not receive Core authorization material.

Resolver failure, authorization failure, malformed responses, or unavailable observations must remain unresolved or fail according to the applicable verification and policy contracts. They must not be converted into successful verification.

## Tenant isolation

Core remains authoritative for tenant and organization access control.

The verifier does not infer tenant authority from evidence and does not bypass Core authorization to obtain private material.

A failed authorized acquisition must not trigger an implicit fallback to another tenant, another Core origin, or public evidence as a substitute for the requested private evidence.

Applications integrating authenticated verification remain responsible for securely selecting the correct Core origin and authorization material for the current tenant and request.

## CLI support

Authenticated verification is exposed through the Python library API.

The `vera-anchor` CLI supports offline, public, execution, standards, report-validation, and policy-assessment workflows without accepting private Vera Anchor credentials.

This separation keeps private authorization material out of the general-purpose CLI surface while preserving the same authenticated library capabilities as the JavaScript verifier.

## Related documentation

See:

- [Verification semantics](verification-semantics.md)
- [Threat model](threat-model.md)
- [Conformance](conformance.md)
- [CLI reference](cli.md)
- [Security policy](../SECURITY.md)
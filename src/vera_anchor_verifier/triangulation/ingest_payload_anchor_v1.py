"""Ingest payload-anchor checks for authorized Ingest triangulation.

Chain: committed receipt (Core's stored payload_json) -> payload_hash / payload_bytes ->
anchor_hash -> anchor event envelope v2 -> HCS message (Mirror). Rules:

- a recompute that differs from Core's record or from the envelope is a contradiction (conflict);
- committed-receipt evidence that Core returns but that cannot be read or parsed is a source
  failure;
- a held (caller-supplied) receipt is bound only when canonically identical to the committed
  receipt; explicit anchor references that differ from the chain are a source failure; anything
  else is unbound;
- unavailable evidence, an unsupported envelope, or an unavailable local decrypt is incomplete;
- the plaintext is independently corroborated only by local decryption of Mirror-bound bytes;
  Core's decryption is recorded as Core-attested.

Semantics are identical to the JavaScript SDK. Unlike it, evaluation is synchronous (local
decryption uses the optional ``cryptography`` package).
"""

import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Final, Literal, cast

from ..contracts import (
    HederaNetwork,
    VerificationFact,
    VerificationFinding,
    VerificationObservation,
    VerificationOutcome,
    VerificationSubject,
)
from ..crypto import sha3_512_hex
from ..profiles.ingest.ledger_decrypt_v1 import decrypt_ledger_message_v1
from ..profiles.ingest.payload_anchor_v1 import (
    MerkleAnchorEnvelopeV2Parse,
    compute_core_anchor_hash_v1,
    compute_core_payload_commitment_v1,
    compute_envelope_payload_hash_v1,
    core_canonical_stringify_v1,
    parse_merkle_anchor_envelope_v2,
)
from ..profiles.ingest.v1 import verify_ingest_v1_receipt
from ..resolvers.core_anchor_request_v1 import (
    AuthorizedAnchorRequestStatusV1,
    AuthorizedAnchorRequestV1,
    AuthorizedAnchorRequestV1Result,
)
from ..resolvers.core_authorized_v1 import AuthorizedHcsEvidenceV1
from ..resolvers.hedera_mirror_v1 import HederaMessageObservationV1

INGEST_PAYLOAD_ANCHOR_PROFILE: Final = "core-payload-anchor-v1"
INGEST_PAYLOAD_TYPE: Final = "ingest_receipt_v1"
_MAX_LISTED_PATHS: Final = 200


@dataclass(frozen=True, slots=True)
class _Checks:
    committed_receipt: str = "ingest.payload_anchor.committed_receipt"
    payload_hash: str = "triangulation.ingest_payload_anchor.payload_hash"
    payload_bytes: str = "triangulation.ingest_payload_anchor.payload_bytes"
    anchor_hash: str = "triangulation.ingest_payload_anchor.anchor_hash"
    envelope: str = "triangulation.ingest_payload_anchor.envelope"
    ledger_metadata: str = "triangulation.ingest_payload_anchor.ledger_metadata"
    ledger_decrypt: str = "ingest.payload_anchor.ledger_decrypt"
    held_receipt: str = "ingest.payload_anchor.held_receipt"
    commitment_boundary: str = "ingest.payload_anchor.commitment_boundary"


INGEST_PAYLOAD_ANCHOR_CHECKS: Final = _Checks()
_C: Final = INGEST_PAYLOAD_ANCHOR_CHECKS
#: Every payload-anchor check id, in report order.
INGEST_PAYLOAD_ANCHOR_CHECK_IDS: Final[tuple[str, ...]] = (
    _C.committed_receipt,
    _C.payload_hash,
    _C.payload_bytes,
    _C.anchor_hash,
    _C.envelope,
    _C.ledger_metadata,
    _C.ledger_decrypt,
    _C.held_receipt,
    _C.commitment_boundary,
)
#: Checks that must pass for a complete chain; ledger_decrypt may also be skipped.
INGEST_PAYLOAD_ANCHOR_REQUIRED: Final[tuple[str, ...]] = (
    _C.committed_receipt,
    _C.payload_hash,
    _C.payload_bytes,
    _C.anchor_hash,
    _C.envelope,
    _C.ledger_metadata,
)
ANCHOR_OBSERVATION_ID: Final = "ingest.core_anchor_request"
PAYLOAD_ANCHOR_OBSERVATION_ID: Final = "ingest.payload_anchor"

type CommittedReceiptStatusV1 = Literal["resolved", "invalid", "unsupported", "unavailable"]
type LedgerBasisV1 = Literal["local_decrypt", "core_attested", "none"]
type LedgerDecryptSummaryV1 = Literal[
    "decrypted",
    "not_requested",
    "unbound",
    "invalid_encoding",
    "invalid_key",
    "decrypt_failed",
    "unavailable",
]
type HeldReceiptStatusV1 = Literal[
    "not_supplied",
    "bound",
    "unbound",
    "references_match",
    "references_mismatch",
    "self_inconsistent",
    "invalid",
]
type CommittedProfileStatusV1 = Literal[
    "resolved", "unavailable", "unsupported", "invalid", "conflict"
]


@dataclass(frozen=True, slots=True)
class IngestLedgerDecryptV1Input:
    #: Exact HCS message bytes as published (JSON {iv, tag, ciphertext}).
    message: bytes
    #: 32-byte AES-256-GCM data key.
    key: bytes


@dataclass(frozen=True, slots=True)
class IngestPayloadAnchorClaimBoundaryV1:
    ignored_key_rule: Literal["core-ignore-hash-keys-v1"]
    excluded_paths: tuple[str, ...]
    excluded_paths_truncated: bool
    payload_bytes_committed: Literal[False]
    hash_limits: Literal["core-default"]


type TransactionBindingV1 = Literal["mirror_bound", "core_reported", "none"]


@dataclass(frozen=True, slots=True)
class IngestPayloadAnchorV1Summary:
    profile: Literal["core-payload-anchor-v1"]
    anchor_request: AuthorizedAnchorRequestStatusV1
    committed_receipt: CommittedReceiptStatusV1
    payload_commitment: Literal["computed", "not_computable", "unavailable"]
    envelope: Literal["ok", "unsupported_envelope"]
    ledger_basis: LedgerBasisV1
    #: mirror_bound: Mirror's own transaction record for Core's transaction id has the
    #: consensus timestamp of the Mirror topic message, so Mirror ties that id to this
    #: message. core_reported: the id is only Core's claim. none: Core reported no id.
    transaction_binding: TransactionBindingV1
    ledger_decrypt: LedgerDecryptSummaryV1
    held_receipt: HeldReceiptStatusV1
    claim_boundary: IngestPayloadAnchorClaimBoundaryV1 | None


#: Sentinel for an absent held receipt (None is a supplied JSON null).
NOT_SUPPLIED: Final = object()


@dataclass(frozen=True, slots=True)
class IngestPayloadAnchorV1Input:
    subject: VerificationSubject
    network: HederaNetwork
    anchor: AuthorizedAnchorRequestV1Result
    #: Status of the committed receipt under the Ingest v1 receipt profile.
    committed_profile: CommittedProfileStatusV1
    core_evidence: AuthorizedHcsEvidenceV1 | None
    mirror: HederaMessageObservationV1 | None
    ledger_decrypt: IngestLedgerDecryptV1Input | None = None
    held_receipt: object = NOT_SUPPLIED


@dataclass(frozen=True, slots=True)
class IngestPayloadAnchorV1Result:
    findings: tuple[VerificationFinding, ...]
    observations: tuple[VerificationObservation, ...]
    summary: IngestPayloadAnchorV1Summary
    complete: bool


def _finding(
    check_id: str,
    outcome: VerificationOutcome,
    reason_code: str | None,
    observation_ids: tuple[str, ...] = (),
) -> VerificationFinding:
    return VerificationFinding(
        check_id=check_id,
        outcome=outcome,
        reason_code=reason_code,
        observation_ids=observation_ids,
    )


def _available(key: str, value: str | int | float | bool) -> VerificationFact:
    return VerificationFact(key=key, state="available", value=value)


def _unavailable(key: str, reason_code: str) -> VerificationFact:
    return VerificationFact(key=key, state="unavailable", reason_code=reason_code)


def _optional(key: str, value: str | int | None, reason: str) -> VerificationFact:
    return _unavailable(key, reason) if value is None else _available(key, value)


def _is_number(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _js_strict_equal(left: object, right: object) -> bool:
    """ECMAScript ``===`` for JSON values (objects and arrays compare by identity)."""
    if _is_number(left) or _is_number(right):
        return _is_number(left) and _is_number(right) and left == right
    if isinstance(left, (dict, list)) or isinstance(right, (dict, list)):
        return left is right
    return type(left) is type(right) and left == right


def _mirror_fact(mirror: HederaMessageObservationV1 | None, key: str) -> str | int | float | None:
    if mirror is None or mirror.status != "resolved" or mirror.observation is None:
        return None
    fact = next((entry for entry in mirror.observation.facts if entry.key == key), None)
    if fact is None or fact.state != "available":
        return None
    value = fact.value
    if isinstance(value, str) or _is_number(value):
        return cast(str | int | float, value)
    return None


def _compare(pairs: tuple[tuple[object, object], ...]) -> bool | None:
    """Equal when every available pair agrees; None when no pair is available."""
    usable = [(a, b) for a, b in pairs if a is not None and b is not None]
    if not usable:
        return None
    return all(_js_strict_equal(a, b) for a, b in usable)


def _canonical_or_none(value: object) -> str | None:
    try:
        return core_canonical_stringify_v1(value)
    except Exception:
        return None


@dataclass(frozen=True, slots=True)
class _LedgerOutcome:
    finding: VerificationFinding
    status: LedgerDecryptSummaryV1
    plaintext: bytes | None


def _ledger_decrypt(input: IngestPayloadAnchorV1Input) -> _LedgerOutcome:
    check = _C.ledger_decrypt
    request = input.ledger_decrypt
    if request is None:
        return _LedgerOutcome(
            _finding(check, "skipped", "LEDGER_DECRYPT_NOT_REQUESTED"), "not_requested", None
        )
    if not isinstance(request.message, (bytes, bytearray)):
        raise TypeError("ledger_decrypt.message must be bytes")
    digest = _mirror_fact(input.mirror, "publication.message_sha3_512")
    size = _mirror_fact(input.mirror, "publication.message_bytes")
    if digest is None or size is None:
        return _LedgerOutcome(
            _finding(check, "indeterminate", "LEDGER_MESSAGE_MIRROR_UNAVAILABLE"), "unbound", None
        )
    message = bytes(request.message)
    if sha3_512_hex(message) != digest or len(message) != size:
        return _LedgerOutcome(
            _finding(check, "indeterminate", "LEDGER_MESSAGE_NOT_MIRROR_BYTES"), "unbound", None
        )
    result = decrypt_ledger_message_v1(message, request.key)
    if result.status != "decrypted" or result.plaintext is None:
        return _LedgerOutcome(
            _finding(check, "indeterminate", result.reason_code), result.status, None
        )
    return _LedgerOutcome(
        _finding(check, "pass", None, ("ingest.hedera_mirror",)), "decrypted", result.plaintext
    )


def _reject_constant(_name: str) -> object:
    raise ValueError("non-JSON constant")


def _parse_local_envelope(plaintext: bytes) -> MerkleAnchorEnvelopeV2Parse:
    try:
        # A byte-order mark is kept and then rejected by the JSON parser, as in the JS SDK.
        value = json.loads(plaintext.decode("utf-8"), parse_constant=_reject_constant)
    except (UnicodeDecodeError, ValueError, RecursionError):
        return MerkleAnchorEnvelopeV2Parse(
            status="unsupported_envelope", reason_code="INGEST_ENVELOPE_NOT_JSON", envelope=None
        )
    return parse_merkle_anchor_envelope_v2(value)


def _envelope_matches_record(
    envelope: Mapping[str, Any], row: AuthorizedAnchorRequestV1, network: HederaNetwork
) -> bool:
    p = envelope["payload"]
    return bool(
        _js_strict_equal(envelope["_entity_id"], f"{row.id}:{row.proof_date}")
        and _js_strict_equal(p["proof_date"], f"{row.proof_date}T00:00:00.000Z")
        and _js_strict_equal(p["domain"], row.domain)
        and _js_strict_equal(p["hedera_network"], network)
        and _js_strict_equal(p["payload_type"], row.payload_type)
        and _js_strict_equal(p["anchor_kind"], row.anchor_kind)
        and _js_strict_equal(p["leaf_id"], row.leaf_id)
        and _js_strict_equal(p["leaf_hash"], row.leaf_hash)
        and _js_strict_equal(compute_envelope_payload_hash_v1(envelope), p["hash"])
    )


@dataclass(frozen=True, slots=True)
class _HeldOutcome:
    finding: VerificationFinding
    status: HeldReceiptStatusV1


def _held_receipt(
    input: IngestPayloadAnchorV1Input,
    row: AuthorizedAnchorRequestV1 | None,
    committed: object,
    verified: Mapping[str, object],
) -> _HeldOutcome:
    check = _C.held_receipt
    held = input.held_receipt
    if held is NOT_SUPPLIED:
        return _HeldOutcome(
            _finding(check, "skipped", "INGEST_HELD_RECEIPT_NOT_SUPPLIED"), "not_supplied"
        )
    try:
        if not verify_ingest_v1_receipt(held).ok:
            return _HeldOutcome(
                _finding(check, "fail", "INGEST_HELD_RECEIPT_SELF_INCONSISTENT"),
                "self_inconsistent",
            )
    except (TypeError, ValueError, OverflowError):
        return _HeldOutcome(_finding(check, "fail", "INGEST_HELD_RECEIPT_INVALID"), "invalid")
    unbound = _HeldOutcome(
        _finding(check, "indeterminate", "INGEST_HELD_RECEIPT_UNBOUND"), "unbound"
    )
    if row is None or committed is None:
        return unbound
    canonical_held = _canonical_or_none(held)
    if canonical_held is not None and canonical_held == _canonical_or_none(committed):
        return _HeldOutcome(_finding(check, "pass", None, (ANCHOR_OBSERVATION_ID,)), "bound")
    core = held.get("core") if isinstance(held, dict) else None
    refs = core.get("receipt_anchor") if isinstance(core, dict) else None
    if not isinstance(refs, dict):
        return unbound
    present = [key for key in verified if refs.get(key) is not None]
    if not present:
        return unbound
    if any(
        verified[key] is None or not _js_strict_equal(refs[key], verified[key]) for key in present
    ):
        return _HeldOutcome(
            _finding(check, "fail", "INGEST_HELD_RECEIPT_REFERENCES_OTHER_ANCHOR"),
            "references_mismatch",
        )
    return _HeldOutcome(
        _finding(check, "indeterminate", "INGEST_HELD_RECEIPT_REFERENCES_MATCH_CONTENT_UNBOUND"),
        "references_match",
    )


def evaluate_ingest_payload_anchor_v1(
    input: IngestPayloadAnchorV1Input,
) -> IngestPayloadAnchorV1Result:
    """Evaluate the payload-anchor chain. Deterministic for fixed inputs."""
    row = input.anchor.anchor_request if input.anchor.status == "resolved" else None
    findings: list[VerificationFinding] = []

    # Committed receipt.
    committed_status: CommittedReceiptStatusV1 = "unavailable"
    committed: object = None
    # Only a JSON payload that is not an object yields a not-computable commitment
    # without a receipt.
    not_object_payload = False
    if input.anchor.status != "resolved" or row is None:
        # The anchor resolver is ``invalid`` only for a well-formed row that contradicts
        # the requested record (a contradiction); anything else leaves the receipt
        # unavailable.
        findings.append(
            _finding(
                _C.committed_receipt,
                "fail" if input.anchor.status == "invalid" else "indeterminate",
                input.anchor.reason_code or "CORE_ANCHOR_REQUEST_UNAVAILABLE",
            )
        )
        if input.anchor.status == "invalid":
            committed_status = "invalid"
    elif row.payload_type != INGEST_PAYLOAD_TYPE or row.anchor_kind != "custom":
        committed_status = "unsupported"
        findings.append(
            _finding(_C.committed_receipt, "unsupported", "INGEST_ANCHOR_NOT_RECEIPT_ANCHOR")
        )
    elif not row.payload_json_present:
        # Core withholds or lacks the stored receipt: unavailable, not a failure.
        findings.append(
            _finding(_C.committed_receipt, "indeterminate", "INGEST_COMMITTED_RECEIPT_MISSING")
        )
    elif not isinstance(row.payload_json, dict):
        # A committed payload that is JSON but not an object cannot be a receipt: not computable.
        committed_status = "unavailable"
        not_object_payload = True
        findings.append(
            _finding(_C.committed_receipt, "indeterminate", "INGEST_PAYLOAD_NOT_JSON_OBJECT")
        )
    elif input.committed_profile == "invalid":
        # A malformed receipt served by Core is unusable evidence, never a failure.
        findings.append(
            _finding(_C.committed_receipt, "indeterminate", "INGEST_COMMITTED_RECEIPT_INVALID")
        )
    elif input.committed_profile == "unsupported":
        committed_status = "unsupported"
        findings.append(
            _finding(_C.committed_receipt, "unsupported", "INGEST_COMMITTED_RECEIPT_UNSUPPORTED")
        )
    else:
        committed_status = "resolved"
        committed = row.payload_json
        findings.append(_finding(_C.committed_receipt, "pass", None, (ANCHOR_OBSERVATION_ID,)))
    commitment = (
        compute_core_payload_commitment_v1(committed)
        if committed_status == "resolved"
        else compute_core_payload_commitment_v1(row.payload_json)
        if row is not None and not_object_payload
        else None
    )
    computed = commitment if commitment is not None and commitment.status == "computed" else None

    # Ledger plaintext: local decrypt of Mirror-bound bytes, else Core's attested decryption.
    ledger = _ledger_decrypt(input)
    findings.append(ledger.finding)
    evidence = input.core_evidence
    core_payload = (
        evidence.payload if evidence is not None and evidence.payload_included is True else None
    )
    basis: LedgerBasisV1 = "none"
    parsed = MerkleAnchorEnvelopeV2Parse(
        status="unsupported_envelope", reason_code="INGEST_ENVELOPE_UNAVAILABLE", envelope=None
    )
    if ledger.plaintext is not None:
        basis = "local_decrypt"
        parsed = _parse_local_envelope(ledger.plaintext)
    elif core_payload is not None:
        basis = "core_attested"
        parsed = parse_merkle_anchor_envelope_v2(core_payload)
    envelope = parsed.envelope if parsed.status == "ok" else None
    env_payload: Mapping[str, Any] = envelope["payload"] if envelope is not None else {}

    # Envelope.
    if envelope is None:
        findings.append(_finding(_C.envelope, "indeterminate", parsed.reason_code))
    elif row is None:
        findings.append(_finding(_C.envelope, "indeterminate", "CORE_ANCHOR_REQUEST_UNAVAILABLE"))
    elif (
        basis == "local_decrypt"
        and core_payload is not None
        and _canonical_or_none(core_payload) != core_canonical_stringify_v1(envelope)
    ):
        findings.append(_finding(_C.envelope, "fail", "INGEST_ENVELOPE_CORE_ATTESTATION_MISMATCH"))
    elif not _envelope_matches_record(envelope, row, input.network):
        findings.append(_finding(_C.envelope, "fail", "INGEST_ENVELOPE_MISMATCH"))
    else:
        findings.append(_finding(_C.envelope, "pass", None, (ANCHOR_OBSERVATION_ID,)))

    # payload_hash and payload_bytes against Core's record and the envelope.
    def record_check(
        check: str, recomputed: object, from_row: object, from_envelope: object, mismatch: str
    ) -> None:
        if row is None or committed_status != "resolved":
            findings.append(
                _finding(check, "indeterminate", "INGEST_COMMITTED_RECEIPT_UNAVAILABLE")
            )
        elif computed is None or recomputed is None:
            reason = commitment.reason_code if commitment is not None else None
            findings.append(
                _finding(check, "indeterminate", reason or "INGEST_PAYLOAD_NOT_COMPUTABLE")
            )
        else:
            result = _compare(((recomputed, from_row), (recomputed, from_envelope)))
            if result is None:
                findings.append(_finding(check, "indeterminate", "CORE_ANCHOR_RECORD_INCOMPLETE"))
            elif result:
                findings.append(
                    _finding(
                        check, "pass", None, (ANCHOR_OBSERVATION_ID, PAYLOAD_ANCHOR_OBSERVATION_ID)
                    )
                )
            else:
                findings.append(_finding(check, "fail", mismatch))

    record_check(
        _C.payload_hash,
        computed.payload_hash if computed is not None else None,
        row.payload_hash if row is not None else None,
        env_payload.get("payload_hash"),
        "INGEST_PAYLOAD_HASH_MISMATCH",
    )
    record_check(
        _C.payload_bytes,
        computed.payload_bytes if computed is not None else None,
        row.payload_bytes if row is not None else None,
        env_payload.get("payload_bytes"),
        "INGEST_PAYLOAD_BYTES_MISMATCH",
    )

    # anchor_hash, including the network field.
    anchor_hash: str | None = None
    basis_hash = (
        computed.payload_hash
        if computed is not None and computed.payload_hash is not None
        else row.payload_hash
        if row is not None
        else None
    )
    if (
        row is None
        or row.payload_type is None
        or basis_hash is None
        or committed_status == "unsupported"
    ):
        findings.append(_finding(_C.anchor_hash, "indeterminate", "CORE_ANCHOR_RECORD_INCOMPLETE"))
    else:
        anchor_hash = compute_core_anchor_hash_v1(
            hedera_network=input.network,
            proof_date=row.proof_date,
            domain=row.domain,
            payload_type=row.payload_type,
            payload_hash=basis_hash,
        )
        result = _compare(
            ((anchor_hash, row.anchor_hash), (anchor_hash, env_payload.get("anchor_hash")))
        )
        findings.append(
            _finding(
                _C.anchor_hash, "pass", None, (ANCHOR_OBSERVATION_ID, PAYLOAD_ANCHOR_OBSERVATION_ID)
            )
            if result
            else _finding(_C.anchor_hash, "fail", "INGEST_ANCHOR_HASH_MISMATCH")
        )

    # Ledger metadata: Core's record and Core's message evidence against Mirror.
    message_consensus = _mirror_fact(input.mirror, "hedera.consensus_timestamp_exact")
    transaction_consensus = _mirror_fact(
        input.mirror, "hedera.transaction_consensus_timestamp_exact"
    )
    if (
        row is None
        or evidence is None
        or input.mirror is None
        or input.mirror.status != "resolved"
        or row.hcs_topic_id is None
        or row.hcs_transaction_id is None
    ):
        findings.append(
            _finding(_C.ledger_metadata, "indeterminate", "INGEST_LEDGER_METADATA_UNAVAILABLE")
        )
    else:
        tx = evidence.tx
        result = _compare(
            (
                (row.hcs_topic_id, _mirror_fact(input.mirror, "hedera.topic_id")),
                (row.hcs_topic_id, evidence.topic.topic_id),
                (row.hcs_transaction_id, tx.transaction_id),
                # Mirror is queried with Core's transaction id, so its echo of that id is not
                # corroboration. Mirror's own transaction record must instead carry the consensus
                # timestamp of the topic message: Hedera gives each transaction a unique
                # consensus timestamp.
                (row.hcs_message_id, tx.message_id),
                (tx.consensus_timestamp, message_consensus),
                (transaction_consensus, message_consensus),
            )
        )
        findings.append(
            _finding(
                _C.ledger_metadata, "pass", None, (ANCHOR_OBSERVATION_ID, "ingest.hedera_mirror")
            )
            if result
            else _finding(_C.ledger_metadata, "fail", "INGEST_LEDGER_METADATA_MISMATCH")
        )

    def passed(check_id: str) -> bool:
        return any(f.check_id == check_id and f.outcome == "pass" for f in findings)

    transaction_binding: TransactionBindingV1 = (
        "none"
        if row is None or row.hcs_transaction_id is None
        else "mirror_bound"
        if passed(_C.ledger_metadata)
        and transaction_consensus is not None
        and _js_strict_equal(transaction_consensus, message_consensus)
        else "core_reported"
    )

    # Held-receipt references are compared only with chain values a passing check established.
    verified: dict[str, object] = {}
    if row is not None:
        envelope_ok = passed(_C.envelope)
        ledger_ok = passed(_C.ledger_metadata)
        anchor_ok = passed(_C.anchor_hash)
        candidates: dict[str, tuple[bool, object]] = {
            "id": (True, row.id),
            "payload_hash": (
                computed is not None and passed(_C.payload_hash),
                computed.payload_hash if computed is not None else None,
            ),
            "payload_bytes": (
                computed is not None and passed(_C.payload_bytes),
                computed.payload_bytes if computed is not None else None,
            ),
            "anchor_hash": (anchor_ok, anchor_hash),
            "payload_type": (envelope_ok, row.payload_type),
            "hedera_network": (anchor_ok, input.network),
            "domain": (envelope_ok, row.domain),
            "leaf_id": (envelope_ok, row.leaf_id),
            "leaf_hash": (envelope_ok, row.leaf_hash),
            "hcs_topic_id": (ledger_ok, row.hcs_topic_id),
            # A Core-reported transaction id is never treated as established on its own.
            "hcs_transaction_id": (
                transaction_binding == "mirror_bound",
                row.hcs_transaction_id,
            ),
            "hcs_message_id": (ledger_ok, row.hcs_message_id),
        }
        verified = {key: value for key, (ok, value) in candidates.items() if ok}
    held = _held_receipt(
        input, row, committed if committed_status == "resolved" else None, verified
    )
    findings.append(held.finding)

    paths = computed.excluded_paths if computed is not None else ()
    listed = paths[:_MAX_LISTED_PATHS]
    findings.append(
        _finding(
            _C.commitment_boundary,
            "pass",
            "INGEST_COMMITMENT_BOUNDARY_DISCLOSED",
            (PAYLOAD_ANCHOR_OBSERVATION_ID,),
        )
        if computed is not None
        else _finding(_C.commitment_boundary, "skipped", "INGEST_COMMITMENT_BOUNDARY_UNAVAILABLE")
    )

    observations: list[VerificationObservation] = []
    if row is not None:
        missing = "CORE_ANCHOR_FIELD_UNAVAILABLE"
        observations.append(
            VerificationObservation(
                id=ANCHOR_OBSERVATION_ID,
                subject=cast(VerificationSubject, dict(input.subject)),
                source="authorized_service",
                resolver_id="core.authorized-anchor-request.v1",
                facts=(
                    _available("anchor_request.id", row.id),
                    _available("anchor_request.proof_date", row.proof_date),
                    _available("anchor_request.domain", row.domain),
                    _optional("anchor_request.payload_type", row.payload_type, missing),
                    _optional("anchor_request.payload_hash", row.payload_hash, missing),
                    _optional("anchor_request.payload_bytes", row.payload_bytes, missing),
                    _available("anchor_request.anchor_hash", row.anchor_hash),
                    _optional("anchor_request.hcs_topic_id", row.hcs_topic_id, missing),
                    _optional("anchor_request.hcs_transaction_id", row.hcs_transaction_id, missing),
                ),
            )
        )
    unavailable_reason = (
        commitment.reason_code if commitment is not None and commitment.reason_code else None
    ) or "INGEST_COMMITTED_RECEIPT_UNAVAILABLE"
    facts: list[VerificationFact] = [
        _available("payload_anchor.profile", INGEST_PAYLOAD_ANCHOR_PROFILE),
        _available("payload_anchor.ledger_basis", basis),
        _available("payload_anchor.payload_hash_recomputed", cast(str, computed.payload_hash))
        if computed is not None
        else _unavailable("payload_anchor.payload_hash_recomputed", unavailable_reason),
        _available("payload_anchor.payload_bytes_recomputed", cast(int, computed.payload_bytes))
        if computed is not None
        else _unavailable("payload_anchor.payload_bytes_recomputed", unavailable_reason),
        _available("payload_anchor.anchor_hash_recomputed", anchor_hash)
        if anchor_hash
        else _unavailable("payload_anchor.anchor_hash_recomputed", "CORE_ANCHOR_RECORD_INCOMPLETE"),
    ]
    if computed is not None:
        facts.extend(
            (
                _available("boundary.ignored_key_rule", "core-ignore-hash-keys-v1"),
                _available("boundary.hash_limits", "core-default"),
                _available("boundary.payload_bytes_committed", False),
                _available("boundary.excluded_path_count", len(paths)),
            )
        )
        facts.extend(
            _available(f"boundary.excluded_path.{index:03d}", path)
            for index, path in enumerate(listed)
        )
    observations.append(
        VerificationObservation(
            id=PAYLOAD_ANCHOR_OBSERVATION_ID,
            subject=cast(VerificationSubject, dict(input.subject)),
            source="local_computation",
            facts=tuple(facts),
        )
    )

    def outcome(check: str) -> VerificationOutcome | None:
        return next((entry.outcome for entry in findings if entry.check_id == check), None)

    complete = all(
        outcome(check) == "pass" for check in INGEST_PAYLOAD_ANCHOR_REQUIRED
    ) and outcome(_C.ledger_decrypt) in ("pass", "skipped")

    return IngestPayloadAnchorV1Result(
        findings=tuple(findings),
        observations=tuple(observations),
        complete=complete,
        summary=IngestPayloadAnchorV1Summary(
            profile=INGEST_PAYLOAD_ANCHOR_PROFILE,
            anchor_request=input.anchor.status,
            committed_receipt=committed_status,
            payload_commitment="unavailable" if commitment is None else commitment.status,
            envelope=parsed.status,
            ledger_basis=basis,
            transaction_binding=transaction_binding,
            ledger_decrypt=ledger.status,
            held_receipt=held.status,
            claim_boundary=IngestPayloadAnchorClaimBoundaryV1(
                ignored_key_rule="core-ignore-hash-keys-v1",
                excluded_paths=tuple(listed),
                excluded_paths_truncated=len(paths) > len(listed),
                payload_bytes_committed=False,
                hash_limits="core-default",
            )
            if computed is not None
            else None,
        ),
    )

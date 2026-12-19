"""Test doubles for suites that exercise the authorized Ingest aggregate and report plumbing
around the payload-anchor checks rather than the checks themselves (those run unmocked in the
decision-matrix suite). The neutral result is a complete chain with a Core-attested basis."""

from vera_anchor_verifier.contracts import VerificationFinding
from vera_anchor_verifier.resolvers.core_anchor_request_v1 import (
    AuthorizedAnchorRequestV1,
    AuthorizedAnchorRequestV1Result,
)
from vera_anchor_verifier.triangulation.ingest_payload_anchor_v1 import (
    INGEST_PAYLOAD_ANCHOR_CHECKS as C,
)
from vera_anchor_verifier.triangulation.ingest_payload_anchor_v1 import (
    INGEST_PAYLOAD_ANCHOR_PROFILE,
    IngestPayloadAnchorClaimBoundaryV1,
    IngestPayloadAnchorV1Result,
    IngestPayloadAnchorV1Summary,
)

ANCHOR_REQUEST_REF = {"id": "11111111-1111-4111-8111-111111111111", "proof_date": "2026-12-18"}


def resolved_anchor_request_v1(payload: object) -> AuthorizedAnchorRequestV1Result:
    return AuthorizedAnchorRequestV1Result(
        status="resolved",
        reason_code=None,
        anchor_request=AuthorizedAnchorRequestV1(
            id=ANCHOR_REQUEST_REF["id"],
            proof_date=ANCHOR_REQUEST_REF["proof_date"],
            hedera_network="testnet",
            domain="hf:ingest",
            anchor_kind="custom",
            payload_type="ingest_receipt_v1",
            payload_hash="a" * 128,
            payload_bytes=256,
            anchor_hash="b" * 128,
            leaf_id=None,
            leaf_hash=None,
            hcs_topic_id="0.0.12345",
            hcs_transaction_id=None,
            hcs_message_id="7@0.0.12345",
            payload_json_present=payload is not None,
            payload_json=payload,
        ),
    )


def neutral_payload_anchor_v1() -> IngestPayloadAnchorV1Result:
    def finding(check_id: str, outcome: str, reason: str | None) -> VerificationFinding:
        return VerificationFinding(
            check_id=check_id,
            outcome=outcome,
            reason_code=reason,
            observation_ids=(),  # type: ignore[arg-type]
        )

    return IngestPayloadAnchorV1Result(
        findings=(
            finding(C.committed_receipt, "pass", None),
            finding(C.payload_hash, "pass", None),
            finding(C.payload_bytes, "pass", None),
            finding(C.anchor_hash, "pass", None),
            finding(C.envelope, "pass", None),
            finding(C.ledger_metadata, "pass", None),
            finding(C.ledger_decrypt, "skipped", "LEDGER_DECRYPT_NOT_REQUESTED"),
            finding(C.held_receipt, "skipped", "INGEST_HELD_RECEIPT_NOT_SUPPLIED"),
            finding(C.commitment_boundary, "pass", "INGEST_COMMITMENT_BOUNDARY_DISCLOSED"),
        ),
        observations=(),
        complete=True,
        summary=IngestPayloadAnchorV1Summary(
            profile=INGEST_PAYLOAD_ANCHOR_PROFILE,
            anchor_request="resolved",
            committed_receipt="resolved",
            payload_commitment="computed",
            envelope="ok",
            ledger_basis="core_attested",
            transaction_binding="none",
            ledger_decrypt="not_requested",
            held_receipt="not_supplied",
            claim_boundary=IngestPayloadAnchorClaimBoundaryV1(
                ignored_key_rule="core-ignore-hash-keys-v1",
                excluded_paths=("$.evidence.idempotency_key",),
                excluded_paths_truncated=False,
                payload_bytes_committed=False,
                hash_limits="core-default",
            ),
        ),
    )


def stub_payload_anchor(monkeypatch, module, committed: object) -> None:
    """Serve ``committed`` as Core's stored receipt and stub the payload-anchor checks."""

    async def fake_anchor(config, request):
        return resolved_anchor_request_v1(committed)

    monkeypatch.setattr(module, "resolve_authorized_anchor_request_v1", fake_anchor)
    monkeypatch.setattr(
        module, "evaluate_ingest_payload_anchor_v1", lambda _input: neutral_payload_anchor_v1()
    )

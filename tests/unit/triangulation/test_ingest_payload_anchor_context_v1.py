import dataclasses

import pytest
from payload_anchor_stub_v1 import neutral_payload_anchor_v1

from vera_anchor_verifier.contracts import (
    VerificationFact,
    VerificationObservation,
    VerificationSubject,
)
from vera_anchor_verifier.reports.ingest_payload_anchor_context_v1 import (
    check_ingest_payload_anchor_context_v1,
)

MESSAGE_CONSENSUS = "1766059200.000000002"
SUBJECT: VerificationSubject = {
    "kind": "ingest",
    "id": "research.ingest",
    "hedera_network": "testnet",
}


def _mirror(transaction_consensus: str | None) -> VerificationObservation:
    return VerificationObservation(
        id="ingest.hedera_mirror",
        subject=SUBJECT,
        source="hedera_mirror",
        facts=(
            VerificationFact(
                key="hedera.consensus_timestamp_exact", state="available", value=MESSAGE_CONSENSUS
            ),
            *(
                ()
                if transaction_consensus is None
                else (
                    VerificationFact(
                        key="hedera.transaction_consensus_timestamp_exact",
                        state="available",
                        value=transaction_consensus,
                    ),
                )
            ),
        ),
    )


def _check(binding: str, observations: tuple[object, ...], ledger: str = "pass"):
    base = neutral_payload_anchor_v1()
    findings = [
        (
            entry.check_id,
            ledger
            if entry.check_id == "triangulation.ingest_payload_anchor.ledger_metadata"
            else entry.outcome,
        )
        for entry in base.findings
    ]
    summary = {**dataclasses.asdict(base.summary), "transaction_binding": binding}
    return check_ingest_payload_anchor_context_v1(summary, findings, observations)


def test_mirror_bound_needs_passing_ledger_check_and_mirror_transaction_timestamp() -> None:
    context, _ = _check("mirror_bound", (_mirror(MESSAGE_CONSENSUS),))
    assert context["transaction_binding"] == "mirror_bound"
    for observations, ledger in (
        ((_mirror("1766059200.000000009"),), "pass"),
        ((_mirror(None),), "pass"),
        ((), "pass"),
        ((_mirror(MESSAGE_CONSENSUS),), "fail"),
    ):
        with pytest.raises(TypeError, match="Inconsistent Ingest payload-anchor context"):
            _check("mirror_bound", observations, ledger)


def test_weaker_labels_are_always_accepted_and_unknown_labels_rejected() -> None:
    assert _check("core_reported", (_mirror(MESSAGE_CONSENSUS),))[0]["transaction_binding"] == (
        "core_reported"
    )
    assert _check("none", ())[0]["transaction_binding"] == "none"
    with pytest.raises(TypeError, match="Inconsistent Ingest payload-anchor context"):
        _check("independent", (_mirror(MESSAGE_CONSENSUS),))

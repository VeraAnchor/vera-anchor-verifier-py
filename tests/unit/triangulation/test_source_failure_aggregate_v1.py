import asyncio
import base64
import dataclasses
import json
from collections.abc import Mapping
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast
from urllib.parse import urlsplit

import pytest
from payload_anchor_stub_v1 import ANCHOR_REQUEST_REF, stub_payload_anchor

import vera_anchor_verifier.triangulation.authorized_dataset_v1 as dataset_module
import vera_anchor_verifier.triangulation.authorized_ingest_v1 as ingest_module
import vera_anchor_verifier.triangulation.public_v1 as public_module
from vera_anchor_verifier.auth import create_static_bearer_auth_provider_v1
from vera_anchor_verifier.contracts import (
    VerificationFact,
    VerificationFinding,
    VerificationIntent,
    VerificationObservation,
    VerificationReport,
    VerificationSubject,
)
from vera_anchor_verifier.crypto.sha3 import sha3_512_hex
from vera_anchor_verifier.policy.contract_v1 import (
    VERIFICATION_POLICY_SCHEMA_VERSION,
    VerificationPolicyV1,
)
from vera_anchor_verifier.policy.evaluate_v1 import assess_portable_verification_policy_v1
from vera_anchor_verifier.profiles.ingest.v1 import IngestV1ReceiptComputed
from vera_anchor_verifier.reports.portable_v1 import (
    PortableVerificationReportV1Input,
    create_portable_verification_report_v1,
)
from vera_anchor_verifier.reports.validation_v1 import (
    PortableAggregateInterpretationV1,
    validate_portable_verification_report_v1,
)
from vera_anchor_verifier.resolvers.authorized_observation_v1 import (
    AuthorizedHcsObservationsV1Config,
    AuthorizedHcsObservationsV1Result,
)
from vera_anchor_verifier.resolvers.core_authorized_v1 import (
    AuthorizedHcsAcquisitionV1,
    AuthorizedHcsCoreHashObservationV1,
    AuthorizedHcsEncryptionV1,
    AuthorizedHcsEvidenceV1,
    AuthorizedHcsEvidenceV1Result,
    AuthorizedHcsMessageBindingV1,
    AuthorizedHcsTopicV1,
    AuthorizedHcsTransactionV1,
    CoreAuthorizedV1Config,
)
from vera_anchor_verifier.resolvers.explorer_public_v1 import (
    ExplorerPublicationV1,
    ExplorerPublicRecordV1,
)
from vera_anchor_verifier.resolvers.explorer_publication_v1 import (
    ExplorerPublicationDisclosureV1,
    ExplorerPublishedEvidenceV1,
)
from vera_anchor_verifier.resolvers.explorer_transport_v1 import ExplorerPublicTransportV1
from vera_anchor_verifier.resolvers.hedera_mirror_v1 import (
    HederaMessageLocatorV1,
    HederaMessageObservationV1,
    HederaMirrorFetchResponseV1,
    HederaMirrorV1Config,
    resolve_hedera_message_v1,
    resolve_hedera_publication_v1,
)
from vera_anchor_verifier.triangulation.compare_v1 import (
    TriangulationFactPlanV1,
    TriangulationRelationshipPlanV1,
    TriangulationV1Input,
    compare_evidence_triangulation_v1,
)
from vera_anchor_verifier.triangulation.public_v1 import (
    PublicTriangulationResolutionV1,
    PublicTriangulationV1Config,
    PublicTriangulationV1Result,
)

MATRIX = json.loads(
    (
        Path(__file__).parents[2]
        / "fixtures"
        / "conformance"
        / "source_failure_aggregate_matrix_v1.json"
    ).read_text(encoding="utf-8")
)
CELLS: list[dict[str, str]] = MATRIX["cells"]

NETWORK = "testnet"
DIGEST = "b" * 128
OTHER_DIGEST = "9" * 128
FINGERPRINT = "a" * 128
ROOT = "c" * 128
BUNDLE = "d" * 128
IDEM = "e" * 128
DATASET_KEY = "research.dataset.v1"
INGEST_KEY = "research.ingest"
RAW_RECEIPT = {"v": "v1", "kind": "ingest_receipt", "mode": "register_and_anchor"}


def _label(cell: dict[str, str]) -> str:
    return f"source={cell['source']} registry={cell['registry']} observation={cell['observation']}"


def _finding(check_id: str, outcome: str, reason: str | None, ids: tuple[str, ...]):
    return VerificationFinding(
        check_id=check_id,
        outcome=cast(Any, outcome),
        reason_code=reason,
        observation_ids=ids,
    )


def _available(key: str, value: object) -> VerificationFact:
    return VerificationFact(key=key, state="available", value=cast(Any, value))


def _source_findings(prefix: str, source: str, receipt: bool) -> tuple[VerificationFinding, ...]:
    ids = (f"{prefix}.source", f"{prefix}.bundle")
    if source == "mismatch":
        binding = _finding(f"{prefix}.source_binding", "fail", "SOURCE_MISMATCH", ids)
    elif source == "not_provided":
        binding = _finding(f"{prefix}.source_binding", "indeterminate", "SOURCE_NOT_PROVIDED", ids)
    else:
        binding = _finding(f"{prefix}.source_binding", "pass", None, ids)
    bundle = (
        _finding(f"{prefix}.bundle_consistency", "fail", "BUNDLE_MISMATCH", (f"{prefix}.bundle",))
        if source == "check_failed"
        else _finding(f"{prefix}.bundle_consistency", "pass", None, (f"{prefix}.bundle",))
    )
    subject = (
        _finding("intent.subject", "pass", None, ids)
        if source == "pass"
        else _finding("intent.subject", "indeterminate", "SOURCE_BINDING_NOT_ESTABLISHED", ids)
    )
    out = [binding, bundle, subject]
    if prefix == "ingest":
        out.insert(
            2,
            _finding("ingest.receipt_binding", "pass", None, ("ingest.bundle", "ingest.receipt"))
            if receipt
            else _finding("ingest.receipt_binding", "indeterminate", "RECEIPT_NOT_SUPPLIED", ()),
        )
    return tuple(out)


def _intent(kind: str, key: str) -> VerificationIntent:
    subject = cast(VerificationSubject, {"kind": kind, "id": key, "hedera_network": NETWORK})
    return cast(VerificationIntent, {"subject": subject, "expected": []})


def _dataset_source(source: str) -> VerificationReport:
    subject = cast(VerificationSubject, {"kind": "dataset", "id": DATASET_KEY})
    return VerificationReport(
        intent=_intent("dataset", DATASET_KEY),
        observations=(
            VerificationObservation(
                id="dataset.source",
                subject=subject,
                source="local_computation",
                facts=(_available("source_file_or_item_count", 1),),
            ),
            VerificationObservation(
                id="dataset.bundle",
                subject=subject,
                source="local_computation",
                facts=(_available("dataset_fingerprint", FINGERPRINT),),
            ),
        ),
        findings=_source_findings("dataset", source, False),
    )


def _ingest_source(source: str, receipt: bool) -> VerificationReport:
    subject = cast(VerificationSubject, {"kind": "ingest", "id": INGEST_KEY})
    observations = [
        VerificationObservation(
            id="ingest.source",
            subject=subject,
            source="local_computation",
            facts=(
                _available("source_file_or_item_count", 2),
                _available("source_total_bytes", 25),
                _available("source_merkle_root", ROOT),
            ),
        ),
        VerificationObservation(
            id="ingest.bundle",
            subject=subject,
            source="local_computation",
            facts=(
                _available("bundle_digest", BUNDLE),
                _available("idempotency_key", IDEM),
                _available("declared_file_or_item_count", 2),
                _available("declared_total_bytes", 25),
                _available("fingerprint", FINGERPRINT),
            ),
        ),
    ]
    if receipt:
        observations.append(
            VerificationObservation(
                id="ingest.receipt",
                subject=cast(
                    VerificationSubject,
                    {"kind": "ingest", "id": INGEST_KEY, "hedera_network": NETWORK},
                ),
                source="provided_evidence",
                facts=(
                    _available("receipt_id_recomputed", "f" * 128),
                    _available("receipt_declared_network", None),
                ),
            )
        )
    return VerificationReport(
        intent=_intent("ingest", INGEST_KEY),
        observations=tuple(observations),
        findings=_source_findings("ingest", source, receipt),
    )


def _message(kind: str, source: str, digest: str) -> VerificationObservation:
    authorized = source == "authorized_service"
    key = DATASET_KEY if kind == "dataset" else INGEST_KEY
    return VerificationObservation(
        id=f"{kind}.{'authorized_core' if authorized else 'hedera_mirror'}",
        subject=cast(VerificationSubject, {"kind": kind, "id": key, "hedera_network": NETWORK}),
        source=cast(Any, source),
        facts=(
            _available("publication.topic_id" if authorized else "hedera.topic_id", "0.0.12345"),
            _available(
                "publication.sequence_number" if authorized else "hedera.sequence_number", 7
            ),
            _available("publication.message_sha3_512", digest),
            _available("publication.message_bytes", 256),
        ),
    )


def _resolution(kind: str, payload: object, observation: str) -> AuthorizedHcsObservationsV1Result:
    evidence = AuthorizedHcsEvidenceV1(
        acquisition=AuthorizedHcsAcquisitionV1(
            resolver_id="core.authorized-hcs.v1",
            access_context="authorized",
            retrieval_provider="vera_anchor_core",
            decryption_method="service_assisted",
            recoverability="service_dependent",
        ),
        hedera_network="testnet",
        topic=AuthorizedHcsTopicV1(name="topic", topic_id="0.0.12345", key_version=1),
        encryption=AuthorizedHcsEncryptionV1(topic_key_version=1, user_key_version=1),
        tx=AuthorizedHcsTransactionV1(
            id="tx-row",
            message_id="7@0.0.12345",
            transaction_id="0.0.123@1793836800.000000001",
            sequence_number=7,
            consensus_timestamp="1793836800.000000001",
            status="SUCCESS",
            mirror_verified=True,
            mirror_verified_at=None,
        ),
        core_hash_observation=AuthorizedHcsCoreHashObservationV1(expected=None, computed=None),
        message_binding=AuthorizedHcsMessageBindingV1(
            schema_version="vera.hcs-message-binding.v1",
            algorithm="sha3-512",
            message_sha3_512=DIGEST,
            message_bytes=256,
        ),
        payload_included=True,
        payload=payload,
    )
    mirror = (
        HederaMessageObservationV1(
            status="unavailable", reason_code="MIRROR_UNAVAILABLE", observation=None
        )
        if observation == "unavailable"
        else HederaMessageObservationV1(
            status="resolved",
            reason_code=None,
            observation=_message(
                kind,
                "hedera_mirror",
                OTHER_DIGEST if observation == "contradicted" else DIGEST,
            ),
        )
    )
    return AuthorizedHcsObservationsV1Result(
        core=AuthorizedHcsEvidenceV1Result(status="resolved", reason_code=None, evidence=evidence),
        authorized_observation=_message(kind, "authorized_service", DIGEST),
        mirror=mirror,
        mirror_resolution="unavailable" if observation == "unavailable" else "resolved",
    )


def _dataset_payload(registry: str) -> object:
    if registry == "unavailable":
        return None
    return {
        "_type": "core.dataset_registry.event.v1",
        "event": "dataset_version.created",
        "entity_id": f"{DATASET_KEY}@3",
        "ts": "2026-11-05T00:00:00.000Z",
        "hedera_network": NETWORK,
        "payload": {
            "dataset_version_id": "11111111-1111-4111-8111-111111111111",
            "dataset_key": DATASET_KEY,
            "version": 3,
            "dataset_fingerprint": "f" * 128 if registry == "contradiction" else FINGERPRINT,
            "manifest_hash": "d" * 128,
            "schema_hash": "e" * 128,
        },
    }


def _receipt(registry: str) -> IngestV1ReceiptComputed:
    return IngestV1ReceiptComputed(
        hedera_network=None,
        object_key=INGEST_KEY,
        object_kind="file_set",
        program=None,
        version_label=None,
        receipt_id="f" * 128,
        idempotency_key=IDEM,
        fingerprint="0" * 128 if registry == "contradiction" else FINGERPRINT,
        bundle_digest=BUNDLE,
        merkle_root=ROOT,
        item_count=2,
        total_bytes=25,
        receipt_anchor_id=None,
        receipt_anchor_hash=None,
        receipt_leaf_id=None,
        receipt_leaf_hash=None,
        receipt_payload_hash=None,
        receipt_hcs_transaction_id=None,
        receipt_hcs_message_id=None,
        root_anchor_id=None,
        root_anchor_hash=None,
        root_id=None,
        anchored_root_hash=None,
        root_hcs_transaction_id=None,
        root_hcs_message_id=None,
    )


def _config() -> AuthorizedHcsObservationsV1Config:
    return AuthorizedHcsObservationsV1Config(
        core=CoreAuthorizedV1Config(
            base_url="https://core.example.test",
            auth_provider=create_static_bearer_auth_provider_v1("test-api-key"),
        )
    )


def _run_dataset(monkeypatch: pytest.MonkeyPatch, cell: dict[str, str]):
    async def fake_verify(**kwargs):
        del kwargs
        return _dataset_source(cell["source"])

    async def fake_resolve(resolver_config, resolver_input):
        del resolver_config, resolver_input
        return _resolution("dataset", _dataset_payload(cell["registry"]), cell["observation"])

    monkeypatch.setattr(dataset_module, "verify_dataset_v1_with_intent", fake_verify)
    monkeypatch.setattr(dataset_module, "resolve_authorized_hcs_observations_v1", fake_resolve)
    return asyncio.run(
        dataset_module.triangulate_authorized_dataset_v1(
            _config(),
            cast(
                Any,
                {
                    "bundle": {},
                    "files": [],
                    "intent": _intent("dataset", DATASET_KEY),
                    "hcs_reference": {"message_id": "7@0.0.12345"},
                },
            ),
        )
    )


def _run_ingest(monkeypatch: pytest.MonkeyPatch, cell: dict[str, str], override=None):
    async def fake_verify(**kwargs):
        return _ingest_source(cell["source"], "receipt" in kwargs)

    # Ingest's committed receipt is Core's stored anchor payload. The payload-anchor checks have
    # their own decision matrix; here they are a neutral complete result so this matrix stays
    # unchanged.
    payload = None if cell["registry"] == "unavailable" else RAW_RECEIPT
    stub_payload_anchor(monkeypatch, ingest_module, payload)

    async def fake_resolve(resolver_config, resolver_input):
        del resolver_config, resolver_input
        base = _resolution("ingest", payload, cell["observation"])
        return base if override is None else override(base)

    def fake_receipt_verifier(value):
        del value
        return SimpleNamespace(ok=True, mismatches=(), computed=_receipt(cell["registry"]))

    monkeypatch.setattr(ingest_module, "verify_ingest_v1_with_intent", fake_verify)
    monkeypatch.setattr(ingest_module, "resolve_authorized_hcs_observations_v1", fake_resolve)
    monkeypatch.setattr(ingest_module, "verify_ingest_v1_receipt", fake_receipt_verifier)
    return asyncio.run(
        ingest_module.triangulate_authorized_ingest_v1(
            _config(),
            cast(
                Any,
                {
                    "intent": _intent("ingest", INGEST_KEY),
                    "bundle": {},
                    "material": {"kind": "json", "value": {}},
                    "anchor_request": ANCHOR_REQUEST_REF,
                    "hcs_reference": {"message_id": "7@0.0.12345"},
                },
            ),
        )
    )


def _failed_source_checks(report: VerificationReport) -> list[str]:
    return [
        entry.check_id
        for entry in report.findings
        if entry.outcome == "fail" and not entry.check_id.startswith("triangulation.")
    ]


def _expected_source_checks(cell: dict[str, str], prefix: str) -> list[str]:
    if cell["source"] == "mismatch":
        return [f"{prefix}.source_binding"]
    if cell["source"] == "check_failed":
        return [f"{prefix}.bundle_consistency"]
    return []


def test_matrix_covers_every_cell() -> None:
    assert len(CELLS) == 36
    assert len({_label(cell) for cell in CELLS}) == 36


@pytest.mark.parametrize(
    ("kind", "prefix"),
    [
        ("authorized_dataset_triangulation", "dataset"),
        ("authorized_ingest_triangulation", "ingest"),
    ],
)
@pytest.mark.parametrize("cell", CELLS, ids=_label)
def test_source_failure_matrix(
    monkeypatch: pytest.MonkeyPatch, kind: str, prefix: str, cell: dict[str, str]
) -> None:
    run = _run_dataset if prefix == "dataset" else _run_ingest
    out = run(monkeypatch, cell)
    assert out.consistency == cell["consistency"]
    # Source findings are always reported, including alongside a conflict.
    assert _failed_source_checks(out.report) == _expected_source_checks(cell, prefix)
    portable = create_portable_verification_report_v1(
        PortableVerificationReportV1Input(kind=cast(Any, kind), result=out)
    )
    assert portable.context["consistency"] == cell["consistency"]
    validity = validate_portable_verification_report_v1(portable)
    assert (validity.status, validity.reason_code) == ("valid", None)
    assert validity.aggregate_interpretation == PortableAggregateInterpretationV1(
        recorded=cell["consistency"], current=cell["consistency"], legacy_rule_applied=False
    )


def test_compare_reports_source_failure_without_contradiction() -> None:
    out = compare_evidence_triangulation_v1(
        TriangulationV1Input(
            source_report=_dataset_source("mismatch"), observations=(), relationships=()
        )
    )
    assert out.consistency == "source_failed"


def test_failed_triangulation_finding_in_source_report_is_contradiction() -> None:
    source = _dataset_source("pass")
    source = dataclasses.replace(
        source,
        findings=(
            *source.findings,
            _finding(
                "triangulation.authorized_hedera.message_sha3_512", "fail", "FACT_MISMATCH", ()
            ),
        ),
    )
    out = compare_evidence_triangulation_v1(
        TriangulationV1Input(source_report=source, observations=(), relationships=())
    )
    assert out.consistency == "conflict"


def test_builder_rejects_contradiction_labelled_source_failed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    out = _run_dataset(
        monkeypatch,
        {"source": "mismatch", "registry": "contradiction", "observation": "corroborated"},
    )
    with pytest.raises(TypeError, match="Inconsistent authorized Dataset aggregate"):
        create_portable_verification_report_v1(
            PortableVerificationReportV1Input(
                kind="authorized_dataset_triangulation",
                result=dataclasses.replace(out, consistency="source_failed"),
            )
        )


def test_builder_rejects_source_failure_labelled_conflict(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    out = _run_ingest(
        monkeypatch,
        {"source": "mismatch", "registry": "consistent", "observation": "corroborated"},
    )
    with pytest.raises(TypeError, match="Inconsistent authorized Ingest aggregate"):
        create_portable_verification_report_v1(
            PortableVerificationReportV1Input(
                kind="authorized_ingest_triangulation",
                result=dataclasses.replace(out, consistency="conflict"),
            )
        )


def test_source_verifier_error_propagates(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_verify(**kwargs):
        del kwargs
        raise TypeError("Dataset source path is not producer-canonical")

    async def fake_resolve(resolver_config, resolver_input):
        del resolver_config, resolver_input
        return _resolution("dataset", _dataset_payload("consistent"), "corroborated")

    monkeypatch.setattr(dataset_module, "verify_dataset_v1_with_intent", fake_verify)
    monkeypatch.setattr(dataset_module, "resolve_authorized_hcs_observations_v1", fake_resolve)
    with pytest.raises(TypeError, match="producer-canonical"):
        asyncio.run(
            dataset_module.triangulate_authorized_dataset_v1(
                _config(),
                cast(
                    Any,
                    {
                        "bundle": {},
                        "files": [],
                        "intent": _intent("dataset", DATASET_KEY),
                        "hcs_reference": {"message_id": "7@0.0.12345"},
                    },
                ),
            )
        )


def test_unavailable_evidence_alone_is_incomplete_not_source_failed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    out = _run_dataset(
        monkeypatch,
        {"source": "pass", "registry": "unavailable", "observation": "unavailable"},
    )
    assert out.consistency == "incomplete"


def _public_triangulation(fingerprint: str) -> PublicTriangulationV1Result:
    source = _dataset_source("mismatch")
    public_record = VerificationObservation(
        id="dataset.public_record",
        subject=source.intent["subject"],
        source="public_record",
        facts=(_available("dataset.fingerprint", fingerprint),),
    )
    compared = compare_evidence_triangulation_v1(
        TriangulationV1Input(
            source_report=source,
            observations=(public_record,),
            relationships=(
                TriangulationRelationshipPlanV1(
                    id="provided_public_record",
                    left_observation_id="dataset.bundle",
                    right_observation_id="dataset.public_record",
                    comparisons=(
                        TriangulationFactPlanV1(
                            key="dataset_fingerprint",
                            left_key="dataset_fingerprint",
                            right_key="dataset.fingerprint",
                        ),
                    ),
                ),
            ),
        )
    )
    return PublicTriangulationV1Result(
        consistency=compared.consistency,
        relationships=compared.relationships,
        report=compared.report,
        resolution=PublicTriangulationResolutionV1(
            public_record="resolved",
            publication_disclosure="unavailable",
            hedera_mirror="not_requested",
        ),
    )


def _relabel(portable: object, consistency: str) -> dict[str, Any]:
    """Re-sign a relabelled report so only the aggregate rule, not the digest, can reject it."""
    data = json.loads(json.dumps(dataclasses.asdict(cast(Any, portable))))
    data["context"]["consistency"] = consistency
    del data["report_sha3_512"]
    canonical = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    data["report_sha3_512"] = sha3_512_hex(
        b"va:portable-verification-report:v1\x00" + canonical.encode("utf-8")
    )
    return data


def _policy(portable: Any, kind: str) -> VerificationPolicyV1:
    return VerificationPolicyV1(
        schema_version=VERIFICATION_POLICY_SCHEMA_VERSION,
        subject=cast(Any, portable.core["intent"]["subject"]),
        report_kind=cast(Any, kind),
        required_checks=("dataset.bundle_consistency",),
    )


def test_public_source_failed_report_validates_and_denies() -> None:
    result = _public_triangulation(FINGERPRINT)
    assert result.consistency == "source_failed"
    assert [relationship.status for relationship in result.relationships] == ["consistent"]
    portable = create_portable_verification_report_v1(
        PortableVerificationReportV1Input(kind="public_triangulation", result=result)
    )
    validity = validate_portable_verification_report_v1(portable)
    assert validity.status == "valid"
    assert validity.aggregate_interpretation == PortableAggregateInterpretationV1(
        recorded="source_failed", current="source_failed", legacy_rule_applied=False
    )
    decision = assess_portable_verification_policy_v1(
        portable, _policy(portable, "public_triangulation")
    )
    assert decision.decision == "deny"
    assert any(
        requirement.key == "verification.public_evidence" and requirement.outcome == "fail"
        for requirement in decision.requirements
    )


def test_public_contradiction_stays_conflict_with_source_failure() -> None:
    result = _public_triangulation("f" * 128)
    assert result.consistency == "conflict"
    with pytest.raises(TypeError, match="Inconsistent source failure aggregate"):
        create_portable_verification_report_v1(
            PortableVerificationReportV1Input(
                kind="public_triangulation",
                result=dataclasses.replace(result, consistency="source_failed"),
            )
        )
    portable = create_portable_verification_report_v1(
        PortableVerificationReportV1Input(kind="public_triangulation", result=result)
    )
    validity = validate_portable_verification_report_v1(_relabel(portable, "source_failed"))
    assert (validity.status, validity.reason_code) == ("invalid", "PORTABLE_REPORT_INVALID")


def test_rejects_source_failed_without_failed_source_check(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    out = _run_dataset(
        monkeypatch,
        {"source": "pass", "registry": "consistent", "observation": "unavailable"},
    )
    portable = create_portable_verification_report_v1(
        PortableVerificationReportV1Input(kind="authorized_dataset_triangulation", result=out)
    )
    validity = validate_portable_verification_report_v1(_relabel(portable, "source_failed"))
    assert (validity.status, validity.reason_code) == ("invalid", "PORTABLE_REPORT_INVALID")


def test_earlier_conflict_label_accepted_for_dataset_not_ingest(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cell = {"source": "mismatch", "registry": "consistent", "observation": "corroborated"}
    dataset = create_portable_verification_report_v1(
        PortableVerificationReportV1Input(
            kind="authorized_dataset_triangulation", result=_run_dataset(monkeypatch, cell)
        )
    )
    assert validate_portable_verification_report_v1(_relabel(dataset, "conflict")).status == "valid"
    ingest = create_portable_verification_report_v1(
        PortableVerificationReportV1Input(
            kind="authorized_ingest_triangulation", result=_run_ingest(monkeypatch, cell)
        )
    )
    validity = validate_portable_verification_report_v1(_relabel(ingest, "conflict"))
    assert (validity.status, validity.reason_code) == ("invalid", "PORTABLE_REPORT_INVALID")


def test_authorized_source_failed_report_denies_through_authorized_evidence(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    out = _run_dataset(
        monkeypatch,
        {"source": "mismatch", "registry": "consistent", "observation": "corroborated"},
    )
    portable = create_portable_verification_report_v1(
        PortableVerificationReportV1Input(kind="authorized_dataset_triangulation", result=out)
    )
    decision = assess_portable_verification_policy_v1(
        portable, _policy(portable, "authorized_dataset_triangulation")
    )
    assert decision.decision == "deny"
    assert any(
        requirement.key == "verification.authorized_evidence" and requirement.outcome == "fail"
        for requirement in decision.requirements
    )


def _mirror_conflict(base: AuthorizedHcsObservationsV1Result) -> AuthorizedHcsObservationsV1Result:
    return dataclasses.replace(
        base,
        mirror=HederaMessageObservationV1(
            status="conflict", reason_code="MIRROR_MESSAGE_SCOPE_MISMATCH", observation=None
        ),
        mirror_resolution="conflict",
    )


def _core_denied(base: AuthorizedHcsObservationsV1Result) -> AuthorizedHcsObservationsV1Result:
    return dataclasses.replace(
        base,
        core=AuthorizedHcsEvidenceV1Result(
            status="forbidden", reason_code="CORE_FORBIDDEN", evidence=None
        ),
        authorized_observation=None,
        mirror=None,
        mirror_resolution="not_resolved",
    )


def _same(base: AuthorizedHcsObservationsV1Result) -> AuthorizedHcsObservationsV1Result:
    return base


def _invalid_payload() -> object:
    payload = cast(dict[str, Any], _dataset_payload("consistent"))
    return {**payload, "payload": {**payload["payload"], "dataset_fingerprint": "not-a-digest"}}


def _run_dataset_with(monkeypatch: pytest.MonkeyPatch, source: str, override, payload: object):
    async def fake_verify(**kwargs):
        del kwargs
        return _dataset_source(source)

    async def fake_resolve(resolver_config, resolver_input):
        del resolver_config, resolver_input
        return override(_resolution("dataset", payload, "corroborated"))

    monkeypatch.setattr(dataset_module, "verify_dataset_v1_with_intent", fake_verify)
    monkeypatch.setattr(dataset_module, "resolve_authorized_hcs_observations_v1", fake_resolve)
    return asyncio.run(
        dataset_module.triangulate_authorized_dataset_v1(
            _config(),
            cast(
                Any,
                {
                    "bundle": {},
                    "files": [],
                    "intent": _intent("dataset", DATASET_KEY),
                    "hcs_reference": {"message_id": "7@0.0.12345"},
                },
            ),
        )
    )


def _build_and_validate(kind: str, result: object):
    portable = create_portable_verification_report_v1(
        PortableVerificationReportV1Input(kind=cast(Any, kind), result=cast(Any, result))
    )
    validity = validate_portable_verification_report_v1(portable)
    assert (validity.status, validity.reason_code) == ("valid", None)
    return portable


@pytest.mark.parametrize(
    ("source", "override", "invalid_payload", "expected"),
    [
        ("mismatch", _mirror_conflict, False, "conflict"),
        ("pass", _mirror_conflict, False, "conflict"),
        # A malformed registry event is unusable evidence, so the source failure decides.
        ("mismatch", _same, True, "source_failed"),
        ("mismatch", _core_denied, False, "source_failed"),
        ("pass", _core_denied, False, "incomplete"),
    ],
    ids=[
        "mirror-conflict-mismatch",
        "mirror-conflict-pass",
        "invalid-registry-event-mismatch",
        "core-denied-mismatch",
        "core-denied-pass",
    ],
)
def test_resolver_contradiction_and_denial_with_source_failure(
    monkeypatch: pytest.MonkeyPatch, source, override, invalid_payload, expected
) -> None:
    payload = _invalid_payload() if invalid_payload else _dataset_payload("consistent")
    out = _run_dataset_with(monkeypatch, source, override, payload)
    assert out.consistency == expected
    assert _failed_source_checks(out.report) == (
        ["dataset.source_binding"] if source == "mismatch" else []
    )
    _build_and_validate("authorized_dataset_triangulation", out)


def test_failed_ingest_receipt_binding_is_source_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_verify(**kwargs):
        report = _ingest_source("pass", "receipt" in kwargs)
        return dataclasses.replace(
            report,
            findings=tuple(
                _finding(
                    "ingest.receipt_binding",
                    "fail",
                    "RECEIPT_OR_BINDING_MISMATCH",
                    ("ingest.bundle", "ingest.receipt"),
                )
                if entry.check_id == "ingest.receipt_binding"
                else entry
                for entry in report.findings
            ),
        )

    stub_payload_anchor(monkeypatch, ingest_module, RAW_RECEIPT)

    async def fake_resolve(resolver_config, resolver_input):
        del resolver_config, resolver_input
        return _resolution("ingest", RAW_RECEIPT, "corroborated")

    def fake_receipt_verifier(value):
        del value
        return SimpleNamespace(ok=True, mismatches=(), computed=_receipt("consistent"))

    monkeypatch.setattr(ingest_module, "verify_ingest_v1_with_intent", fake_verify)
    monkeypatch.setattr(ingest_module, "resolve_authorized_hcs_observations_v1", fake_resolve)
    monkeypatch.setattr(ingest_module, "verify_ingest_v1_receipt", fake_receipt_verifier)
    out = asyncio.run(
        ingest_module.triangulate_authorized_ingest_v1(
            _config(),
            cast(
                Any,
                {
                    "intent": _intent("ingest", INGEST_KEY),
                    "bundle": {},
                    "material": {"kind": "json", "value": {}},
                    "anchor_request": ANCHOR_REQUEST_REF,
                    "hcs_reference": {"message_id": "7@0.0.12345"},
                },
            ),
        )
    )
    assert out.consistency == "source_failed"
    _build_and_validate("authorized_ingest_triangulation", out)


MISMATCH = {"source": "mismatch", "registry": "consistent", "observation": "corroborated"}


def test_legacy_labels_disclose_the_earlier_rule_applied(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dataset = _build_and_validate(
        "authorized_dataset_triangulation", _run_dataset(monkeypatch, MISMATCH)
    )
    ingest = _build_and_validate(
        "authorized_ingest_triangulation", _run_ingest(monkeypatch, MISMATCH)
    )
    partial = _build_and_validate(
        "authorized_ingest_triangulation",
        _run_ingest(monkeypatch, {**MISMATCH, "observation": "unavailable"}),
    )
    not_established = _build_and_validate(
        "authorized_dataset_triangulation",
        _run_dataset(
            monkeypatch,
            {"source": "not_provided", "registry": "consistent", "observation": "corroborated"},
        ),
    )
    for report, recorded, current in (
        (dataset, "conflict", "source_failed"),
        (dataset, "consistent", "source_failed"),
        (ingest, "consistent", "source_failed"),
        (partial, "incomplete", "source_failed"),
        (not_established, "consistent", "incomplete"),
    ):
        validity = validate_portable_verification_report_v1(_relabel(report, recorded))
        assert validity.status == "valid"
        assert validity.aggregate_interpretation == PortableAggregateInterpretationV1(
            recorded=recorded, current=current, legacy_rule_applied=True
        )
    # The current label is never reported as a legacy interpretation.
    for report, current in (
        (dataset, "source_failed"),
        (ingest, "source_failed"),
        (partial, "source_failed"),
        (not_established, "incomplete"),
    ):
        assert validate_portable_verification_report_v1(
            report
        ).aggregate_interpretation == PortableAggregateInterpretationV1(
            recorded=current, current=current, legacy_rule_applied=False
        )


def test_legacy_consistent_or_incomplete_labels_deny_with_source_failure_codes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dataset = _build_and_validate(
        "authorized_dataset_triangulation", _run_dataset(monkeypatch, MISMATCH)
    )
    partial = _build_and_validate(
        "authorized_ingest_triangulation",
        _run_ingest(monkeypatch, {**MISMATCH, "observation": "unavailable"}),
    )
    for report, recorded, check in (
        (dataset, "consistent", "dataset.bundle_consistency"),
        (partial, "incomplete", "ingest.receipt_binding"),
    ):
        decision = assess_portable_verification_policy_v1(
            _relabel(report, recorded),
            VerificationPolicyV1(
                schema_version=VERIFICATION_POLICY_SCHEMA_VERSION,
                subject=cast(Any, report.core["intent"]["subject"]),
                report_kind=cast(Any, report.kind),
                required_checks=(check,),
            ),
        )
        assert decision.decision == "deny"
        assert {
            "POLICY_AUTHORIZED_EVIDENCE_SOURCE_FAILED",
            "POLICY_SOURCE_VERIFICATION_FAILED",
        } <= set(decision.reason_codes)
        assert not [code for code in decision.reason_codes if "CONFLICT" in code]


def test_cli_output_omits_interpretation_when_absent_like_javascript(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from vera_anchor_verifier.cli.command_v1 import _jsonable

    out = _run_dataset(monkeypatch, MISMATCH)
    plain = create_portable_verification_report_v1(
        PortableVerificationReportV1Input(kind="verification", result=out.report)
    )
    absent = cast(dict[str, Any], _jsonable(validate_portable_verification_report_v1(plain)))
    assert "aggregate_interpretation" not in absent
    assert absent["reason_code"] is None
    present = cast(
        dict[str, Any],
        _jsonable(
            validate_portable_verification_report_v1(
                _build_and_validate("authorized_dataset_triangulation", out)
            )
        ),
    )
    assert present["aggregate_interpretation"] == {
        "recorded": "source_failed",
        "current": "source_failed",
        "legacy_rule_applied": False,
    }


def test_interpretation_absent_without_aggregate_or_for_invalid_report(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    out = _run_dataset(monkeypatch, MISMATCH)
    plain = create_portable_verification_report_v1(
        PortableVerificationReportV1Input(kind="verification", result=out.report)
    )
    validity = validate_portable_verification_report_v1(plain)
    assert validity.status == "valid"
    assert validity.aggregate_interpretation is None
    tampered = json.loads(
        json.dumps(
            dataclasses.asdict(
                cast(Any, _build_and_validate("authorized_dataset_triangulation", out))
            )
        )
    )
    tampered["report_sha3_512"] = "0" * 128
    validity = validate_portable_verification_report_v1(tampered)
    assert validity.status == "invalid"
    assert validity.aggregate_interpretation is None


def test_pre_0_2_2_label_stays_valid_for_dataset_and_ingest(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dataset = _build_and_validate(
        "authorized_dataset_triangulation", _run_dataset(monkeypatch, MISMATCH)
    )
    assert validate_portable_verification_report_v1(_relabel(dataset, "consistent")).status == (
        "valid"
    )
    ingest = _build_and_validate(
        "authorized_ingest_triangulation", _run_ingest(monkeypatch, MISMATCH)
    )
    assert validate_portable_verification_report_v1(_relabel(ingest, "consistent")).status == (
        "valid"
    )
    partial = _build_and_validate(
        "authorized_ingest_triangulation",
        _run_ingest(monkeypatch, {**MISMATCH, "observation": "unavailable"}),
    )
    assert validate_portable_verification_report_v1(_relabel(partial, "incomplete")).status == (
        "valid"
    )
    validity = validate_portable_verification_report_v1(_relabel(partial, "consistent"))
    assert (validity.status, validity.reason_code) == ("invalid", "PORTABLE_REPORT_INVALID")


def test_consistent_label_kept_when_source_check_not_established(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    out = _run_dataset(
        monkeypatch,
        {"source": "not_provided", "registry": "consistent", "observation": "corroborated"},
    )
    portable = _build_and_validate("authorized_dataset_triangulation", out)
    assert validate_portable_verification_report_v1(_relabel(portable, "consistent")).status == (
        "valid"
    )


def test_source_failed_report_and_conflict_labelled_twin_share_source_failure_codes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    current = _build_and_validate(
        "authorized_dataset_triangulation", _run_dataset(monkeypatch, MISMATCH)
    )
    legacy = _relabel(current, "conflict")
    policy = _policy(current, "authorized_dataset_triangulation")
    a = assess_portable_verification_policy_v1(current, policy)
    b = assess_portable_verification_policy_v1(legacy, policy)
    assert a.decision == "deny"
    assert a.requirements == b.requirements
    assert a.reason_codes == b.reason_codes
    assert "POLICY_AUTHORIZED_EVIDENCE_SOURCE_FAILED" in a.reason_codes
    assert "POLICY_SOURCE_VERIFICATION_FAILED" in a.reason_codes
    assert not [code for code in a.reason_codes if "CONFLICT" in code]


INVALID_CELLS: list[dict[str, Any]] = MATRIX["invalid_resolution_cells"]
PUBLIC_SUBJECT = cast(
    VerificationSubject, {"kind": "dataset", "id": DATASET_KEY, "hedera_network": NETWORK}
)


def _public_evidence(cell: Mapping[str, Any]) -> ExplorerPublishedEvidenceV1:
    record = (
        ExplorerPublicRecordV1(
            status=cell["status"],
            reason_code=cell["reason_code"],
            observation=None,
            publication=None,
        )
        if cell["resolution"] == "public_record"
        else ExplorerPublicRecordV1(
            status="resolved",
            reason_code=None,
            observation=VerificationObservation(
                id="dataset.public_record",
                subject=PUBLIC_SUBJECT,
                source="public_record",
                facts=(_available("dataset_fingerprint", FINGERPRINT),),
            ),
            publication=ExplorerPublicationV1(
                hedera_network=NETWORK,
                entity_kind="dataset_version",
                entity_id="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
                transaction_id="0.0.123@1793836800.000000001",
                message_id="7@0.0.12345",
                topic_id="0.0.12345",
                sequence_number=7,
            ),
        )
    )
    disclosure = (
        ExplorerPublicationDisclosureV1(
            status=cell["status"],
            reason_code=cell["reason_code"],
            receipt_observation=None,
            message_binding_observation=None,
        )
        if cell["resolution"] == "publication_disclosure"
        else ExplorerPublicationDisclosureV1(
            status="resolved",
            reason_code=None,
            receipt_observation=VerificationObservation(
                id="dataset.publication_receipt",
                subject=PUBLIC_SUBJECT,
                source="public_record",
                facts=(
                    _available("publication.proof.dataset_key", DATASET_KEY),
                    _available("publication.proof.fingerprint", FINGERPRINT),
                ),
            ),
            message_binding_observation=VerificationObservation(
                id="dataset.core_binding",
                subject=PUBLIC_SUBJECT,
                source="public_record",
                facts=(
                    _available("publication.message_sha3_512", DIGEST),
                    _available("publication.message_bytes", 256),
                ),
            ),
        )
    )
    return ExplorerPublishedEvidenceV1(public_record=record, disclosure=disclosure)


def _run_public_invalid(monkeypatch: pytest.MonkeyPatch, cell: Mapping[str, Any]):
    async def fake_verify(**kwargs):
        del kwargs
        return _dataset_source(cell["source"])

    async def fake_publication(transport, request):
        del transport, request
        return _public_evidence(cell)

    async def fake_mirror(config, publication, subject):
        del config, publication, subject
        if cell["resolution"] == "hedera_mirror":
            return HederaMessageObservationV1(
                status=cell["status"], reason_code=cell["reason_code"], observation=None
            )
        return HederaMessageObservationV1(
            status="resolved",
            reason_code=None,
            observation=_message("dataset", "hedera_mirror", DIGEST),
        )

    monkeypatch.setattr(public_module, "verify_dataset_v1_with_intent", fake_verify)
    monkeypatch.setattr(public_module, "resolve_explorer_dataset_publication_v1", fake_publication)
    monkeypatch.setattr(public_module, "resolve_hedera_publication_v1", fake_mirror)
    return asyncio.run(
        public_module.triangulate_dataset_v1(
            PublicTriangulationV1Config(
                explorer=ExplorerPublicTransportV1(base_url="https://explorer.example.test")
            ),
            bundle={},
            files=[],
            intent={"subject": PUBLIC_SUBJECT, "expected": []},
        )
    )


def _core_failure(cell: Mapping[str, Any]):
    def override(base: AuthorizedHcsObservationsV1Result) -> AuthorizedHcsObservationsV1Result:
        return dataclasses.replace(
            base,
            core=AuthorizedHcsEvidenceV1Result(
                status=cell["status"], reason_code=cell["reason_code"], evidence=None
            ),
            authorized_observation=None,
            mirror=None,
            mirror_resolution="not_resolved",
        )

    return override


def _mirror_failure(cell: Mapping[str, Any]):
    def override(base: AuthorizedHcsObservationsV1Result) -> AuthorizedHcsObservationsV1Result:
        return dataclasses.replace(
            base,
            mirror=HederaMessageObservationV1(
                status=cell["status"], reason_code=cell["reason_code"], observation=None
            ),
            mirror_resolution=cell["status"],
        )

    return override


def _saved_invalid(portable: object, resolution: str, consistency: str) -> dict[str, Any]:
    """A report saved by an earlier release: the resolution recorded as invalid, with the
    given aggregate."""
    data = json.loads(json.dumps(dataclasses.asdict(cast(Any, portable))))
    data["context"]["consistency"] = consistency
    data["context"]["resolution"][resolution] = "invalid"
    del data["report_sha3_512"]
    canonical = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    data["report_sha3_512"] = sha3_512_hex(
        b"va:portable-verification-report:v1\x00" + canonical.encode("utf-8")
    )
    return data


def _run_invalid(monkeypatch: pytest.MonkeyPatch, cell: Mapping[str, Any]):
    if cell["kind"] == "public_triangulation":
        return _run_public_invalid(monkeypatch, cell)
    override = (
        _core_failure(cell) if cell["resolution"] == "authorized_core" else _mirror_failure(cell)
    )
    if cell["kind"] == "authorized_dataset_triangulation":
        return _run_dataset_with(
            monkeypatch, cell["source"], override, _dataset_payload("consistent")
        )
    return _run_ingest(
        monkeypatch,
        {"source": cell["source"], "registry": "consistent", "observation": "corroborated"},
        override,
    )


def _invalid_policy(portable: Any, kind: str) -> VerificationPolicyV1:
    return VerificationPolicyV1(
        schema_version=VERIFICATION_POLICY_SCHEMA_VERSION,
        subject=cast(Any, portable.core["intent"]["subject"]),
        report_kind=cast(Any, kind),
        required_checks=("intent.subject",),
    )


def test_invalid_resolution_cells_cover_every_combination_once() -> None:
    assert len(INVALID_CELLS) == 18
    assert (
        len({f"{c['kind']}/{c['resolution']}/{c['response']}/{c['source']}" for c in INVALID_CELLS})
        == 18
    )


@pytest.mark.parametrize(
    "cell",
    INVALID_CELLS,
    ids=lambda cell: (
        f"{cell['kind']}-{cell['resolution']}-{cell['response']}-source={cell['source']}"
    ),
)
def test_contradicting_evidence_is_conflict_and_malformed_evidence_never_is(
    monkeypatch: pytest.MonkeyPatch, cell: dict[str, Any]
) -> None:
    out = _run_invalid(monkeypatch, cell)
    assert out.consistency == cell["consistency"]
    assert getattr(out.resolution, cell["resolution"]) == cell["status"]
    prefix = "ingest" if cell["kind"] == "authorized_ingest_triangulation" else "dataset"
    assert _failed_source_checks(out.report) == (
        [f"{prefix}.source_binding"] if cell["source"] == "mismatch" else []
    )
    portable = create_portable_verification_report_v1(
        PortableVerificationReportV1Input(kind=cast(Any, cell["kind"]), result=cast(Any, out))
    )
    validity = validate_portable_verification_report_v1(portable)
    assert validity.status == "valid"
    assert validity.aggregate_interpretation == PortableAggregateInterpretationV1(
        recorded=cell["consistency"], current=cell["consistency"], legacy_rule_applied=False
    )
    decision = assess_portable_verification_policy_v1(
        portable, _invalid_policy(portable, cell["kind"])
    )
    assert decision.decision == cell["decision"]
    assert cell["policy_reason_code"] in decision.reason_codes
    assert any(code.endswith("_CONFLICT") for code in decision.reason_codes) == (
        cell["consistency"] == "conflict"
    )
    assert ("POLICY_SOURCE_VERIFICATION_FAILED" in decision.reason_codes) == (
        cell["source"] == "mismatch"
    )
    # The authorized builders accept only the aggregate the current rule derives. (The
    # public builder still accepts a caller-stated conflict, which fails closed.)
    if cell["consistency"] != "conflict" and cell["kind"] != "public_triangulation":
        with pytest.raises(TypeError, match=r"Inconsistent .* aggregate"):
            create_portable_verification_report_v1(
                PortableVerificationReportV1Input(
                    kind=cast(Any, cell["kind"]),
                    result=cast(Any, dataclasses.replace(out, consistency="conflict")),
                )
            )

    # Reports saved with the resolution recorded as invalid stay valid.
    for saved in cell["saved_invalid_reports"]:
        earlier = _saved_invalid(portable, cell["resolution"], saved["consistency"])
        earlier_validity = validate_portable_verification_report_v1(earlier)
        assert earlier_validity.status == "valid"
        assert earlier_validity.aggregate_interpretation == PortableAggregateInterpretationV1(
            recorded=saved["consistency"],
            current=saved["current"],
            legacy_rule_applied=saved["legacy_rule_applied"],
        )
        earlier_decision = assess_portable_verification_policy_v1(
            earlier, _invalid_policy(portable, cell["kind"])
        )
        assert earlier_decision.decision == saved["decision"]
        assert saved["policy_reason_code"] in earlier_decision.reason_codes


RESPONSE_CELLS: list[dict[str, Any]] = MATRIX["mirror_response_cells"]
MIRROR_TOPIC = "0.0.12345"
MIRROR_TX = "0.0.123@1793836800.000000001"
MIRROR_CONSENSUS = "1793836800.000000001"
CONFLICT_CODES = (
    "POLICY_PUBLIC_EVIDENCE_CONFLICT",
    "POLICY_AUTHORIZED_EVIDENCE_CONFLICT",
    "POLICY_VERIFICATION_CONFLICT",
)


def _mirror_config(response: str) -> HederaMirrorV1Config:
    """A configured Mirror whose topic message or transaction response is the named one."""

    def row(**override: object) -> HederaMirrorFetchResponseV1:
        body = {
            "topic_id": MIRROR_TOPIC,
            "sequence_number": 7,
            "consensus_timestamp": MIRROR_CONSENSUS,
            "message": base64.b64encode(b"well-formed message bytes").decode("ascii"),
            **override,
        }
        return HederaMirrorFetchResponseV1(status=200, headers={}, body=json.dumps(body).encode())

    async def fetch(
        url: str, headers: Any, timeout_ms: int, max_response_bytes: int
    ) -> HederaMirrorFetchResponseV1:
        del headers, timeout_ms, max_response_bytes
        path = urlsplit(url).path
        if path.endswith(f"/topics/{MIRROR_TOPIC}/messages/7"):
            if response == "unparseable":
                return HederaMirrorFetchResponseV1(status=200, headers={}, body=b"not json")
            if response == "empty":
                return HederaMirrorFetchResponseV1(status=200, headers={}, body=b"{}")
            if response == "http_error":
                return HederaMirrorFetchResponseV1(status=500, headers={}, body=b"error")
            if response == "schema_invalid":
                return row(message="%%%%")
            if response == "scope_mismatch":
                return row(topic_id="0.0.999")
            return row()
        if path.endswith("/transactions/0.0.123-1793836800-000000001"):
            result = "INVALID_SIGNATURE" if response == "transaction_failed" else "SUCCESS"
            body = {
                "transactions": [
                    {
                        "transaction_id": "0.0.123-1793836800-000000001",
                        "result": result,
                        "consensus_timestamp": MIRROR_CONSENSUS,
                    }
                ]
            }
            return HederaMirrorFetchResponseV1(
                status=200, headers={}, body=json.dumps(body).encode()
            )
        raise AssertionError(f"Unexpected URL: {url}")

    return HederaMirrorV1Config(
        base_urls={"testnet": "https://mirror.example.test/api/v1"}, fetch_impl=fetch
    )


def _run_response(monkeypatch: pytest.MonkeyPatch, cell: dict[str, Any]):
    config = _mirror_config(cell["response"])
    if cell["kind"] == "public_triangulation":

        async def fake_verify(**kwargs):
            del kwargs
            return _dataset_source(cell["source"])

        async def fake_publication(transport, request):
            del transport, request
            return _public_evidence({"resolution": "none"})

        async def real_mirror(_config, publication, subject):
            return await resolve_hedera_publication_v1(config, publication, subject)

        monkeypatch.setattr(public_module, "verify_dataset_v1_with_intent", fake_verify)
        monkeypatch.setattr(
            public_module, "resolve_explorer_dataset_publication_v1", fake_publication
        )
        monkeypatch.setattr(public_module, "resolve_hedera_publication_v1", real_mirror)
        out = asyncio.run(
            public_module.triangulate_dataset_v1(
                PublicTriangulationV1Config(
                    explorer=ExplorerPublicTransportV1(base_url="https://explorer.example.test"),
                    mirror=config,
                ),
                bundle={},
                files=[],
                intent={"subject": PUBLIC_SUBJECT, "expected": []},
            )
        )
        return out, out.resolution.hedera_mirror
    kind = "dataset" if cell["kind"] == "authorized_dataset_triangulation" else "ingest"
    mirror = asyncio.run(
        resolve_hedera_message_v1(
            config,
            HederaMessageLocatorV1(
                hedera_network=NETWORK,
                topic_id=MIRROR_TOPIC,
                sequence_number=7,
                transaction_id=MIRROR_TX,
            ),
            cast(
                VerificationSubject,
                {
                    "kind": kind,
                    "id": DATASET_KEY if kind == "dataset" else INGEST_KEY,
                    "hedera_network": NETWORK,
                },
            ),
        )
    )
    assert (mirror.status, mirror.reason_code) == (
        cell["mirror_status"],
        cell["mirror_reason_code"],
    )

    def override(base: AuthorizedHcsObservationsV1Result) -> AuthorizedHcsObservationsV1Result:
        return dataclasses.replace(base, mirror=mirror, mirror_resolution=mirror.status)

    if kind == "dataset":
        out = _run_dataset_with(
            monkeypatch, cell["source"], override, _dataset_payload("consistent")
        )
    else:
        out = _run_ingest(
            monkeypatch,
            {"source": cell["source"], "registry": "consistent", "observation": "corroborated"},
            override,
        )
    return out, mirror.status


def test_mirror_response_cells_cover_every_combination_once() -> None:
    assert len(RESPONSE_CELLS) == 54
    assert len({f"{c['kind']}/{c['response']}/{c['source']}" for c in RESPONSE_CELLS}) == 54
    for cell in RESPONSE_CELLS:
        assert (cell["consistency"] == "conflict") == cell["contradiction"]


@pytest.mark.parametrize(
    "cell",
    [cell for cell in RESPONSE_CELLS if cell["kind"] != "execution_triangulation"],
    ids=lambda cell: f"{cell['kind']}-{cell['response']}-source={cell['source']}",
)
def test_mirror_response_contradiction_is_conflict_and_malformed_never_is(
    monkeypatch: pytest.MonkeyPatch, cell: dict[str, Any]
) -> None:
    out, mirror_status = _run_response(monkeypatch, cell)
    assert mirror_status == cell["mirror_status"]
    assert out.consistency == cell["consistency"]
    prefix = "ingest" if cell["kind"] == "authorized_ingest_triangulation" else "dataset"
    assert _failed_source_checks(out.report) == (
        [f"{prefix}.source_binding"] if cell["source"] == "mismatch" else []
    )
    portable = create_portable_verification_report_v1(
        PortableVerificationReportV1Input(kind=cast(Any, cell["kind"]), result=cast(Any, out))
    )
    validity = validate_portable_verification_report_v1(portable)
    assert validity.status == "valid"
    assert validity.aggregate_interpretation == PortableAggregateInterpretationV1(
        recorded=cell["consistency"], current=cell["consistency"], legacy_rule_applied=False
    )
    decision = assess_portable_verification_policy_v1(
        portable, _invalid_policy(portable, cell["kind"])
    )
    assert decision.decision != "allow"
    conflicts = [code for code in decision.reason_codes if code in CONFLICT_CODES]
    assert bool(conflicts) == cell["contradiction"]
    # The authorized builders never accept conflict for a malformed response. The
    # public builder still accepts a caller-stated conflict, as earlier releases did.
    if not cell["contradiction"] and cell["kind"] != "public_triangulation":
        with pytest.raises(TypeError, match=r"Inconsistent .* aggregate"):
            create_portable_verification_report_v1(
                PortableVerificationReportV1Input(
                    kind=cast(Any, cell["kind"]),
                    result=cast(Any, dataclasses.replace(out, consistency="conflict")),
                )
            )

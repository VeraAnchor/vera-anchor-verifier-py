import dataclasses
import json
from pathlib import Path
from typing import Any, cast

import pytest

from vera_anchor_verifier import (
    DATASET_RECONSTRUCTION_CONTEXT_VERSION,
    compute_dataset_reconstruction_context_digest_v1,
)
from vera_anchor_verifier.contracts import (
    VerificationFact,
    VerificationFinding,
    VerificationIntent,
    VerificationObservation,
    VerificationReport,
    VerificationSubject,
)
from vera_anchor_verifier.crypto.sha3 import sha3_512_hex
from vera_anchor_verifier.reports.portable_v1 import (
    PortableVerificationReportV1,
    PortableVerificationReportV1Input,
    create_portable_verification_report_v1,
)
from vera_anchor_verifier.reports.validation_v1 import (
    compare_portable_verification_reports_v1,
    validate_portable_verification_report_v1,
)
from vera_anchor_verifier.triangulation.compare_v1 import (
    TriangulationFactResultV1,
    TriangulationRelationshipResultV1,
)
from vera_anchor_verifier.triangulation.public_v1 import (
    PublicTriangulationResolutionV1,
    PublicTriangulationV1Result,
)

VECTORS = json.loads(
    (
        Path(__file__).parents[2]
        / "fixtures"
        / "conformance"
        / "dataset_reconstruction_context_v1.json"
    ).read_text(encoding="utf-8")
)
CASES: list[dict[str, Any]] = VECTORS["cases"]
CONTEXT = next(entry["context"] for entry in CASES if entry["id"] == "full")
FULL_DIGEST = next(entry["context_sha3_512"] for entry in CASES if entry["id"] == "full")


def _dataset(kind: str = "dataset") -> VerificationReport:
    subject = cast(
        VerificationSubject, {"kind": kind, "id": "dataset-1", "hedera_network": "testnet"}
    )
    return VerificationReport(
        intent=cast(VerificationIntent, {"subject": subject, "expected": []}),
        findings=(
            VerificationFinding(
                check_id=f"{kind}.source_binding",
                outcome="pass",
                reason_code=None,
                observation_ids=(f"{kind}.source",),
            ),
        ),
        observations=(
            VerificationObservation(
                id=f"{kind}.source",
                subject=subject,
                source="local_computation",
                facts=(VerificationFact(key="bundle_digest", state="available", value="a" * 128),),
            ),
        ),
    )


def _public_dataset() -> PublicTriangulationV1Result:
    source = _dataset()
    return PublicTriangulationV1Result(
        consistency="consistent",
        relationships=(
            TriangulationRelationshipResultV1(
                id="provided_public_record",
                status="consistent",
                fact_comparisons=(
                    TriangulationFactResultV1(
                        key="bundle_digest", outcome="pass", reason_code=None
                    ),
                ),
            ),
        ),
        report=dataclasses.replace(
            source,
            findings=(
                *source.findings,
                VerificationFinding(
                    check_id="triangulation.provided_public_record.bundle_digest",
                    outcome="pass",
                    reason_code=None,
                    observation_ids=("dataset.source",),
                ),
            ),
        ),
        resolution=PublicTriangulationResolutionV1(
            public_record="resolved", publication_disclosure="resolved", hedera_mirror="resolved"
        ),
    )


def _create(kind: str, result: object, use: object = None) -> PortableVerificationReportV1:
    return create_portable_verification_report_v1(
        PortableVerificationReportV1Input(
            kind=cast(Any, kind), result=cast(Any, result), reconstruction_context=cast(Any, use)
        )
    )


def _resigned(report: PortableVerificationReportV1, context: dict[str, Any]) -> dict[str, Any]:
    data = json.loads(json.dumps(dataclasses.asdict(report)))
    data["context"] = context
    del data["report_sha3_512"]
    canonical = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    data["report_sha3_512"] = sha3_512_hex(
        b"va:portable-verification-report:v1\x00" + canonical.encode("utf-8")
    )
    return data


@pytest.mark.parametrize("entry", CASES, ids=lambda entry: entry["id"])
def test_digest_vector(entry: dict[str, Any]) -> None:
    if entry.get("valid") is False:
        with pytest.raises(TypeError, match="Invalid Dataset reconstruction context"):
            compute_dataset_reconstruction_context_digest_v1(entry["context"])
    else:
        assert compute_dataset_reconstruction_context_digest_v1(entry["context"]) == (
            entry["context_sha3_512"]
        )


def test_null_is_distinct_from_empty_and_list_order_is_significant() -> None:
    digest = {entry["id"]: entry.get("context_sha3_512") for entry in CASES}
    assert digest["keys_reordered"] == digest["full"]
    ids = ("full", "list_order", "not_given", "empty_lists", "flags_flipped")
    assert len({digest[key] for key in ids}) == 5


def test_lone_surrogate_and_python_bool_version_are_rejected() -> None:
    with pytest.raises(TypeError, match="Invalid Dataset reconstruction context"):
        compute_dataset_reconstruction_context_digest_v1({**CONTEXT, "version_label": "v\ud800"})
    with pytest.raises(TypeError, match="Invalid Dataset reconstruction context"):
        compute_dataset_reconstruction_context_digest_v1({**CONTEXT, "context_version": True})
    # A surrogate pair given as two code points is one UTF-16 character, as in JavaScript.
    paired = compute_dataset_reconstruction_context_digest_v1(
        {**CONTEXT, "version_label": "v\ud83d\ude00"}
    )
    assert paired == compute_dataset_reconstruction_context_digest_v1(
        {**CONTEXT, "version_label": "v\U0001f600"}
    )
    assert DATASET_RECONSTRUCTION_CONTEXT_VERSION == 1


def test_block_is_added_only_when_supplied() -> None:
    plain = _create("verification", _dataset())
    assert plain.context == {}
    assert _create("verification", _dataset(), None) == plain


def test_block_records_use_trust_version_and_digest_never_the_rules() -> None:
    for kind, result in (("verification", _dataset()), ("public_triangulation", _public_dataset())):
        report = _create(kind, result, {"stored_context_used": True, "context": CONTEXT})
        assert report.context["reconstruction_context"] == {
            "stored_context_used": True,
            "trust": {"source": "core_stored", "ledger_authenticated": False},
            "context_version": 1,
            "context_sha3_512": FULL_DIGEST,
        }
        assert "data/**" not in json.dumps(dataclasses.asdict(report))
        assert validate_portable_verification_report_v1(report).status == "valid"
        plain = _create(kind, result)
        assert report.report_sha3_512 != plain.report_sha3_512
        assert compare_portable_verification_reports_v1(report, plain).differences == ("context",)


def test_block_records_a_rebuild_without_stored_context() -> None:
    report = _create("verification", _dataset(), {"stored_context_used": False})
    assert report.context["reconstruction_context"] == {
        "stored_context_used": False,
        "trust": None,
        "context_version": None,
        "context_sha3_512": None,
    }
    assert validate_portable_verification_report_v1(report).status == "valid"


def test_block_rejected_for_non_dataset_reports_and_malformed_input() -> None:
    with pytest.raises(TypeError, match="only for Dataset reports"):
        _create("verification", _dataset("ingest"), {"stored_context_used": False})
    for use in (
        {"stored_context_used": True},
        {"stored_context_used": False, "context": CONTEXT},
        {"stored_context_used": True, "context": {**CONTEXT, "context_version": 2}},
    ):
        with pytest.raises(TypeError, match="Invalid Dataset reconstruction context"):
            _create("verification", _dataset(), use)


def test_saved_blocks_are_validated_strictly() -> None:
    report = _create("verification", _dataset(), {"stored_context_used": True, "context": CONTEXT})
    block = cast(dict[str, Any], report.context["reconstruction_context"])
    variants: list[dict[str, Any]] = [
        {**block, "trust": {"source": "core_stored", "ledger_authenticated": True}},
        {**block, "trust": {"source": "ledger", "ledger_authenticated": False}},
        {**block, "context_version": 2},
        {**block, "context_sha3_512": "A" * 128},
        {**block, "stored_context_used": False},
        {**block, "rules": {"include_globs": []}},
        {
            "stored_context_used": False,
            "trust": None,
            "context_version": 1,
            "context_sha3_512": None,
        },
    ]
    assert (
        validate_portable_verification_report_v1(_resigned(report, dict(report.context))).status
        == "valid"
    )
    for variant in variants:
        validity = validate_portable_verification_report_v1(
            _resigned(report, {**report.context, "reconstruction_context": variant})
        )
        assert (validity.status, validity.reason_code) == ("invalid", "PORTABLE_REPORT_INVALID")
    ingest = _create("verification", _dataset("ingest"))
    validity = validate_portable_verification_report_v1(
        _resigned(ingest, {"reconstruction_context": block})
    )
    assert (validity.status, validity.reason_code) == ("invalid", "PORTABLE_REPORT_INVALID")

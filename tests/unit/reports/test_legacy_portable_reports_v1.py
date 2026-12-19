import json
from pathlib import Path
from typing import Any, cast

import pytest

from vera_anchor_verifier.policy.contract_v1 import (
    VERIFICATION_POLICY_SCHEMA_VERSION,
    VerificationPolicyExecutionScopeV1,
    VerificationPolicyV1,
)
from vera_anchor_verifier.policy.evaluate_v1 import assess_portable_verification_policy_v1
from vera_anchor_verifier.reports.validation_v1 import validate_portable_verification_report_v1

LEGACY = json.loads(
    (
        Path(__file__).parents[2] / "fixtures" / "conformance" / "legacy_portable_reports_v1.json"
    ).read_text(encoding="utf-8")
)
PRODUCERS: list[dict[str, Any]] = LEGACY["producers"]
CASES = [
    (f"{entry['producer']} {name}", name, report)
    for entry in PRODUCERS
    for name, report in entry["reports"].items()
]


def test_covers_published_js_and_python_releases() -> None:
    assert [entry["producer"] for entry in PRODUCERS] == [
        "@veraanchor/verifier@0.3.1",
        "@veraanchor/verifier@0.3.2",
        "vera-anchor-verifier@0.2.1",
        "vera-anchor-verifier@0.2.2",
    ]
    for entry in PRODUCERS:
        assert {
            "authorized_dataset_triangulation.pass",
            "authorized_dataset_triangulation.conflict",
            "public_triangulation.source_mismatch",
        } <= set(entry["reports"])
        # Earlier releases could not build an authorized Ingest report for a source failure.
        assert (
            entry["not_buildable"]["authorized_ingest_triangulation.source_mismatch"]
            == "Inconsistent authorized Ingest aggregate"
        )


@pytest.mark.parametrize(("label", "name", "report"), CASES, ids=[case[0] for case in CASES])
def test_saved_report_still_validates_unchanged(label: str, name: str, report: dict) -> None:
    del label
    before = json.dumps(report, sort_keys=True)
    validity = validate_portable_verification_report_v1(report)
    assert (validity.status, validity.reason_code) == ("valid", None)
    assert json.dumps(report, sort_keys=True) == before
    if name.endswith(".source_mismatch"):
        assert report["context"]["consistency"] == "conflict"
    # Only a saved source failure needed an earlier rule; current rules read it as source_failed.
    recorded = report["context"]["consistency"]
    interpretation = validity.aggregate_interpretation
    assert interpretation is not None
    assert (
        interpretation.recorded,
        interpretation.current,
        interpretation.legacy_rule_applied,
    ) == (
        (recorded, "source_failed", True)
        if name.endswith(".source_mismatch")
        else (recorded, recorded, False)
    )


@pytest.mark.parametrize(
    ("label", "name", "report"),
    [case for case in CASES if case[1].endswith(".source_mismatch")],
    ids=[case[0] for case in CASES if case[1].endswith(".source_mismatch")],
)
def test_saved_source_failure_still_fails_policy_closed(
    label: str, name: str, report: dict
) -> None:
    del label, name
    subject = report["core"]["intent"]["subject"]
    decision = assess_portable_verification_policy_v1(
        report,
        VerificationPolicyV1(
            schema_version=VERIFICATION_POLICY_SCHEMA_VERSION,
            subject=cast(Any, subject),
            report_kind=report["kind"],
            required_checks=(f"{subject['kind']}.source_binding",),
        ),
    )
    assert decision.decision == "deny"
    assert any(
        requirement.key == "check.dataset.source_binding" and requirement.outcome == "fail"
        for requirement in decision.requirements
    )


def test_js_and_python_producers_are_byte_identical() -> None:
    js031, js032, py021, py022 = PRODUCERS
    assert py021["reports"] == js031["reports"]
    assert py022["reports"] == js032["reports"]


def test_tampered_saved_aggregate_is_detected() -> None:
    report = json.loads(
        json.dumps(PRODUCERS[1]["reports"]["authorized_dataset_triangulation.source_mismatch"])
    )
    report["context"]["consistency"] = "source_failed"
    validity = validate_portable_verification_report_v1(report)
    assert (validity.status, validity.reason_code) == (
        "invalid",
        "PORTABLE_REPORT_DIGEST_MISMATCH",
    )


LEGACY_EXECUTION = json.loads(
    (
        Path(__file__).parents[2] / "fixtures" / "conformance" / "legacy_execution_reports_v1.json"
    ).read_text(encoding="utf-8")
)
EXECUTION_GROUPS: list[dict[str, Any]] = LEGACY_EXECUTION["groups"]
EXECUTION_EXPECTED: dict[str, dict[str, str]] = LEGACY_EXECUTION["expected"]
EXECUTION_CASES = [
    (f"{', '.join(group['producers'])} {name}", name, report)
    for group in EXECUTION_GROUPS
    for name, report in group["reports"].items()
]


def _execution_cases(predicate: Any) -> Any:
    selected = [case for case in EXECUTION_CASES if predicate(case[1])]
    return pytest.mark.parametrize(
        ("label", "name", "report"), selected, ids=[case[0] for case in selected]
    )


def _execution_policy(report: dict) -> VerificationPolicyV1:
    scope = report["context"]["verification_scope"]
    return VerificationPolicyV1(
        schema_version=VERIFICATION_POLICY_SCHEMA_VERSION,
        subject=cast(Any, report["core"]["intent"]["subject"]),
        report_kind="execution_triangulation",
        required_checks=("intent.subject",),
        execution_scope=VerificationPolicyExecutionScopeV1(
            profile=scope["profile"],
            expected_program=scope["expected_program"],
            requested_result_id=scope["requested_result_id"],
        ),
    )


def test_execution_fixtures_cover_published_releases_and_every_expected_case() -> None:
    assert [producer for group in EXECUTION_GROUPS for producer in group["producers"]] == [
        "@veraanchor/verifier@0.3.1",
        "@veraanchor/verifier@0.3.2",
        "vera-anchor-verifier@0.2.1",
        "vera-anchor-verifier@0.2.2",
    ]
    for group in EXECUTION_GROUPS:
        assert sorted(group["reports"]) == sorted(EXECUTION_EXPECTED)


@_execution_cases(lambda name: True)
def test_saved_execution_report_validates_unchanged_and_discloses_interpretation(
    label: str, name: str, report: dict
) -> None:
    del label
    before = json.dumps(report, sort_keys=True)
    expected = EXECUTION_EXPECTED[name]
    assert report["context"]["triangulation"]["consistency"] == expected["recorded"]
    validity = validate_portable_verification_report_v1(report)
    assert (validity.status, validity.reason_code) == ("valid", None)
    interpretation = validity.aggregate_interpretation
    assert interpretation is not None
    assert (
        interpretation.recorded,
        interpretation.current,
        interpretation.legacy_rule_applied,
    ) == (expected["recorded"], expected["current"], expected["recorded"] != expected["current"])
    assert json.dumps(report, sort_keys=True) == before


@_execution_cases(
    lambda name: name.endswith((".source_mismatch", ".mirror_unavailable_source_mismatch"))
)
def test_saved_execution_source_failure_keeps_earlier_code_and_reports_source_failure(
    label: str, name: str, report: dict
) -> None:
    del label, name
    public = report["context"]["public_execution"]
    assert (public["status"], public["reason_code"]) == (
        "conflict",
        "EXECUTION_SOURCE_OR_COMPARISON_CONFLICT",
    )
    decision = assess_portable_verification_policy_v1(report, _execution_policy(report))
    assert decision.decision == "deny"
    assert "POLICY_PUBLIC_EVIDENCE_SOURCE_FAILED" in decision.reason_codes
    assert "POLICY_SOURCE_VERIFICATION_FAILED" in decision.reason_codes
    assert not [code for code in decision.reason_codes if "CONFLICT" in code]


@_execution_cases(
    lambda name: ".mirror_tx_failed" in name or name.endswith(".mirror_message_scope")
)
def test_saved_execution_mirror_conflict_is_conflict_under_current_rules(
    label: str, name: str, report: dict
) -> None:
    del label, name
    decision = assess_portable_verification_policy_v1(report, _execution_policy(report))
    assert decision.decision == "deny"
    assert "POLICY_PUBLIC_EVIDENCE_CONFLICT" in decision.reason_codes

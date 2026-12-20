"""Portable reports saved by the 0.4.0 releases, shared byte-for-byte with the JavaScript SDK.

Validation preserves the recorded aggregate and derives ``current`` under this release's
rule: well-formed contradicting evidence is conflict; malformed, unusable or unavailable
evidence never is. Policy reads ``current``.
"""

import json
from pathlib import Path
from typing import Any, cast

import pytest

from vera_anchor_verifier.policy.contract_v1 import (
    VERIFICATION_POLICY_SCHEMA_VERSION,
    VerificationPolicyV1,
)
from vera_anchor_verifier.policy.evaluate_v1 import assess_portable_verification_policy_v1
from vera_anchor_verifier.reports.validation_v1 import (
    is_unusable_evidence_failure_v1,
    validate_portable_verification_report_v1,
)

SAVED = json.loads(
    (
        Path(__file__).parents[2]
        / "fixtures"
        / "conformance"
        / "legacy_indeterminate_reports_v1.json"
    ).read_text(encoding="utf-8")
)
REPORTS: dict[str, dict[str, Any]] = SAVED["reports"]
EXPECTED: dict[str, dict[str, Any]] = SAVED["expected"]


def test_covers_both_releases_with_one_expectation_per_report() -> None:
    assert SAVED["producers"] == ["@veraanchor/verifier@0.4.0", "vera-anchor-verifier@0.4.0"]
    assert list(EXPECTED) == list(REPORTS)
    assert len(REPORTS) == 61


@pytest.mark.parametrize("name", list(REPORTS))
def test_saved_report_still_validates_unchanged(name: str) -> None:
    report = REPORTS[name]
    want = EXPECTED[name]
    before = json.dumps(report, sort_keys=True)
    validity = validate_portable_verification_report_v1(report)
    assert (validity.status, validity.reason_code) == ("valid", None)
    assert json.dumps(report, sort_keys=True) == before
    assert report["context"]["consistency"] == want["recorded"]
    interpretation = validity.aggregate_interpretation
    assert interpretation is not None
    assert (
        interpretation.recorded,
        interpretation.current,
        interpretation.legacy_rule_applied,
    ) == (want["recorded"], want["current"], want["legacy_rule_applied"])
    assert want["legacy_rule_applied"] == (want["recorded"] != want["current"])

    decision = assess_portable_verification_policy_v1(
        report,
        VerificationPolicyV1(
            schema_version=VERIFICATION_POLICY_SCHEMA_VERSION,
            subject=cast(Any, report["core"]["intent"]["subject"]),
            report_kind=report["kind"],
            required_checks=tuple(SAVED["policy_required_checks"]),
        ),
    )
    assert decision.decision == want["decision"]
    # Policy reads the current aggregate: a saved failure for unusable evidence is
    # unresolved, not denied.
    assert any(code.endswith("_CONFLICT") for code in decision.reason_codes) == (
        want["current"] == "conflict"
    )


def test_saved_authorized_core_or_public_invalid_stays_conflict() -> None:
    invalid = [
        name
        for name, report in REPORTS.items()
        if any(
            report["context"]["resolution"].get(key) == "invalid"
            for key in ("authorized_core", "public_record", "publication_disclosure")
        )
    ]
    assert len(invalid) >= 9
    assert all(EXPECTED[name]["current"] == "conflict" for name in invalid)


@pytest.mark.parametrize(
    ("check_id", "reason_code", "unusable"),
    [
        (
            "triangulation.authorized_ingest.receipt_profile",
            "AUTHORIZED_INGEST_RECEIPT_INVALID",
            True,
        ),
        ("ingest.payload_anchor.committed_receipt", "INGEST_COMMITTED_RECEIPT_INVALID", True),
        ("ingest.payload_anchor.committed_receipt", "CORE_ANCHOR_REQUEST_LOCATOR_MISMATCH", False),
        (
            "triangulation.authorized_ingest.receipt_profile",
            "AUTHORIZED_INGEST_RECEIPT_UNSUPPORTED",
            False,
        ),
    ],
)
def test_failures_earlier_releases_recorded_for_unusable_evidence(
    check_id: str, reason_code: str, unusable: bool
) -> None:
    assert is_unusable_evidence_failure_v1(check_id, reason_code) is unusable

import asyncio
import dataclasses
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any, cast
from urllib.parse import urlsplit

import pytest

from vera_anchor_verifier.contracts import VerificationFinding
from vera_anchor_verifier.crypto.sha3 import sha3_512_hex
from vera_anchor_verifier.policy.contract_v1 import (
    VERIFICATION_POLICY_SCHEMA_VERSION,
    VerificationPolicyExecutionScopeV1,
    VerificationPolicyV1,
)
from vera_anchor_verifier.policy.evaluate_v1 import (
    assess_portable_verification_policy_v1,
    triangulate_execution_with_policy_v1,
)
from vera_anchor_verifier.profiles.execution.recomputation_v1 import (
    compute_execution_domain_separated_sha3_512,
)
from vera_anchor_verifier.profiles.execution.verification_v1 import (
    ExecutionV1Input,
    verify_execution_v1_with_intent,
)
from vera_anchor_verifier.reports.portable_v1 import (
    PortableVerificationReportV1,
    PortableVerificationReportV1Input,
    create_portable_verification_report_v1,
)
from vera_anchor_verifier.reports.validation_v1 import (
    PortableAggregateInterpretationV1,
    validate_portable_verification_report_v1,
)
from vera_anchor_verifier.resolvers.explorer_transport_v1 import (
    ExplorerFetchResponseV1,
    ExplorerPublicTransportV1,
)
from vera_anchor_verifier.resolvers.hedera_mirror_v1 import (
    HederaMirrorFetchResponseV1,
    HederaMirrorV1Config,
)
from vera_anchor_verifier.triangulation.execution_public_v1 import (
    PublicExecutionTriangulationV1Config,
    PublicExecutionTriangulationV1Result,
    triangulate_public_execution_v1,
)

MATRIX = json.loads(
    (
        Path(__file__).parents[2]
        / "fixtures"
        / "conformance"
        / "source_failure_aggregate_matrix_v1.json"
    ).read_text(encoding="utf-8")
)
CELLS: list[dict[str, Any]] = MATRIX["execution_cells"]
JOB = "11111111-1111-4111-8111-111111111111"
HASH_A, HASH_B = "a" * 128, "b" * 128
TX = "0.0.11@1792033594.000000001"
SUBJECT = {"kind": "execution", "id": JOB, "hedera_network": "testnet"}
SOURCE_FAILURE = {"mirror": "resolved", "source": "mismatch", "comparison": "agrees"}


def _evidence(pipeline_hash: str = HASH_A) -> dict[str, Any]:
    payload = {"result": {"x": 1}, "id": JOB}
    binding = compute_execution_domain_separated_sha3_512(
        "vera-anchor:execution-binding:v1", payload
    )
    accepted_at = "2026-10-15T00:00:00.000Z"
    acceptance = compute_execution_domain_separated_sha3_512(
        "vera-anchor:execution-acceptance:v1",
        {
            "record_type": "vera_anchor.execution_acceptance",
            "acceptance_schema": "ExecutionAcceptanceV1",
            "binding_digest_sha3_512": binding,
            "job_id": JOB,
            "proof_date": "2026-10-15",
            "hedera_network": "testnet",
            "admission_policy": {
                "policy_id": "standard",
                "require_hcs_confirmation_before_execution": True,
            },
            "accepted_at": accepted_at,
        },
    )
    return {
        "available": True,
        "contract_version": "1.0.0",
        "execution": {
            "job_id": JOB,
            "program": "sage",
            "proof_date": "2026-10-15",
            "hedera_network": "testnet",
            "pipeline_hash": pipeline_hash,
        },
        "binding": {
            "schema": "ExecutionBindingV1",
            "canonicalization": "RFC8785-JCS",
            "digest_algorithm": "SHA3-512",
            "domain_separator": "vera-anchor:execution-binding:v1",
            "finalized_at": "2026-10-15T00:00:00Z",
            "digest_payload": payload,
            "digest": binding,
        },
        "acceptance": {
            "schema": "ExecutionAcceptanceV1",
            "canonicalization": "RFC8785-JCS",
            "digest_algorithm": "SHA3-512",
            "domain_separator": "vera-anchor:execution-acceptance:v1",
            "digest": acceptance,
            "binding_digest": binding,
            "accepted_at": accepted_at,
            "admission_policy_id": "standard",
            "requires_hcs_confirmation": True,
            "state": "confirmed",
            "hcs": {
                "transaction_id": "0.0.11@1792033594.1",
                "topic_id": "0.0.22",
                "sequence_number": 3,
                "message_id": "3@0.0.22",
                "data_hash_sha3_512": HASH_B,
                "consensus_timestamp_exact": "1792033600.123456789",
            },
        },
    }


def _encoded(value: object) -> bytes:
    return json.dumps(value, separators=(",", ":")).encode()


def _config(cell: Mapping[str, str]) -> PublicExecutionTriangulationV1Config:
    async def explorer(
        url: str,
        method: str,
        headers: Mapping[str, str],
        body: bytes | None,
        timeout_ms: int,
        max_response_bytes: int,
    ) -> ExplorerFetchResponseV1:
        assert urlsplit(url).path == f"/v1/sage/jobs/{JOB}/standards", url
        public_hash = HASH_B if cell["comparison"] == "pipeline_conflict" else HASH_A
        return ExplorerFetchResponseV1(
            status=200, headers={}, body=_encoded(_evidence(public_hash))
        )

    async def mirror(
        url: str,
        headers: Mapping[str, str],
        timeout_ms: int,
        max_response_bytes: int,
    ) -> HederaMirrorFetchResponseV1:
        path = urlsplit(url).path
        if "/topics/" in path:
            topic = "0.0.999" if cell["mirror"] == "message_conflict" else "0.0.22"
            return HederaMirrorFetchResponseV1(
                status=200,
                headers={},
                body=_encoded(
                    {
                        "topic_id": topic,
                        "sequence_number": 3,
                        "consensus_timestamp": "1792033600.123456789",
                        "message": "YWJj",
                    }
                ),
            )
        assert "/transactions/" in path, url
        result = "INVALID_SIGNATURE" if cell["mirror"] == "transaction_conflict" else "SUCCESS"
        return HederaMirrorFetchResponseV1(
            status=200,
            headers={},
            body=_encoded(
                {
                    "transactions": [
                        {
                            "transaction_id": TX,
                            "result": result,
                            "consensus_timestamp": "1792033600.123456789",
                        }
                    ]
                }
            ),
        )

    return PublicExecutionTriangulationV1Config(
        explorer=ExplorerPublicTransportV1(
            base_url="https://explorer.example.test", fetch_impl=explorer
        ),
        mirror=HederaMirrorV1Config(
            base_urls={"testnet": "https://mirror.example.test/api/v1"}, fetch_impl=mirror
        ),
    )


def _input(source: str) -> ExecutionV1Input:
    program = "other" if source == "mismatch" else "sage"
    return cast(
        ExecutionV1Input,
        {
            "profile": "sage-standards-v1" if program == "sage" else "execution-v1",
            "expected_program": program,
            "evidence": _evidence(),
            "intent": {"subject": SUBJECT, "expected": []},
        },
    )


def _run(cell: Mapping[str, str]) -> PublicExecutionTriangulationV1Result:
    return asyncio.run(triangulate_public_execution_v1(_config(cell), _input(cell["source"])))


def _build(result: PublicExecutionTriangulationV1Result) -> PortableVerificationReportV1:
    return create_portable_verification_report_v1(
        PortableVerificationReportV1Input(
            kind="execution_triangulation",
            result=result,
            source_report=(
                verify_execution_v1_with_intent(_input("not_failed"))
                if result.plan is None
                else None
            ),
        )
    )


def _failed_source_checks(report: PortableVerificationReportV1) -> list[str]:
    return sorted(
        finding["check_id"]
        for finding in cast(list[dict[str, Any]], report.core["findings"])
        if finding["outcome"] == "fail" and not finding["check_id"].startswith("triangulation.")
    )


def _relabel(
    report: PortableVerificationReportV1,
    consistency: str,
    public_execution: Mapping[str, object] | None = None,
) -> dict[str, Any]:
    """Re-sign a report with a different recorded execution aggregate."""
    data = json.loads(json.dumps(dataclasses.asdict(report)))
    data["context"]["triangulation"]["consistency"] = consistency
    data["context"]["public_execution"].update(public_execution or {})
    del data["report_sha3_512"]
    canonical = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    data["report_sha3_512"] = sha3_512_hex(
        b"va:portable-verification-report:v1\x00" + canonical.encode("utf-8")
    )
    return data


def _with_consistency(
    result: PublicExecutionTriangulationV1Result, consistency: str
) -> PublicExecutionTriangulationV1Result:
    assert result.comparison is not None
    return dataclasses.replace(
        result,
        comparison=dataclasses.replace(result.comparison, consistency=cast(Any, consistency)),
    )


def _invalid(value: object) -> None:
    validity = validate_portable_verification_report_v1(value)
    assert (validity.status, validity.reason_code) == ("invalid", "PORTABLE_REPORT_INVALID")


def test_execution_cells_cover_every_axis_combination_once() -> None:
    axes = MATRIX["execution_axes"]
    assert len(CELLS) == 8
    assert len({(c["mirror"], c["source"], c["comparison"]) for c in CELLS}) == 8
    for cell in CELLS:
        assert cell["mirror"] in axes["mirror"]
        assert cell["source"] in axes["source"]
        assert cell["comparison"] in axes["comparison"]


@pytest.mark.parametrize(
    "cell", CELLS, ids=[f"{c['mirror']}-{c['source']}-{c['comparison']}" for c in CELLS]
)
def test_execution_source_failure_precedence_vector(cell: dict[str, Any]) -> None:
    result = _run(cell)
    assert result.status == cell["status"]
    assert result.reason_code == cell["reason_code"]
    assert result.comparison is not None
    assert result.comparison.consistency == cell["consistency"]
    report = _build(result)
    assert report.context["triangulation"]["consistency"] == cell["consistency"]  # type: ignore[index]
    # A source failure is always reported, including alongside a conflict.
    assert _failed_source_checks(report) == (
        MATRIX["execution_source_failed_checks"] if cell["source"] == "mismatch" else []
    )
    validity = validate_portable_verification_report_v1(report)
    assert (validity.status, validity.reason_code) == ("valid", None)
    assert validity.aggregate_interpretation == PortableAggregateInterpretationV1(
        recorded=cell["consistency"], current=cell["consistency"], legacy_rule_applied=False
    )


def test_source_failed_execution_result_builds_and_validates_as_current() -> None:
    report = _build(_run(SOURCE_FAILURE))
    public = cast(Mapping[str, object], report.context["public_execution"])
    assert (public["status"], public["reason_code"]) == (
        "resolved",
        "EXECUTION_SOURCE_VERIFICATION_FAILED",
    )
    assert validate_portable_verification_report_v1(
        report
    ).aggregate_interpretation == PortableAggregateInterpretationV1(
        recorded="source_failed", current="source_failed", legacy_rule_applied=False
    )


def test_earlier_conflict_label_for_execution_source_failure_is_disclosed() -> None:
    report = _build(_run(SOURCE_FAILURE))
    # Releases before 0.4.0 recorded this status and code with the conflict label.
    earlier = _relabel(
        report,
        "conflict",
        {"status": "conflict", "reason_code": "EXECUTION_SOURCE_OR_COMPARISON_CONFLICT"},
    )
    validity = validate_portable_verification_report_v1(earlier)
    assert validity.status == "valid"
    assert validity.aggregate_interpretation == PortableAggregateInterpretationV1(
        recorded="conflict", current="source_failed", legacy_rule_applied=True
    )


def test_source_failed_rejected_alongside_comparison_conflict() -> None:
    result = _run({**SOURCE_FAILURE, "comparison": "pipeline_conflict"})
    with pytest.raises(TypeError, match="Inconsistent source failure aggregate"):
        _build(_with_consistency(result, "source_failed"))
    _invalid(_relabel(_build(result), "source_failed"))


def test_source_failed_rejected_alongside_failed_triangulation_finding() -> None:
    result = _run(SOURCE_FAILURE)
    assert result.comparison is not None
    source = result.comparison.report
    carried = dataclasses.replace(
        source,
        findings=(
            *source.findings,
            VerificationFinding(
                check_id="triangulation.carried",
                outcome="fail",
                reason_code="MISMATCH",
                observation_ids=(),
            ),
        ),
    )
    contradicted = dataclasses.replace(
        result, comparison=dataclasses.replace(result.comparison, report=carried)
    )
    with pytest.raises(TypeError, match="Inconsistent source failure aggregate"):
        _build(contradicted)


def test_source_failed_or_incomplete_rejected_alongside_mirror_conflict() -> None:
    both = _run({**SOURCE_FAILURE, "mirror": "transaction_conflict"})
    assert both.comparison is not None and both.comparison.consistency == "conflict"
    with pytest.raises(TypeError):
        _build(_with_consistency(both, "source_failed"))
    mirror_only = _run(
        {**SOURCE_FAILURE, "mirror": "transaction_conflict", "source": "not_failed"}
    )
    with pytest.raises(TypeError, match="Inconsistent execution triangulation aggregate"):
        _build(_with_consistency(mirror_only, "incomplete"))
    _invalid(_relabel(_build(both), "source_failed"))
    # A report saved before 0.4.0 could record incomplete here; it stays valid and the
    # current rules read it as a conflict.
    validity = validate_portable_verification_report_v1(
        _relabel(_build(mirror_only), "incomplete")
    )
    assert validity.status == "valid"
    assert validity.aggregate_interpretation == PortableAggregateInterpretationV1(
        recorded="incomplete", current="conflict", legacy_rule_applied=True
    )


def test_failed_local_execution_check_is_source_failed_and_still_denies() -> None:
    scoped = _input("mismatch")
    verified = verify_execution_v1_with_intent(scoped)
    policy = VerificationPolicyV1(
        schema_version=VERIFICATION_POLICY_SCHEMA_VERSION,
        subject=cast(Any, SUBJECT),
        report_kind="execution_triangulation",
        required_checks=("intent.subject",),
        execution_scope=VerificationPolicyExecutionScopeV1(
            profile="execution-v1", expected_program="other", requested_result_id=None
        ),
    )
    assert verified.verification_scope.expected_program == "other"
    workflow = asyncio.run(
        triangulate_execution_with_policy_v1(_config(SOURCE_FAILURE), scoped, policy)
    )
    report = workflow.report
    findings = {
        finding["check_id"]: finding["outcome"]
        for finding in cast(list[dict[str, Any]], report.core["findings"])
    }
    assert findings["intent.program"] == "fail"
    assert report.context["triangulation"]["consistency"] == "source_failed"  # type: ignore[index]
    # Mirror and the public record agree, so the public status is not a conflict.
    public = cast(Mapping[str, object], report.context["public_execution"])
    assert (public["status"], public["mirror_status"]) == ("resolved", "resolved")
    assert validate_portable_verification_report_v1(report).status == "valid"
    assert workflow.policy.decision == "deny"
    assert any(
        requirement.key == "verification.public_evidence"
        and requirement.outcome == "fail"
        and requirement.reason_code == "POLICY_PUBLIC_EVIDENCE_SOURCE_FAILED"
        for requirement in workflow.policy.requirements
    )
    assert not [code for code in workflow.policy.reason_codes if "CONFLICT" in code]


RESPONSE_CELLS = [
    cell
    for cell in MATRIX["mirror_response_cells"]
    if cell["kind"] == "execution_triangulation"
]
CONFLICT_CODES = ("POLICY_PUBLIC_EVIDENCE_CONFLICT", "POLICY_VERIFICATION_CONFLICT")


def _scope_policy(report: PortableVerificationReportV1) -> VerificationPolicyV1:
    scope = cast(Mapping[str, Any], report.context["verification_scope"])
    return VerificationPolicyV1(
        schema_version=VERIFICATION_POLICY_SCHEMA_VERSION,
        subject=cast(Any, report.core["intent"]["subject"]),
        report_kind="execution_triangulation",
        required_checks=("intent.subject",),
        execution_scope=VerificationPolicyExecutionScopeV1(
            profile=scope["profile"],
            expected_program=scope["expected_program"],
            requested_result_id=scope["requested_result_id"],
        ),
    )


def _response_config(response: str) -> PublicExecutionTriangulationV1Config:
    """The baseline Mirror and Explorer responses with only the named Mirror response mutated."""
    base = _config({"mirror": "resolved", "comparison": "agrees"})
    assert base.mirror is not None and base.mirror.fetch_impl is not None
    baseline = base.mirror.fetch_impl

    async def mirror(
        url: str,
        headers: Mapping[str, str],
        timeout_ms: int,
        max_response_bytes: int,
    ) -> HederaMirrorFetchResponseV1:
        path = urlsplit(url).path
        if "/topics/" in path:
            if response == "unparseable":
                return HederaMirrorFetchResponseV1(status=200, headers={}, body=b"not json")
            if response == "empty":
                return HederaMirrorFetchResponseV1(status=200, headers={}, body=b"{}")
            if response == "http_error":
                return HederaMirrorFetchResponseV1(status=500, headers={}, body=b"error")
            if response in ("schema_invalid", "scope_mismatch"):
                return HederaMirrorFetchResponseV1(
                    status=200,
                    headers={},
                    body=_encoded(
                        {
                            "topic_id": "0.0.999" if response == "scope_mismatch" else "0.0.22",
                            "sequence_number": 3,
                            "consensus_timestamp": "1792033600.123456789",
                            "message": "%%%%" if response == "schema_invalid" else "YWJj",
                        }
                    ),
                )
        if "/transactions/" in path and response == "transaction_failed":
            return HederaMirrorFetchResponseV1(
                status=200,
                headers={},
                body=_encoded(
                    {
                        "transactions": [
                            {
                                "transaction_id": TX,
                                "result": "INVALID_SIGNATURE",
                                "consensus_timestamp": "1792033600.123456789",
                            }
                        ]
                    }
                ),
            )
        return await baseline(url, headers, timeout_ms, max_response_bytes)

    return dataclasses.replace(base, mirror=dataclasses.replace(base.mirror, fetch_impl=mirror))


def _run_response(response: str, source: str) -> PublicExecutionTriangulationV1Result:
    return asyncio.run(
        triangulate_public_execution_v1(
            _response_config(response),
            _input("not_failed" if source == "pass" else "mismatch"),
        )
    )


def test_mirror_response_cells_cover_every_execution_response_once() -> None:
    assert len(RESPONSE_CELLS) == 12
    assert len({(c["response"], c["source"]) for c in RESPONSE_CELLS}) == 12
    for cell in RESPONSE_CELLS:
        assert (cell["consistency"] == "conflict") == cell["contradiction"]


@pytest.mark.parametrize(
    "cell", RESPONSE_CELLS, ids=lambda cell: f"{cell['response']} source={cell['source']}"
)
def test_mirror_response_contradiction_is_conflict_and_malformed_never_is(
    cell: dict[str, Any],
) -> None:
    result = _run_response(cell["response"], cell["source"])
    assert result.mirror is not None
    assert (result.mirror.status, result.mirror.reason_code) == (
        cell["mirror_status"],
        cell["mirror_reason_code"],
    )
    assert result.comparison is not None
    assert result.comparison.consistency == cell["consistency"]
    # The public status keeps the Mirror status unless Mirror or the comparison conflicts.
    assert result.status == cell["mirror_status"]
    report = _build(result)
    assert _failed_source_checks(report) == (
        MATRIX["execution_source_failed_checks"] if cell["source"] == "mismatch" else []
    )
    validity = validate_portable_verification_report_v1(report)
    assert validity.status == "valid"
    assert validity.aggregate_interpretation == PortableAggregateInterpretationV1(
        recorded=cell["consistency"], current=cell["consistency"], legacy_rule_applied=False
    )
    decision = assess_portable_verification_policy_v1(report, _scope_policy(report))
    assert decision.decision != "allow"
    assert ("POLICY_PUBLIC_EVIDENCE_CONFLICT" in decision.reason_codes) == cell["contradiction"]
    if not cell["contradiction"]:
        assert [code for code in decision.reason_codes if code in CONFLICT_CODES] == []
        # The builder never accepts conflict for a malformed response.
        with pytest.raises(TypeError, match="Inconsistent execution triangulation aggregate"):
            _build(_with_consistency(result, "conflict"))
    assert ("POLICY_SOURCE_VERIFICATION_FAILED" in decision.reason_codes) == (
        cell["source"] == "mismatch"
    )


def test_builder_rejects_caller_stated_conflict_for_pure_source_failure() -> None:
    result = _run(SOURCE_FAILURE)
    assert result.comparison is not None and result.comparison.consistency == "source_failed"
    with pytest.raises(TypeError, match="Inconsistent execution triangulation aggregate"):
        _build(_with_consistency(result, "conflict"))
    # Even with the status and code an earlier release recorded.
    with pytest.raises(TypeError, match="Inconsistent execution triangulation aggregate"):
        _build(
            dataclasses.replace(
                _with_consistency(result, "conflict"),
                status="conflict",
                reason_code="EXECUTION_SOURCE_OR_COMPARISON_CONFLICT",
            )
        )


def test_builder_rejects_aggregates_the_findings_do_not_support() -> None:
    clean = _run({"mirror": "resolved", "source": "not_failed", "comparison": "agrees"})
    assert clean.comparison is not None and clean.comparison.consistency == "incomplete"
    for label in ("conflict", "source_failed"):
        with pytest.raises(TypeError):
            _build(_with_consistency(clean, label))
    conflict = _run(
        {"mirror": "resolved", "source": "not_failed", "comparison": "pipeline_conflict"}
    )
    for label in ("incomplete", "source_failed", "consistent"):
        with pytest.raises(TypeError):
            _build(_with_consistency(conflict, label))


def test_builder_cross_checks_status_and_reason_code() -> None:
    failed = _run(SOURCE_FAILURE)
    with pytest.raises(TypeError, match="Inconsistent execution triangulation status"):
        _build(dataclasses.replace(failed, status="conflict"))
    with pytest.raises(TypeError, match="Inconsistent execution triangulation status"):
        _build(dataclasses.replace(failed, reason_code="EXECUTION_COMPARISON_CONFLICT"))
    invalid = _run_response("schema_invalid", "pass")
    with pytest.raises(TypeError, match="Inconsistent execution triangulation status"):
        _build(dataclasses.replace(invalid, status="conflict"))


def test_unresolved_status_must_equal_acquisition() -> None:
    report = verify_execution_v1_with_intent(_input("not_failed"))
    unresolved = PublicExecutionTriangulationV1Result(
        status="not_found",
        reason_code="EXPLORER_NOT_FOUND",
        public_record_acquisition="not_found",
        hedera_resolution="not_checked",
        plan=None,
        mirror=None,
        comparison=None,
    )

    def build(result: PublicExecutionTriangulationV1Result) -> None:
        create_portable_verification_report_v1(
            PortableVerificationReportV1Input(
                kind="execution_triangulation", result=result, source_report=report
            )
        )

    build(unresolved)
    with pytest.raises(
        TypeError, match="Unresolved execution requires independently computed offline report"
    ):
        build(dataclasses.replace(unresolved, status="resolved"))

"""Ingest payload-anchor decision matrix, shared byte-for-byte with the JavaScript SDK.

Only Core and Mirror HTTP are simulated; triangulation, the payload-anchor checks, local
decryption, the portable report and its validation are real. The harness mirrors the
JavaScript runner so both SDKs evaluate identical scenarios.
"""

import asyncio
import base64
import contextlib
import copy
import hashlib
import json
import sys
from collections.abc import Iterator, Mapping
from dataclasses import asdict, is_dataclass
from pathlib import Path
from typing import Any, cast
from urllib.parse import parse_qs, urlsplit

import pytest

from vera_anchor_verifier.auth import create_static_bearer_auth_provider_v1
from vera_anchor_verifier.crypto import sha3_512_hex
from vera_anchor_verifier.profiles.ingest.ledger_decrypt_v1 import decrypt_ledger_message_v1
from vera_anchor_verifier.profiles.ingest.payload_anchor_v1 import (
    compute_core_payload_commitment_v1,
    compute_envelope_payload_hash_v1,
    parse_merkle_anchor_envelope_v2,
)
from vera_anchor_verifier.profiles.ingest.v1 import verify_ingest_v1_receipt
from vera_anchor_verifier.reports.portable_v1 import (
    PortableVerificationReportV1Input,
    create_portable_verification_report_v1,
)
from vera_anchor_verifier.reports.validation_v1 import validate_portable_verification_report_v1
from vera_anchor_verifier.resolvers.authorized_observation_v1 import (
    AuthorizedHcsObservationsV1Config,
)
from vera_anchor_verifier.resolvers.core_authorized_v1 import (
    CoreAuthorizedFetchResponseV1,
    CoreAuthorizedV1Config,
)
from vera_anchor_verifier.resolvers.hedera_mirror_v1 import (
    HederaMirrorFetchResponseV1,
    HederaMirrorV1Config,
)
from vera_anchor_verifier.triangulation.authorized_ingest_v1 import (
    AuthorizedIngestTriangulationV1Input,
    triangulate_authorized_ingest_v1,
)
from vera_anchor_verifier.triangulation.ingest_payload_anchor_v1 import (
    IngestLedgerDecryptV1Input,
)

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "conformance"
VECTORS = FIXTURES / "ingest-payload-anchor-v1"
MATRIX_PATH = FIXTURES / "ingest_payload_anchor_matrix_v1.json"
MATRIX_SHA256 = "ca6eec60138ce94bf7dc387f365c0dac0c5b28b22c8f46e71be583c02f7af74b"

# The JSON Ingest source the chain's committed receipt was built from.
BUNDLE: dict[str, object] = {
    "bundle_version": "v1",
    "hash_contract": {
        "contract_id": "hf-contract-v1",
        "frame": "hf:frame:v1",
        "canonical_json": "hf:canonical-json:v1",
        "algorithm": "sha3-512",
        "encoding": "hex_lower",
    },
    "identity": {
        "object_key": "conformance.ingest.json.v1",
        "object_kind": "json",
        "version_label": "v1",
        "program": "conformance",
    },
    "rules": {
        "path_normalization": "posix_rel_no_dotdot",
        "follow_symlinks": False,
        "redact_paths": False,
        "normalize_line_endings": False,
        "ordering": "deterministic_sort_v1",
        "merkle_rule": "dup_last_on_odd",
    },
    "items": [
        {
            "item_kind": "json",
            "media_type": "application/json",
            "bytes": 52,
            "sha3_512": (
                "6387ef50e965bdc0654a7718977ce7891f05b9e66088231b74c9e5f2c012eb4b"
                "7e3e942021df06905ed7c4b528357bd4b76016e7f3f7053dbec5fdd01478aeef"
            ),
            "leaf_hash": (
                "bd97e1bb4a1b5908303c409f7d377a6f488504c2f1ea5a621c29c3da84221052"
                "c840ba06894717cb3026b7074db24d25eaaf0b94c6992ee00ecb27a2a8107aad"
            ),
        }
    ],
    "merkle": {
        "leaf_count": 1,
        "root": (
            "bd97e1bb4a1b5908303c409f7d377a6f488504c2f1ea5a621c29c3da84221052"
            "c840ba06894717cb3026b7074db24d25eaaf0b94c6992ee00ecb27a2a8107aad"
        ),
    },
    "summary": {"item_count": 1, "total_bytes": 52},
}
MATERIAL: dict[str, object] = {"alpha": 1, "beta": ["x", 2], "nested": {"enabled": True}}


def _load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


MATRIX: dict[str, Any] = _load(MATRIX_PATH)
CHAIN: dict[str, Any] = _load(VECTORS / "chain.json")
LOCAL_DECRYPT: dict[str, Any] = _load(VECTORS / "local_decrypt.json")


def _encoded(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _json_value(value: object) -> object:
    if is_dataclass(value) and not isinstance(value, type):
        value = asdict(value)
    return json.loads(json.dumps(value))


def _with_receipt_id(receipt: dict[str, Any]) -> dict[str, Any]:
    draft = {**receipt, "receipt_id": "0" * 128}
    return {**draft, "receipt_id": verify_ingest_v1_receipt(draft).computed.receipt_id}


@contextlib.contextmanager
def _without_cryptography() -> Iterator[None]:
    names = ("cryptography.exceptions", "cryptography.hazmat.primitives.ciphers.aead")
    saved = {name: sys.modules.get(name, None) for name in names}
    present = {name: name in sys.modules for name in names}
    try:
        for name in names:
            sys.modules[name] = None  # type: ignore[assignment]
        yield
    finally:
        for name in names:
            if present[name]:
                sys.modules[name] = cast(Any, saved[name])
            else:
                sys.modules.pop(name, None)


def scenario(
    setup: Mapping[str, Any],
) -> tuple[AuthorizedHcsObservationsV1Config, AuthorizedIngestTriangulationV1Input]:
    constants = MATRIX["constants"]
    cases = {entry["id"]: entry for entry in LOCAL_DECRYPT["cases"]}
    row = {**copy.deepcopy(CHAIN["core_anchor_request"]), **setup.get("row", {})}
    committed = setup.get("committed_receipt")
    if committed == "not_object":
        row["payload_json"] = "not-a-receipt"
    if committed == "missing":
        row["payload_json"] = None
    if committed == "resigned_pointer":
        receipt = copy.deepcopy(CHAIN["committed_receipt"])
        pointer = receipt["pointers"]["evidence_pointer"]
        receipt["pointers"] = {
            **receipt["pointers"],
            "evidence_pointer": pointer[:-3] + "-v2" if pointer.endswith("-v1") else pointer,
        }
        row["payload_json"] = _with_receipt_id(receipt)
    if committed == "self_inconsistent":
        row["payload_json"] = {**copy.deepcopy(CHAIN["committed_receipt"]), "receipt_id": "0" * 128}
    if committed == "malformed":
        row["payload_json"] = {"v": "v1", "kind": "ingest_receipt", "mode": "register_and_anchor"}
    if setup.get("core_anchor") == "invalid_response":
        del row["anchor_hash"]

    core_payload: Any = copy.deepcopy(CHAIN["envelope"])
    variant = setup.get("core_payload")
    if variant == "null":
        core_payload = None
    if variant == "version_1":
        core_payload["_schema"]["version"] = 1
    if variant == "unknown_field":
        core_payload["payload"]["extra"] = 1
    if variant == "anchor_hash_altered":
        core_payload["payload"]["anchor_hash"] = "7" * 128

    ledger_case = setup.get("ledger_message")
    ledger_text: str = (
        cases[ledger_case]["message_utf8"]
        if ledger_case and ledger_case != "chain"
        else CHAIN["ledger_message"]["message_utf8"]
    )
    mirror_text = (
        "conflicting-ledger-message" if setup.get("mirror") == "other_bytes" else ledger_text
    )
    ledger_bytes = ledger_text.encode("utf-8")
    tx = {
        "id": "authorized-matrix-tx",
        "message_id": constants["message_id"],
        "transaction_id": constants["transaction_id"],
        "sequence_number": constants["sequence_number"],
        "consensus_timestamp": constants["consensus_timestamp"],
        "status": "confirmed",
        "mirror_verified": False,
        "mirror_verified_at": None,
        **setup.get("core_tx", {}),
    }
    account, rest = constants["transaction_id"].split("@")
    seconds, nanos = rest.split(".")
    tx_path = f"{account}-{seconds}-{nanos}"

    def response(status: int, body: object) -> CoreAuthorizedFetchResponseV1:
        return CoreAuthorizedFetchResponseV1(
            status=status, headers={"content-type": "application/json"}, body=_encoded(body)
        )

    async def core_get(
        url: str, headers: Mapping[str, str], timeout_ms: int, budget: int
    ) -> CoreAuthorizedFetchResponseV1:
        parts = urlsplit(url)
        if (
            parts.netloc != "core.example.test"
            or parts.path != f"/v1/merkle/anchor/requests/{row['id']}"
        ):
            raise AssertionError(f"Unexpected endpoint {url}")
        query = parse_qs(parts.query)
        if query.get("proof_date") != [row["proof_date"]] or query.get("hedera_network") != [
            "testnet"
        ]:
            return response(400, {"error": "bad request"})
        if setup.get("core_anchor") == "forbidden":
            return response(403, {"error": "forbidden"})
        if setup.get("core_anchor") == "rejected":
            return response(422, {"error": "rejected"})
        if setup.get("core_anchor") == "unparseable":
            return CoreAuthorizedFetchResponseV1(
                status=200, headers={"content-type": "application/json"}, body=b"{not json"
            )
        if setup.get("core_anchor") == "other_record":
            return response(
                200,
                {"ok": True, "result": {**row, "id": "00000000-0000-4000-8000-000000000000"}},
            )
        return response(200, {"ok": True, "result": row})

    async def core_post(
        url: str, headers: Mapping[str, str], body: bytes, timeout_ms: int, budget: int
    ) -> CoreAuthorizedFetchResponseV1:
        if url != "https://core.example.test/v1/hcs/verify-decrypt":
            raise AssertionError(f"Unexpected endpoint {url}")
        return response(
            200,
            {
                "ok": True,
                "hedera_network": "testnet",
                "mode": "decrypt_only",
                "verified": None,
                "topic": {
                    "name": "merkle_anchor_events",
                    "topic_id": constants["topic_id"],
                    "key_version": None,
                },
                "encryption": {"topic_key_version": None, "user_key_version": None},
                "tx": tx,
                "hash": {"expected": None, "computed": None, "match": None},
                "message_binding": {
                    "schema_version": "vera.hcs-message-binding.v1",
                    "algorithm": "sha3-512",
                    "message_sha3_512": sha3_512_hex(ledger_bytes),
                    "message_bytes": len(ledger_bytes),
                },
                "payload": core_payload,
            },
        )

    async def mirror(
        url: str, headers: Mapping[str, str], timeout_ms: int, budget: int
    ) -> HederaMirrorFetchResponseV1:
        parts = urlsplit(url)
        topic, sequence = constants["topic_id"], constants["sequence_number"]
        if (
            parts.netloc == "mirror.example.test"
            and parts.path == f"/api/v1/topics/{topic}/messages/{sequence}"
        ):
            if setup.get("mirror") == "unavailable":
                return HederaMirrorFetchResponseV1(status=404, headers={}, body=_encoded({}))
            return HederaMirrorFetchResponseV1(
                status=200,
                headers={"content-type": "application/json"},
                body=_encoded(
                    {
                        "topic_id": topic,
                        "sequence_number": sequence,
                        "consensus_timestamp": constants["consensus_timestamp"],
                        "message": base64.b64encode(mirror_text.encode("utf-8")).decode("ascii"),
                    }
                ),
            )
        if (
            parts.netloc == "mirror.example.test"
            and parts.path == f"/api/v1/transactions/{tx_path}"
        ):
            transaction: dict[str, Any] = {
                "transaction_id": tx_path,
                "result": "SUCCESS",
                "consensus_timestamp": "1766059200.000000009"
                if setup.get("mirror_tx") == "other_consensus"
                else constants["consensus_timestamp"],
            }
            if setup.get("mirror_tx") == "no_consensus":
                del transaction["consensus_timestamp"]
            return HederaMirrorFetchResponseV1(
                status=200,
                headers={"content-type": "application/json"},
                body=_encoded({"transactions": [transaction]}),
            )
        raise AssertionError(f"Unexpected endpoint {url}")

    held = {
        "committed": lambda: copy.deepcopy(CHAIN["committed_receipt"]),
        "returned_matching": lambda: copy.deepcopy(CHAIN["held_receipts"]["returned_matching"]),
        "returned_other_payload_hash": lambda: copy.deepcopy(
            CHAIN["held_receipts"]["returned_other_payload_hash"]
        ),
        "returned_without_references": lambda: copy.deepcopy(
            CHAIN["held_receipts"]["returned_without_references"]
        ),
        "self_inconsistent": lambda: {
            **copy.deepcopy(CHAIN["held_receipts"]["returned_matching"]),
            "receipt_id": "0" * 128,
        },
    }
    input = cast(
        AuthorizedIngestTriangulationV1Input,
        {
            "bundle": copy.deepcopy(BUNDLE),
            "material": {"kind": "json", "value": copy.deepcopy(MATERIAL)},
            "intent": {
                "subject": {
                    "kind": "ingest",
                    "id": BUNDLE["identity"]["object_key"],  # type: ignore[index]
                    "hedera_network": "testnet",
                },
                "expected": [],
            },
            "anchor_request": {
                "id": row["id"],
                "proof_date": CHAIN["core_anchor_request"]["proof_date"],
            },
        },
    )
    if setup.get("held_receipt"):
        input["held_receipt"] = held[setup["held_receipt"]]()
    decrypt = setup.get("ledger_decrypt")
    if decrypt:
        message = (
            cases["anchor_hash_case_0"]["message_utf8"]
            if decrypt["message"] == "other"
            else ledger_text
        )
        input["ledger_decrypt"] = IngestLedgerDecryptV1Input(
            message=message.encode("utf-8"),
            key=bytes([0x5A] * 32)
            if decrypt["key"] == "wrong"
            else bytes.fromhex(CHAIN["ledger_message"]["key_hex"]),
        )
    config = AuthorizedHcsObservationsV1Config(
        core=CoreAuthorizedV1Config(
            base_url="https://core.example.test",
            auth_provider=create_static_bearer_auth_provider_v1("matrix-token"),
            fetch_impl=core_post,
            get_impl=core_get,
        ),
        mirror=HederaMirrorV1Config(
            base_urls={"testnet": "https://mirror.example.test/api/v1"}, fetch_impl=mirror
        ),
    )
    return config, input


def run_cell(cell: Mapping[str, Any]) -> dict[str, Any]:
    config, input = scenario(cell["setup"])
    if cell["setup"].get("crypto") == "unavailable":
        with _without_cryptography():
            result = asyncio.run(triangulate_authorized_ingest_v1(config, input))
    else:
        result = asyncio.run(triangulate_authorized_ingest_v1(config, input))
    findings: dict[str, str] = {}
    for check_id in cell["expect"]["findings"]:
        matches = [entry for entry in result.report.findings if entry.check_id == check_id]
        findings[check_id] = matches[0].outcome if len(matches) == 1 else f"count:{len(matches)}"
    portable = create_portable_verification_report_v1(
        PortableVerificationReportV1Input(kind="authorized_ingest_triangulation", result=result)
    )
    validation = validate_portable_verification_report_v1(_json_value(portable))
    summary = cast(dict[str, Any], _json_value(result.payload_anchor))
    return {
        "consistency": result.consistency,
        "findings": findings,
        "payload_anchor": {key: summary[key] for key in cell["expect"]["payload_anchor"]},
        "claim_boundary": summary["claim_boundary"],
        "report_sha3_512": portable.report_sha3_512,
        "validation": validation.status,
        "aggregate_current": validation.aggregate_interpretation.current
        if validation.aggregate_interpretation is not None
        else None,
    }


def run_vectors() -> dict[str, Any]:
    out: dict[str, Any] = {}

    def commitment(value: object) -> object:
        result = compute_core_payload_commitment_v1(value)
        if result.status == "computed":
            return [result.payload_hash, result.payload_bytes, list(result.excluded_paths)]
        return result.reason_code

    for entry in _load(VECTORS / "canonical_hazards.json")["cases"]:
        out[f"hazard.{entry['id']}"] = commitment(json.loads(entry["input_json_text"]))
    for entry in _load(VECTORS / "payload_hash.json")["cases"]:
        source = entry.get("input")
        if not source or "payload_json" not in source:
            continue
        value = (
            json.loads(source["payload_json_text"])
            if "payload_json_text" in source
            else source["payload_json"]
        )
        out[f"payload.{entry['id']}"] = commitment(value)
    for entry in _load(VECTORS / "anchor_hash.json")["cases"]:
        parsed = parse_merkle_anchor_envelope_v2(entry["expected"]["envelope"])
        out[f"envelope.{entry['id']}"] = (
            compute_envelope_payload_hash_v1(parsed.envelope)
            if parsed.status == "ok" and parsed.envelope is not None
            else parsed.reason_code
        )
    for entry in LOCAL_DECRYPT["cases"]:
        result = decrypt_ledger_message_v1(
            entry["message_utf8"].encode("utf-8"), bytes.fromhex(entry["key_hex"])
        )
        out[f"decrypt.{entry['id']}"] = (
            [result.status, result.plaintext.decode("utf-8", errors="replace")]
            if result.status == "decrypted" and result.plaintext is not None
            else [result.status, result.reason_code]
        )
    return out


def run_all() -> dict[str, Any]:
    return {
        "vectors": run_vectors(),
        "matrix": {cell["id"]: run_cell(cell) for cell in MATRIX["cells"]},
    }


def test_shared_matrix_file_is_pinned() -> None:
    assert hashlib.sha256(MATRIX_PATH.read_bytes()).hexdigest() == MATRIX_SHA256


@pytest.mark.parametrize("cell", MATRIX["cells"], ids=lambda cell: cell["id"])
def test_matrix_cell(cell: Mapping[str, Any]) -> None:
    got = run_cell(cell)
    expect = cell["expect"]
    assert {
        "consistency": got["consistency"],
        "findings": got["findings"],
        "payload_anchor": got["payload_anchor"],
    } == {
        "consistency": expect["consistency"],
        "findings": expect["findings"],
        "payload_anchor": expect["payload_anchor"],
    }
    # Every cell builds a portable report that validates and keeps its aggregate.
    assert (got["validation"], got["aggregate_current"]) == ("valid", expect["consistency"])
    # Independent corroboration is never recorded without a passing local decrypt.
    if got["payload_anchor"].get("ledger_basis") == "local_decrypt":
        assert got["findings"]["ingest.payload_anchor.ledger_decrypt"] == "pass"


def test_baseline_claim_boundary() -> None:
    cell = next(entry for entry in MATRIX["cells"] if entry["id"] == "baseline_core_attested")
    assert run_cell(cell)["claim_boundary"] == {
        "ignored_key_rule": "core-ignore-hash-keys-v1",
        "excluded_paths": MATRIX["baseline_claim_boundary"],
        "excluded_paths_truncated": False,
        "payload_bytes_committed": False,
        "hash_limits": "core-default",
    }

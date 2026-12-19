"""Core-generated payload-anchor vectors (tests/fixtures/conformance/ingest-payload-anchor-v1,
shared byte-for-byte with the JavaScript SDK). Every positive value below was produced by Core.
"""

from __future__ import annotations

import builtins
import copy
import datetime
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from vera_anchor_verifier.profiles.ingest.ledger_decrypt_v1 import (
    decrypt_ledger_message_v1,
    parse_ledger_message_v1,
)
from vera_anchor_verifier.profiles.ingest.payload_anchor_v1 import (
    CORE_IGNORE_HASH_KEYS_V1,
    canonical_envelope_v1,
    compute_core_anchor_hash_v1,
    compute_core_payload_commitment_v1,
    compute_envelope_payload_hash_v1,
    core_canonical_stringify_v1,
    parse_merkle_anchor_envelope_v2,
)

DIR = Path(__file__).resolve().parents[3] / "fixtures" / "conformance" / "ingest-payload-anchor-v1"


def load(name: str) -> dict[str, Any]:
    return json.loads((DIR / name).read_text(encoding="utf-8"))  # type: ignore[no-any-return]


def cases(name: str) -> list[dict[str, Any]]:
    return load(name)["cases"]  # type: ignore[no-any-return]


def ids(name: str) -> list[str]:
    return [entry["id"] for entry in cases(name)]


def test_fixtures_match_provenance() -> None:
    for name, entry in load("provenance.json")["files"].items():
        assert hashlib.sha256((DIR / name).read_bytes()).hexdigest() == entry["sha256"], name


def test_ignored_key_list_is_pinned() -> None:
    assert list(CORE_IGNORE_HASH_KEYS_V1) == load("payload_hash.json")["ignore_hash_keys"]
    assert list(CORE_IGNORE_HASH_KEYS_V1) == load("canonical_hazards.json")["ignore_hash_keys"]


def _cyclic() -> dict[str, Any]:
    row: dict[str, Any] = {"a": 1}
    row["self"] = row
    return row


def _shared() -> dict[str, Any]:
    inner = {"x": 1}
    return {"a": inner, "b": inner}


NON_JSON: dict[str, tuple[str, Any]] = {
    "neg_zero_js": ("equal", lambda: {"z": -0.0}),
    "top_level_string": ("equal", lambda: "abc"),
    "undefined_in_object": ("throws", lambda: {"a": object(), "b": 1}),
    "undefined_in_array": ("throws", lambda: [1, object(), 2]),
    "undefined_top": ("throws", lambda: object()),
    "bigint": ("throws", lambda: {"n": (10,)}),
    "buffer": ("throws", lambda: {"b": b"hi"}),
    "function": ("throws", lambda: {"f": len}),
    "symbol": ("throws", lambda: {"s": {1, 2}}),
    "circular": ("throws", _cyclic),
    "shared_reference_not_circular": ("throws", _shared),
    "date_object": ("throws", lambda: {"d": datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC)}),
    "non_finite": ("throws", lambda: {"a": float("nan")}),
}


@pytest.mark.parametrize(
    "entry", cases("canonical_stringify.json"), ids=ids("canonical_stringify.json")
)
def test_core_canonical_json(entry: dict[str, Any]) -> None:
    if "input_json_text" in entry:
        assert (
            core_canonical_stringify_v1(json.loads(entry["input_json_text"])) == entry["canonical"]
        )
        return
    assert entry["id"] in NON_JSON, f"unclassified case {entry['id']}"
    rule, build = NON_JSON[entry["id"]]
    if rule == "equal":
        assert core_canonical_stringify_v1(build()) == entry["canonical"]
    else:
        with pytest.raises(TypeError):
            core_canonical_stringify_v1(build())


@pytest.mark.parametrize("entry", cases("payload_hash.json"), ids=ids("payload_hash.json"))
def test_core_payload_and_anchor_hash(entry: dict[str, Any]) -> None:
    source = entry["input"]
    if "payload_json_text" in source:
        value = json.loads(source["payload_json_text"])
    elif "payload_json" in source:
        value = source["payload_json"]
    else:
        value = source["payload"]
    result = compute_core_payload_commitment_v1(value)
    if not entry["reachable_via_http"]:
        assert not (
            result.status == "computed" and result.payload_hash == entry["expected"]["payload_hash"]
        )
        return
    if not isinstance(value, dict) or "payload" in value:
        assert result.status == "not_computable"
        return
    assert result.status == "computed"
    assert result.payload_hash == entry["expected"]["payload_hash"]
    assert result.payload_bytes == entry["expected"]["payload_bytes"]
    basis = {
        k: entry["anchor_hash_basis"][k]
        for k in ("hedera_network", "proof_date", "domain", "payload_type", "payload_hash")
    }
    assert compute_core_anchor_hash_v1(**basis) == entry["expected"]["anchor_hash"]


def _case(name: str, case_id: str) -> dict[str, Any]:
    return next(entry for entry in cases(name) if entry["id"] == case_id)


def test_excluded_paths_minimal_receipt() -> None:
    result = compute_core_payload_commitment_v1(
        _case("payload_hash.json", "receipt_minimal")["input"]["payload_json"]
    )
    assert result.excluded_paths == ("$.evidence.idempotency_key",)


def test_excluded_paths_at_every_depth() -> None:
    entry = _case("payload_hash.json", "receipt_metadata_ignored_keys")
    result = compute_core_payload_commitment_v1(entry["input"]["payload_json"])
    assert result.excluded_paths == (
        "$.evidence.idempotency_key",
        "$.metadata.host",
        "$.metadata.id",
        "$.metadata.list[0].id",
        "$.metadata.list[1]._ts",
        "$.metadata.memo",
        "$.metadata.nested.created_at",
        "$.metadata.nested.deeper.message_id",
        "$.metadata.nested.deeper.sequence_number",
        "$.metadata.nested.idempotency_key",
        "$.metadata.status",
        "$.metadata.timestamp",
    )


@pytest.mark.parametrize(
    "entry", cases("canonical_hazards.json"), ids=ids("canonical_hazards.json")
)
def test_cross_language_hazards(entry: dict[str, Any]) -> None:
    value = json.loads(entry["input_json_text"])
    result = compute_core_payload_commitment_v1(value)
    if entry["sdk_expect"] == "not_computable":
        assert result.status == "not_computable"
        return
    assert core_canonical_stringify_v1(value) == entry["canonical"]
    core = entry["core"]
    assert result.status == "computed"
    assert result.payload_hash == core["payload_hash"]
    assert result.payload_bytes == core["payload_bytes"]
    assert (
        compute_core_anchor_hash_v1(
            hedera_network=core["hedera_network"],
            proof_date=core["proof_date"],
            domain=core["domain_effective"],
            payload_type=core["payload_type"],
            payload_hash=core["payload_hash"],
        )
        == core["anchor_hash"]
    )


@pytest.mark.parametrize("entry", cases("anchor_hash.json"), ids=ids("anchor_hash.json"))
def test_envelope_v2(entry: dict[str, Any]) -> None:
    expected = entry["expected"]
    parsed = parse_merkle_anchor_envelope_v2(expected["envelope"])
    assert parsed.status == "ok" and parsed.envelope is not None
    assert (
        compute_envelope_payload_hash_v1(parsed.envelope) == expected["envelope_payload_hash_field"]
    )
    row = entry["anchor_request_row"]
    assert (
        compute_core_anchor_hash_v1(
            hedera_network=row["hedera_network"],
            proof_date=row["proof_date"],
            domain=row["domain"],
            payload_type=row["payload_type"],
            payload_hash=row["payload_hash"],
        )
        == expected["anchor_hash"]
    )
    reparsed = parse_merkle_anchor_envelope_v2(json.loads(expected["hcs_plaintext_utf8"]))
    assert reparsed.envelope is not None
    assert canonical_envelope_v1(reparsed.envelope) == canonical_envelope_v1(parsed.envelope)


@pytest.mark.parametrize(
    "case_id",
    ["envelope_version_1", "envelope_version_3", "envelope_wrong_name", "envelope_unknown_field"],
)
def test_envelope_unsupported(case_id: str) -> None:
    entry = _case("negative.json", case_id)
    assert (
        parse_merkle_anchor_envelope_v2(json.loads(entry["envelope_plaintext_utf8"])).status
        == "unsupported_envelope"
    )


def test_envelope_tampered_payload_hash() -> None:
    entry = _case("negative.json", "envelope_payload_tampered_payload_hash")
    parsed = parse_merkle_anchor_envelope_v2(json.loads(entry["envelope_plaintext_utf8"]))
    assert parsed.status == "ok" and parsed.envelope is not None
    p = parsed.envelope["payload"]
    recomputed = compute_core_anchor_hash_v1(
        hedera_network=p["hedera_network"],
        proof_date=p["proof_date"][:10],
        domain=p["domain"],
        payload_type=p["payload_type"],
        payload_hash=p["payload_hash"],
    )
    assert recomputed == entry["recomputed_anchor_hash_from_envelope"]
    assert recomputed != p["anchor_hash"]


@pytest.mark.parametrize(
    "entry",
    [c for c in cases("negative.json") if c["id"].startswith("envelope_truncated_")],
    ids=[c["id"] for c in cases("negative.json") if c["id"].startswith("envelope_truncated_")],
)
def test_envelope_truncated_is_not_json(entry: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        json.loads(entry["envelope_plaintext_utf8"])


def _json_or_none(text: str) -> Any:
    try:
        return json.loads(text)
    except ValueError:
        return None


@pytest.mark.parametrize("entry", cases("local_decrypt.json"), ids=ids("local_decrypt.json"))
def test_local_decrypt(entry: dict[str, Any]) -> None:
    result = decrypt_ledger_message_v1(
        entry["message_utf8"].encode("utf-8"), bytes.fromhex(entry["key_hex"])
    )
    expect = entry["expect"]
    if expect in ("invalid_encoding", "decrypt_failed"):
        assert result.status == expect
        return
    assert result.status == "decrypted" and result.plaintext is not None
    try:
        text = result.plaintext.decode("utf-8")
    except UnicodeDecodeError:
        text = ""
    if expect == "decrypt_ok":
        assert (
            core_canonical_stringify_v1(json.loads(text))
            == entry["core_decrypt_plaintext_canonical"]
        )
        assert parse_merkle_anchor_envelope_v2(json.loads(text)).status == "ok"
    elif expect == "unsupported_envelope":
        assert parse_merkle_anchor_envelope_v2(_json_or_none(text)).status == "unsupported_envelope"
    else:
        assert expect == "conflict"
        assert parse_merkle_anchor_envelope_v2(json.loads(text)).status == "ok"


def test_local_decrypt_rejects_short_key() -> None:
    entry = cases("local_decrypt.json")[0]
    assert (
        decrypt_ledger_message_v1(entry["message_utf8"].encode("utf-8"), bytes(16)).status
        == "invalid_key"
    )


def test_local_decrypt_requires_canonical_base64() -> None:
    message = json.loads(cases("local_decrypt.json")[0]["message_utf8"])
    altered = json.dumps({**message, "ciphertext": message["ciphertext"] + "\n"}).encode("utf-8")
    assert parse_ledger_message_v1(altered).status == "invalid_encoding"


def test_local_decrypt_without_cryptography_is_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    real_import = builtins.__import__

    def blocked(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "cryptography" or name.startswith("cryptography."):
            raise ImportError(name)
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", blocked)
    entry = cases("local_decrypt.json")[0]
    result = decrypt_ledger_message_v1(
        entry["message_utf8"].encode("utf-8"), bytes.fromhex(entry["key_hex"])
    )
    assert result.status == "unavailable"
    assert result.reason_code == "LEDGER_DECRYPT_UNAVAILABLE"
    assert result.plaintext is None


# String fields follow ECMAScript rules in both SDKs: ASCII digits, UTF-16 length,
# String.prototype.trim.
def _ts_digits(e: dict[str, Any]) -> None:
    e["_ts"] = "\u0662" + e["_ts"][1:]


def _status(value: str) -> Any:
    return lambda e: e["payload"].__setitem__("status", value)


@pytest.mark.parametrize(
    ("edit", "expected"),
    [
        (_ts_digits, "unsupported_envelope"),
        (_status("\ufeffpublishing"), "unsupported_envelope"),
        (_status("\x1cpublishing"), "ok"),
        (lambda e: e["payload"].__setitem__("anchor_kind", "custom\x85"), "ok"),
        (lambda e: e["payload"].__setitem__("domain", "\U0001f600" * 200), "unsupported_envelope"),
    ],
    ids=["non_ascii_digits", "leading_feff", "leading_1c", "trailing_85", "astral_200"],
)
def test_envelope_string_rules(edit: Any, expected: str) -> None:
    envelope = copy.deepcopy(load("chain.json")["envelope"])
    edit(envelope)
    assert parse_merkle_anchor_envelope_v2(envelope).status == expected

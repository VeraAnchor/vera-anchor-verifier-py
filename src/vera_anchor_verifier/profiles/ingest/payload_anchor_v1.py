"""Core payload-anchor primitives for Ingest receipts.

Reproduces Core's anchor commitments over JSON values only, byte-for-byte with the
JavaScript SDK:

- canonical JSON: object keys sorted by UTF-16 code units, ECMAScript Number::toString
  rendering (Python ints are converted to IEEE-754 doubles first), JSON.stringify escaping;
- payload_hash = SHA3-512(canonical(strip(receipt))), strip removing
  CORE_IGNORE_HASH_KEYS_V1 recursively;
- anchor_hash = SHA3-512(canonical({kind, hedera_network, proof_date, domain, payload_type,
  payload_hash}));
- the anchor event envelope (schema core:merkleAnchorEventEnvelope, version 2 only).

Claim boundary: Core's default hashing limits are assumed (256 KiB input, strip depth 20,
20000 keys, 5000 array elements). Input beyond them is reported as not computable, never
hashed with truncation. Keys removed by the ignored-key rule and payload_bytes are not
covered by payload_hash.
"""

from __future__ import annotations

import math
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Final, Literal

from ...crypto import sha3_512_hex
from .v1 import _js_length, _trim

CORE_IGNORE_HASH_KEYS_V1: Final[tuple[str, ...]] = (
    "data_hash",
    "created_at",
    "updated_at",
    "deleted_at",
    "status",
    "timestamp",
    "captured_at",
    "host",
    "hts_transaction_id",
    "hcs_transaction_id",
    "hcs_topic_id",
    "verified_on_mirror",
    "mirror_verified_at",
    "payer_account_id",
    "valid_start_timestamp",
    "consensus_timestamp",
    "sequence_number",
    "message_id",
    "id",
    "batch_group_id",
    "idempotency_key",
    "memo",
    "_ts",
    "traceId",
    "requestId",
    "_entity_id",
    "matrix_path",
    "output_directory",
    "_input_object",
)


@dataclass(frozen=True, slots=True)
class CoreHashLimitsV1:
    max_input_bytes: int = 256 * 1024
    max_strip_depth: int = 20
    max_strip_keys: int = 20_000
    max_strip_array_length: int = 5_000


CORE_HASH_LIMITS_V1: Final = CoreHashLimitsV1()

MERKLE_ANCHOR_ENVELOPE_SCHEMA: Final = "core:merkleAnchorEventEnvelope"
MERKLE_ANCHOR_ENVELOPE_VERSION: Final = 2

_IGNORED: Final = frozenset(CORE_IGNORE_HASH_KEYS_V1)
_HASH: Final = re.compile(r"[0-9a-f]{128}")
_UUID: Final = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_YMD: Final = re.compile(r"\d{4}-\d{2}-\d{2}", re.ASCII)
_ISO_MS: Final = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z", re.ASCII)
_PATH_KEY: Final = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_MAX_NESTING: Final = 256
_SHORT_ESCAPES: Final = {
    '"': '\\"',
    "\\": "\\\\",
    "\b": "\\b",
    "\f": "\\f",
    "\n": "\\n",
    "\r": "\\r",
    "\t": "\\t",
}


def _utf16_units(text: str) -> bytes:
    return text.encode("utf-16-be", "surrogatepass")


def _normalize(text: str) -> str:
    """Combine surrogate-pair code points into one code point, as UTF-16 strings behave."""
    return _utf16_units(text).decode("utf-16-be", "surrogatepass")


def _json_string(text: str) -> str:
    """JSON.stringify for a string (well-formed variant: lone surrogates escaped)."""
    out = ['"']
    for ch in _normalize(text):
        short = _SHORT_ESCAPES.get(ch)
        if short is not None:
            out.append(short)
            continue
        cp = ord(ch)
        if cp < 0x20 or 0xD800 <= cp <= 0xDFFF:
            out.append(f"\\u{cp:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _js_number(value: int | float) -> str:
    """ECMAScript Number::toString(10) for a finite double."""
    try:
        number = float(value)
    except OverflowError as error:
        raise TypeError("Canonical JSON requires finite numbers") from error
    if not math.isfinite(number):
        raise TypeError("Canonical JSON requires finite numbers")
    if number == 0:
        return "0"
    sign = "-" if number < 0 else ""
    # repr() yields the shortest round-trip digits, as Number::toString requires.
    mantissa, _, exponent_text = repr(abs(number)).partition("e")
    whole, _, fraction = mantissa.partition(".")
    raw = whole + fraction
    stripped = raw.lstrip("0")
    point = len(whole) + (int(exponent_text) if exponent_text else 0) - (len(raw) - len(stripped))
    digits = stripped.rstrip("0")
    k = len(digits)
    n = point
    if k <= n <= 21:
        body = digits + "0" * (n - k)
    elif 0 < n <= 21:
        body = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        body = "0." + "0" * (-n) + digits
    else:
        e = n - 1
        exp = f"e{'+' if e > 0 else '-'}{abs(e)}"
        body = (digits if k == 1 else digits[0] + "." + digits[1:]) + exp
    return sign + body


def _sorted_keys(value: Mapping[str, Any]) -> list[str]:
    for key in value:
        if not isinstance(key, str):
            raise TypeError("Canonical JSON object keys must be strings")
    return sorted(value.keys(), key=_utf16_units)


def core_canonical_stringify_v1(value: object) -> str:
    """Core canonical JSON over JSON values only; TypeError for anything else."""
    active: set[int] = set()

    def walk(x: object, depth: int) -> str:
        if depth > _MAX_NESTING:
            raise TypeError("Canonical JSON nesting limit exceeded")
        if x is None:
            return "null"
        if x is True:
            return "true"
        if x is False:
            return "false"
        if isinstance(x, str):
            return _json_string(x)
        if isinstance(x, (int, float)):
            return _js_number(x)
        if isinstance(x, (list, dict)):
            if id(x) in active:
                raise TypeError("Canonical JSON rejects repeated references")
            active.add(id(x))
            if isinstance(x, list):
                return "[" + ",".join(walk(item, depth + 1) for item in x) + "]"
            return (
                "{"
                + ",".join(
                    f"{_json_string(key)}:{walk(x[key], depth + 1)}" for key in _sorted_keys(x)
                )
                + "}"
            )
        raise TypeError("Canonical JSON accepts JSON values only")

    return walk(value, 0)


def _child_path(parent: str, key: str) -> str:
    return f"{parent}.{key}" if _PATH_KEY.fullmatch(key) else f"{parent}[{_json_string(key)}]"


class _LimitExceeded(Exception):
    pass


def _strip_with_paths(value: object, paths: list[str]) -> object:
    keys = 0

    def walk(x: object, depth: int, where: str) -> object:
        nonlocal keys
        if x is None:
            return x
        if depth > CORE_HASH_LIMITS_V1.max_strip_depth:
            raise _LimitExceeded("depth")
        if isinstance(x, list):
            if len(x) > CORE_HASH_LIMITS_V1.max_strip_array_length:
                raise _LimitExceeded("array")
            return [walk(item, depth + 1, f"{where}[{i}]") for i, item in enumerate(x)]
        if isinstance(x, dict):
            out: dict[str, object] = {}
            for key in _sorted_keys(x):
                keys += 1
                if keys > CORE_HASH_LIMITS_V1.max_strip_keys:
                    raise _LimitExceeded("keys")
                if key in _IGNORED:
                    paths.append(_child_path(where, key))
                    continue
                # Core strips into a plain object literal, where "__proto__" cannot be an own key.
                if key == "__proto__":
                    raise _LimitExceeded("key")
                out[key] = walk(x[key], depth + 1, _child_path(where, key))
            return out
        return x

    return walk(value, 0, "$")


def _sha3_text(text: str) -> str:
    return sha3_512_hex(text.encode("utf-8"))


@dataclass(frozen=True, slots=True)
class CorePayloadCommitmentV1:
    status: Literal["computed", "not_computable"]
    reason_code: str | None
    payload_hash: str | None = None
    payload_bytes: int | None = None
    #: JSON paths of keys excluded by the ignored-key rule, in canonical order.
    excluded_paths: tuple[str, ...] = ()


def _not_computable(reason_code: str) -> CorePayloadCommitmentV1:
    return CorePayloadCommitmentV1(status="not_computable", reason_code=reason_code)


def compute_core_payload_commitment_v1(receipt: object) -> CorePayloadCommitmentV1:
    """Recompute Core's payload_hash and payload_bytes for an Ingest receipt.

    The receipt must be a JSON object without a top-level ``payload`` key (Core would
    commit only that subtree).
    """
    if not isinstance(receipt, dict):
        return _not_computable("INGEST_PAYLOAD_NOT_JSON_OBJECT")
    if "payload" in receipt:
        return _not_computable("INGEST_PAYLOAD_TOP_LEVEL_PAYLOAD_KEY")
    try:
        canonical = core_canonical_stringify_v1(receipt)
    except TypeError:
        return _not_computable("INGEST_PAYLOAD_NOT_JSON")
    payload_bytes = len(canonical.encode("utf-8"))
    if payload_bytes > CORE_HASH_LIMITS_V1.max_input_bytes:
        return _not_computable("INGEST_PAYLOAD_HASH_LIMIT_EXCEEDED")
    paths: list[str] = []
    try:
        stripped = _strip_with_paths(receipt, paths)
    except _LimitExceeded as error:
        return _not_computable(
            "INGEST_PAYLOAD_UNSUPPORTED_KEY"
            if str(error) == "key"
            else "INGEST_PAYLOAD_HASH_LIMIT_EXCEEDED"
        )
    return CorePayloadCommitmentV1(
        status="computed",
        reason_code=None,
        payload_hash=_sha3_text(core_canonical_stringify_v1(stripped)),
        payload_bytes=payload_bytes,
        excluded_paths=tuple(paths),
    )


def compute_core_anchor_hash_v1(
    *, hedera_network: str, proof_date: str, domain: str, payload_type: str, payload_hash: str
) -> str:
    """Core's anchor_hash for a payload anchor. The basis contains no ignored key."""
    if (
        hedera_network not in ("mainnet", "testnet")
        or not isinstance(proof_date, str)
        or not _YMD.fullmatch(proof_date)
        or not isinstance(domain, str)
        or not isinstance(payload_type, str)
        or not isinstance(payload_hash, str)
        or not _HASH.fullmatch(payload_hash)
    ):
        raise TypeError("Invalid anchor hash basis")
    return _sha3_text(
        core_canonical_stringify_v1(
            {
                "kind": "merkle_payload_anchor",
                "hedera_network": hedera_network,
                "proof_date": proof_date,
                "domain": domain,
                "payload_type": payload_type,
                "payload_hash": payload_hash,
            }
        )
    )


@dataclass(frozen=True, slots=True)
class MerkleAnchorEnvelopeV2Parse:
    status: Literal["ok", "unsupported_envelope"]
    reason_code: str | None
    #: The parsed envelope (JSON mapping) when status is "ok".
    envelope: Mapping[str, Any] | None


_ENVELOPE_KEYS: Final = frozenset({"_schema", "_type", "_entity_id", "_ts", "payload"})
_PAYLOAD_KEYS: Final = frozenset(
    {
        "event",
        "anchor_kind",
        "proof_date",
        "domain",
        "hedera_network",
        "payload_type",
        "payload_hash",
        "payload_bytes",
        "anchor_hash",
        "leaf_id",
        "leaf_hash",
        "status",
        "hash",
    }
)


def _text(value: object, maximum: int = 512) -> bool:
    # JS semantics: length in UTF-16 code units and String.prototype.trim whitespace.
    return (
        isinstance(value, str)
        and 0 < _js_length(value) <= maximum
        and _trim(value) == value
    )


def _hash(value: object) -> bool:
    return isinstance(value, str) and _HASH.fullmatch(value) is not None


def _iso(value: object) -> bool:
    return isinstance(value, str) and _ISO_MS.fullmatch(value) is not None


def _unsupported(reason_code: str) -> MerkleAnchorEnvelopeV2Parse:
    return MerkleAnchorEnvelopeV2Parse(
        status="unsupported_envelope", reason_code=reason_code, envelope=None
    )


def parse_merkle_anchor_envelope_v2(value: object) -> MerkleAnchorEnvelopeV2Parse:
    """Strict parse: schema core:merkleAnchorEventEnvelope, version 2, exact field sets.

    Anything else is unsupported, never a mismatch.
    """
    if not isinstance(value, dict) or not isinstance(value.get("_schema"), dict):
        return _unsupported("INGEST_ENVELOPE_MALFORMED")
    schema = value["_schema"]
    if set(schema) != {"name", "version"} or schema["name"] != MERKLE_ANCHOR_ENVELOPE_SCHEMA:
        return _unsupported("INGEST_ENVELOPE_SCHEMA_UNSUPPORTED")
    version = schema["version"]
    if (
        isinstance(version, bool)
        or not isinstance(version, (int, float))
        or version != MERKLE_ANCHOR_ENVELOPE_VERSION
    ):
        return _unsupported("INGEST_ENVELOPE_VERSION_UNSUPPORTED")
    payload = value.get("payload")
    if (
        set(value) != _ENVELOPE_KEYS
        or not isinstance(payload, dict)
        or set(payload) != _PAYLOAD_KEYS
    ):
        return _unsupported("INGEST_ENVELOPE_FIELDS_UNSUPPORTED")
    p = payload
    payload_bytes = p["payload_bytes"]
    valid = (
        value["_type"] == "merkle_payload_anchor"
        and p["event"] == "merkle_payload_anchor"
        and _text(value["_entity_id"])
        and _iso(value["_ts"])
        and _text(p["anchor_kind"], 32)
        and _iso(p["proof_date"])
        and _text(p["domain"], 256)
        and p["hedera_network"] in ("mainnet", "testnet")
        and _text(p["payload_type"], 64)
        and _hash(p["payload_hash"])
        and _safe_non_negative_int(payload_bytes)
        and _hash(p["anchor_hash"])
        and (
            p["leaf_id"] is None
            or (isinstance(p["leaf_id"], str) and _UUID.fullmatch(p["leaf_id"]) is not None)
        )
        and (p["leaf_hash"] is None or _hash(p["leaf_hash"]))
        and _text(p["status"], 32)
        and _hash(p["hash"])
    )
    if not valid:
        return _unsupported("INGEST_ENVELOPE_FIELDS_UNSUPPORTED")
    return MerkleAnchorEnvelopeV2Parse(status="ok", reason_code=None, envelope=value)


def _safe_non_negative_int(value: object) -> bool:
    """Number.isSafeInteger(value) && value >= 0, for a JSON-parsed number."""
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return 0 <= value <= 2**53 - 1
    if isinstance(value, float):
        return value.is_integer() and 0 <= value <= 2**53 - 1
    return False


def compute_envelope_payload_hash_v1(envelope: Mapping[str, Any]) -> str:
    """Core's envelope payload.hash over the pre-hash payload (``status`` is an ignored key)."""
    payload = {key: item for key, item in envelope["payload"].items() if key != "hash"}
    return _sha3_text(core_canonical_stringify_v1(_strip_with_paths(payload, [])))


def canonical_envelope_v1(envelope: Mapping[str, Any]) -> str:
    """Canonical form of a parsed envelope, for comparing two independently obtained envelopes."""
    return core_canonical_stringify_v1(envelope)

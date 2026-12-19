"""Portable-report context for the Ingest payload-anchor chain.

Shared by the report builder and the validator so that a summary can never claim more than
its findings establish.
"""

from collections.abc import Iterable, Mapping
from typing import Final

from ..triangulation.ingest_payload_anchor_v1 import (
    INGEST_PAYLOAD_ANCHOR_CHECK_IDS,
    INGEST_PAYLOAD_ANCHOR_PROFILE,
    INGEST_PAYLOAD_ANCHOR_REQUIRED,
)
from ..triangulation.ingest_payload_anchor_v1 import INGEST_PAYLOAD_ANCHOR_CHECKS as C

_KEYS: Final = frozenset(
    {
        "profile",
        "anchor_request",
        "committed_receipt",
        "payload_commitment",
        "envelope",
        "ledger_basis",
        "transaction_binding",
        "ledger_decrypt",
        "held_receipt",
        "claim_boundary",
    }
)
_BOUNDARY_KEYS: Final = frozenset(
    {
        "ignored_key_rule",
        "excluded_paths",
        "excluded_paths_truncated",
        "payload_bytes_committed",
        "hash_limits",
    }
)
_ANCHOR: Final = (
    "resolved",
    "unauthorized",
    "forbidden",
    "not_found",
    "rate_limited",
    "unavailable",
    "invalid",
)
_DECRYPT: Final = (
    "decrypted",
    "not_requested",
    "unbound",
    "invalid_encoding",
    "invalid_key",
    "decrypt_failed",
    "unavailable",
)
_COMMITTED_OUTCOME: Final = {
    "resolved": "pass",
    "invalid": "fail",
    "unsupported": "unsupported",
    "unavailable": "indeterminate",
}
_HELD_OUTCOME: Final = {
    "not_supplied": "skipped",
    "bound": "pass",
    "unbound": "indeterminate",
    "references_match": "indeterminate",
    "references_mismatch": "fail",
    "self_inconsistent": "fail",
    "invalid": "fail",
}


def _fail() -> TypeError:
    return TypeError("Inconsistent Ingest payload-anchor context")


def _exact(value: object, keys: frozenset[str]) -> Mapping[str, object]:
    if not isinstance(value, Mapping) or set(value) != keys:
        raise _fail()
    return value


def _one_of(value: object, allowed: Iterable[str]) -> str:
    if not isinstance(value, str) or value not in allowed:
        raise _fail()
    return value


def _js_length(value: str) -> int:
    return len(value.encode("utf-16-le", "surrogatepass")) // 2


def has_ingest_payload_anchor_findings_v1(check_ids: Iterable[str]) -> bool:
    """True when any payload-anchor finding is present (a current-format report)."""
    ids = set(INGEST_PAYLOAD_ANCHOR_CHECK_IDS)
    return any(check_id in ids for check_id in check_ids)


def _get(value: object, key: str) -> object:
    if isinstance(value, Mapping):
        return value.get(key)
    return getattr(value, key, None)


def _mirror_fact(observations: Iterable[object], key: str) -> object:
    """An available fact of the report's Hedera Mirror observation, or None."""
    mirror = [
        entry
        for entry in observations
        if _get(entry, "id") == "ingest.hedera_mirror" and _get(entry, "source") == "hedera_mirror"
    ]
    if len(mirror) != 1:
        return None
    facts_value = _get(mirror[0], "facts")
    facts = [
        fact
        for fact in (facts_value if isinstance(facts_value, (list, tuple)) else ())
        if _get(fact, "key") == key
    ]
    if len(facts) != 1 or _get(facts[0], "state") != "available":
        return None
    return _get(facts[0], "value")


def check_ingest_payload_anchor_context_v1(
    summary: object,
    findings: Iterable[tuple[str, str]],
    observations: Iterable[object],
) -> tuple[dict[str, object], bool]:
    """Validate a summary (JSON form) against its findings (check_id, outcome) pairs
    and the report's observations (dataclasses or JSON rows).

    Returns the portable context and whether the chain is complete.
    """
    observation_rows = list(observations)
    row = _exact(summary, _KEYS)
    pairs = list(findings)

    def outcome(check_id: str) -> str:
        matches = [entry for entry in pairs if entry[0] == check_id]
        if len(matches) != 1:
            raise _fail()
        return matches[0][1]

    for check_id in INGEST_PAYLOAD_ANCHOR_CHECK_IDS:
        outcome(check_id)
    if row["profile"] != INGEST_PAYLOAD_ANCHOR_PROFILE:
        raise _fail()
    anchor = _one_of(row["anchor_request"], _ANCHOR)
    committed = _one_of(row["committed_receipt"], _COMMITTED_OUTCOME)
    commitment = _one_of(row["payload_commitment"], ("computed", "not_computable", "unavailable"))
    envelope = _one_of(row["envelope"], ("ok", "unsupported_envelope"))
    basis = _one_of(row["ledger_basis"], ("local_decrypt", "core_attested", "none"))
    binding = _one_of(row["transaction_binding"], ("mirror_bound", "core_reported", "none"))
    decrypt = _one_of(row["ledger_decrypt"], _DECRYPT)
    held = _one_of(row["held_receipt"], _HELD_OUTCOME)

    if outcome(C.committed_receipt) != _COMMITTED_OUTCOME[committed]:
        raise _fail()
    if committed == "resolved" and (anchor != "resolved" or commitment == "unavailable"):
        raise _fail()
    # Not resolved means no commitment, except a committed payload that is JSON but not an object.
    if (
        committed != "resolved"
        and commitment != "unavailable"
        and not (
            committed == "unavailable" and anchor == "resolved" and commitment == "not_computable"
        )
    ):
        raise _fail()
    if anchor != "resolved" and committed != ("invalid" if anchor == "invalid" else "unavailable"):
        raise _fail()

    # Independent plaintext corroboration requires a passing local decrypt of Mirror-bound bytes.
    decrypt_outcome = outcome(C.ledger_decrypt)
    if (decrypt == "decrypted") != (decrypt_outcome == "pass"):
        raise _fail()
    if (decrypt == "not_requested") != (decrypt_outcome == "skipped"):
        raise _fail()
    if decrypt not in ("decrypted", "not_requested") and decrypt_outcome != "indeterminate":
        raise _fail()
    if (basis == "local_decrypt") != (decrypt == "decrypted"):
        raise _fail()
    if envelope == "ok" and basis == "none":
        raise _fail()
    if envelope == "unsupported_envelope" and outcome(C.envelope) != "indeterminate":
        raise _fail()

    # Mirror binds the transaction id only with a passing ledger check and Mirror's own
    # transaction record at the topic message's consensus timestamp.
    if binding == "mirror_bound":
        transaction = _mirror_fact(observation_rows, "hedera.transaction_consensus_timestamp_exact")
        if (
            outcome(C.ledger_metadata) != "pass"
            or not isinstance(transaction, str)
            or transaction != _mirror_fact(observation_rows, "hedera.consensus_timestamp_exact")
        ):
            raise _fail()

    if outcome(C.held_receipt) != _HELD_OUTCOME[held]:
        raise _fail()

    boundary: dict[str, object] | None = None
    if row["claim_boundary"] is None:
        if commitment == "computed" or outcome(C.commitment_boundary) != "skipped":
            raise _fail()
    else:
        if commitment != "computed" or outcome(C.commitment_boundary) != "pass":
            raise _fail()
        b = _exact(row["claim_boundary"], _BOUNDARY_KEYS)
        paths = b["excluded_paths"]
        if (
            b["ignored_key_rule"] != "core-ignore-hash-keys-v1"
            or b["payload_bytes_committed"] is not False
            or b["hash_limits"] != "core-default"
            or not isinstance(b["excluded_paths_truncated"], bool)
            or not isinstance(paths, (list, tuple))
            or len(paths) > 200
            or not all(
                isinstance(path, str) and path.startswith("$") and _js_length(path) <= 4096
                for path in paths
            )
        ):
            raise _fail()
        boundary = {**b, "excluded_paths": list(paths)}
    if commitment != "computed":
        for check_id in (C.payload_hash, C.payload_bytes):
            if outcome(check_id) == "pass":
                raise _fail()

    complete = all(outcome(check_id) == "pass" for check_id in INGEST_PAYLOAD_ANCHOR_REQUIRED) and (
        decrypt_outcome in ("pass", "skipped")
    )
    return (
        {
            "profile": INGEST_PAYLOAD_ANCHOR_PROFILE,
            "anchor_request": anchor,
            "committed_receipt": committed,
            "payload_commitment": commitment,
            "envelope": envelope,
            "ledger_basis": basis,
            "transaction_binding": binding,
            "ledger_decrypt": decrypt,
            "held_receipt": held,
            "claim_boundary": boundary,
        },
        complete,
    )

import asyncio
import json
from collections.abc import Mapping
from pathlib import Path

import pytest

from vera_anchor_verifier.auth.auth_provider_v1 import CoreAuthorizationRequestV1
from vera_anchor_verifier.resolvers.core_anchor_request_v1 import (
    AuthorizedAnchorRequestV1Request,
    resolve_authorized_anchor_request_v1,
)
from vera_anchor_verifier.resolvers.core_authorized_v1 import (
    CoreAuthorizedFetchResponseV1,
    CoreAuthorizedV1Config,
)

ID = "33333333-3333-4333-8333-333333333333"
ROW = {
    "id": ID,
    "proof_date": "2026-12-18",
    "hedera_network": "testnet",
    "domain": "hf:ingest",
    "anchor_kind": "custom",
    "payload_type": "ingest_receipt_v1",
    "payload_hash": "A" * 128,
    "payload_bytes": 12,
    "anchor_hash": "b" * 128,
    "leaf_id": None,
    "leaf_hash": None,
    "hcs_topic_id": "0.0.7001",
    "hcs_transaction_id": "0.0.1001@1766059200.000000001",
    "hcs_message_id": "7@0.0.7001",
    "payload_json": {"v": "v1"},
}
REQUEST = AuthorizedAnchorRequestV1Request(network="testnet", id=ID, proof_date="2026-12-18")


class Provider:
    def __init__(self) -> None:
        self.requests: list[CoreAuthorizationRequestV1] = []

    def authorize(self, request: CoreAuthorizationRequestV1) -> Mapping[str, object]:
        self.requests.append(request)
        return {"authorization": "Bearer test"}


def resolve(status: int = 200, body: object = None, *, error: Exception | None = None):
    provider = Provider()
    calls: list[tuple[str, dict[str, str]]] = []

    async def get(url: str, headers: Mapping[str, str], timeout: int, budget: int):
        calls.append((url, dict(headers)))
        if error is not None:
            raise error
        payload = json.dumps({"ok": True, "result": ROW} if body is None else body).encode()
        return CoreAuthorizedFetchResponseV1(
            status=status, headers={"content-type": "application/json"}, body=payload
        )

    config = CoreAuthorizedV1Config(
        base_url="https://core.example.test", auth_provider=provider, get_impl=get
    )
    return asyncio.run(resolve_authorized_anchor_request_v1(config, REQUEST)), provider, calls


def test_reads_one_anchor_request_with_a_scoped_get() -> None:
    result, provider, calls = resolve()
    assert result.status == "resolved"
    assert result.anchor_request is not None
    assert result.anchor_request.payload_hash == "a" * 128
    assert result.anchor_request.payload_json == {"v": "v1"}
    assert provider.requests == [
        CoreAuthorizationRequestV1(
            origin="https://core.example.test",
            path=f"/v1/merkle/anchor/requests/{ID}",
            method="GET",
            network="testnet",
        )
    ]
    assert calls == [
        (
            f"https://core.example.test/v1/merkle/anchor/requests/{ID}"
            "?proof_date=2026-12-18&hedera_network=testnet",
            {"Accept": "application/json", "Authorization": "Bearer test"},
        )
    ]


def test_accepts_a_midnight_utc_proof_date() -> None:
    result, _, _ = resolve(
        body={"ok": True, "result": {**ROW, "proof_date": "2026-12-18T00:00:00.000Z"}}
    )
    assert result.status == "resolved"


@pytest.mark.parametrize(
    ("row", "reason"),
    [
        ({"id": "44444444-4444-4444-8444-444444444444"}, "CORE_ANCHOR_REQUEST_LOCATOR_MISMATCH"),
        ({"proof_date": "2026-12-19"}, "CORE_ANCHOR_REQUEST_LOCATOR_MISMATCH"),
        ({"hedera_network": "mainnet"}, "CORE_ANCHOR_REQUEST_NETWORK_MISMATCH"),
        ({"anchor_hash": None}, "CORE_ANCHOR_REQUEST_EVIDENCE_WITHHELD"),
        ({"payload_bytes": True}, "CORE_ANCHOR_REQUEST_RESPONSE_INVALID"),
        ({"proof_date": "2026-12-18T01:00:00.000Z"}, "CORE_ANCHOR_REQUEST_RESPONSE_INVALID"),
    ],
)
def test_rejects_rows_for_another_locator_or_malformed(row: dict[str, object], reason: str) -> None:
    result, _, _ = resolve(body={"ok": True, "result": {**ROW, **row}})
    # Only a well-formed row for another record contradicts it; a malformed one is unavailable.
    status = "invalid" if reason.endswith("_MISMATCH") else "unavailable"
    assert (result.status, result.reason_code) == (status, reason)


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        (401, ("unauthorized", "CORE_AUTH_REQUIRED")),
        (403, ("forbidden", "CORE_AUTH_FORBIDDEN")),
        (404, ("not_found", "CORE_ANCHOR_REQUEST_NOT_FOUND")),
        (429, ("rate_limited", "CORE_RATE_LIMITED")),
        (503, ("unavailable", "CORE_AUTHORIZED_HTTP_UNAVAILABLE")),
    ],
)
def test_maps_http_failures(status: int, expected: tuple[str, str]) -> None:
    result, _, _ = resolve(status, {"error": "x"})
    assert (result.status, result.reason_code) == expected


def test_transport_failures_are_unavailable() -> None:
    assert resolve(error=TimeoutError())[0].reason_code == "CORE_ANCHOR_REQUEST_TIMEOUT"
    assert resolve(error=OSError())[0].reason_code == "CORE_ANCHOR_REQUEST_UNAVAILABLE"


def test_requires_a_lowercase_uuid_and_date() -> None:
    config = CoreAuthorizedV1Config(base_url="https://core.example.test", auth_provider=Provider())
    with pytest.raises(TypeError):
        asyncio.run(
            resolve_authorized_anchor_request_v1(
                config,
                AuthorizedAnchorRequestV1Request(
                    network="testnet",
                    id="AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA",
                    proof_date="2026-12-18",
                ),
            )
        )


PROOF_DATE_FORMS = json.loads(
    (
        Path(__file__).parents[2] / "fixtures" / "conformance" / "core_proof_date_forms_v1.json"
    ).read_text(encoding="utf-8")
)


@pytest.mark.parametrize("entry", PROOF_DATE_FORMS["cases"], ids=lambda entry: entry["id"])
def test_proof_date_forms(entry: dict[str, object]) -> None:
    assert REQUEST.proof_date == PROOF_DATE_FORMS["requested"]
    result, _, _ = resolve(body={"ok": True, "result": {**ROW, "proof_date": entry["proof_date"]}})
    if entry["result"] == "resolved":
        assert result.status == "resolved"
        # The request's date is recorded, never Core's rendering of it.
        assert result.anchor_request is not None
        assert result.anchor_request.proof_date == PROOF_DATE_FORMS["requested"]
    else:
        # Only a well-formed row for another record contradicts it; a malformed one is unavailable.
        status = "invalid" if str(entry["result"]).endswith("_MISMATCH") else "unavailable"
        assert (result.status, result.reason_code) == (status, entry["result"])
        assert result.anchor_request is None

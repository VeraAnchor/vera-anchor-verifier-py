"""Indeterminate-evidence matrix, shared byte-for-byte with the JavaScript SDK.

Well-formed evidence that contradicts the request is a conflict (``conflict``, or an
``invalid`` authorized Core read or anchor row); malformed, unusable or unavailable
evidence is ``unavailable``, never a conflict. A malformed caller value or configuration
raises ``TypeError`` before any request.
"""

import asyncio
import copy
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any, cast

import pytest

from vera_anchor_verifier.auth import create_static_bearer_auth_provider_v1
from vera_anchor_verifier.profiles.dataset.registry_event_v1 import (
    parse_dataset_registry_version_created_v1,
)
from vera_anchor_verifier.resolvers.authorized_observation_v1 import (
    AuthorizedHcsObservationsV1Config,
)
from vera_anchor_verifier.resolvers.core_anchor_request_v1 import (
    AuthorizedAnchorRequestV1Request,
    resolve_authorized_anchor_request_v1,
)
from vera_anchor_verifier.resolvers.core_authorized_v1 import (
    AuthorizedHcsEvidenceV1Request,
    CoreAuthorizedFetchResponseV1,
    CoreAuthorizedV1Config,
    resolve_authorized_hcs_evidence_v1,
)
from vera_anchor_verifier.resolvers.explorer_execution_v1 import (
    ExplorerExecutionV1Request,
    resolve_explorer_execution_v1,
)
from vera_anchor_verifier.resolvers.explorer_public_v1 import (
    ExplorerDatasetV1Request,
    ExplorerPublicationV1,
    resolve_explorer_dataset_v1,
)
from vera_anchor_verifier.resolvers.explorer_publication_v1 import (
    resolve_explorer_dataset_publication_v1,
)
from vera_anchor_verifier.resolvers.explorer_transport_v1 import (
    ExplorerFetchResponseV1,
    ExplorerPublicTransportV1,
)
from vera_anchor_verifier.resolvers.hedera_mirror_v1 import (
    HederaMessageLocatorV1,
    HederaMirrorFetchResponseV1,
    HederaMirrorV1Config,
    resolve_hedera_message_v1,
    resolve_hedera_publication_v1,
)
from vera_anchor_verifier.triangulation.authorized_dataset_v1 import (
    triangulate_authorized_dataset_v1,
)
from vera_anchor_verifier.triangulation.authorized_ingest_v1 import (
    triangulate_authorized_ingest_v1,
)
from vera_anchor_verifier.triangulation.public_v1 import (
    PublicTriangulationV1Config,
    triangulate_dataset_v1,
)

MATRIX_PATH = (
    Path(__file__).resolve().parents[2]
    / "fixtures"
    / "conformance"
    / "indeterminate_evidence_matrix_v1.json"
)
MATRIX: dict[str, Any] = json.loads(MATRIX_PATH.read_text(encoding="utf-8"))
C: dict[str, Any] = MATRIX["constants"]


def _cells(name: str) -> list[Any]:
    return [pytest.param(cell, id=cell["id"]) for cell in MATRIX[name]]


def _merge(base: object, patch: object) -> object:
    if not isinstance(patch, Mapping):
        return copy.deepcopy(patch)
    out: dict[str, object] = dict(base) if isinstance(base, Mapping) else {}
    for key, value in patch.items():
        if isinstance(value, Mapping) and value.get("$remove") is True:
            out.pop(key, None)
        else:
            out[key] = _merge(out.get(key), value)
    return out


def _body(spec: Mapping[str, Any]) -> bytes:
    if "body_hex" in spec:
        return bytes.fromhex(spec["body_hex"])
    if "body_text" in spec:
        return cast(str, spec["body_text"]).encode("utf-8")
    if "body_json" in spec:
        return json.dumps(spec["body_json"], separators=(",", ":")).encode("utf-8")
    if "body_base" in spec:
        merged = _merge(MATRIX["bases"][spec["body_base"]], spec.get("patch", {}))
        return json.dumps(merged, separators=(",", ":")).encode("utf-8")
    return b""


def _headers(spec: Mapping[str, Any]) -> dict[str, str]:
    return {
        "content-type": spec.get("content_type", "application/json"),
        **{key.lower(): value for key, value in spec.get("headers", {}).items()},
    }


class _Transport:
    """Counts requests and answers each with the response the handler chooses."""

    def __init__(self, handler: Any) -> None:
        self.calls: list[str] = []
        self.handler = handler

    def _spec(self, url: str) -> Mapping[str, Any]:
        self.calls.append(url)
        spec = cast(Mapping[str, Any], self.handler(url))
        if spec.get("transport_failure"):
            raise OSError("network failure")
        return spec

    async def core(self, url: str, headers: object, body: bytes, timeout: int, budget: int):
        spec = self._spec(url)
        return CoreAuthorizedFetchResponseV1(
            status=spec.get("status", 200), headers=_headers(spec), body=_body(spec)
        )

    async def core_get(self, url: str, headers: object, timeout: int, budget: int):
        spec = self._spec(url)
        return CoreAuthorizedFetchResponseV1(
            status=spec.get("status", 200), headers=_headers(spec), body=_body(spec)
        )

    async def mirror(self, url: str, headers: object, timeout: int, budget: int):
        spec = self._spec(url)
        return HederaMirrorFetchResponseV1(
            status=spec.get("status", 200), headers=_headers(spec), body=_body(spec)
        )

    async def explorer(
        self, url: str, method: str, headers: object, body: object, timeout: int, budget: int
    ):
        spec = self._spec(url)
        return ExplorerFetchResponseV1(
            status=spec.get("status", 200), headers=_headers(spec), body=_body(spec)
        )


def _core(transport: _Transport) -> CoreAuthorizedV1Config:
    return CoreAuthorizedV1Config(
        base_url=C["core_base_url"],
        auth_provider=create_static_bearer_auth_provider_v1("test-api-key"),
        fetch_impl=transport.core,
        get_impl=transport.core_get,
    )


def _mirror(extra: Mapping[str, Any], transport: _Transport) -> HederaMirrorV1Config:
    values: dict[str, Any] = {
        "base_urls": {"testnet": C["mirror_base_url"]},
        "fetch_impl": transport.mirror,
        **extra,
    }
    return HederaMirrorV1Config(**values)


def _explorer(transport: _Transport) -> ExplorerPublicTransportV1:
    return ExplorerPublicTransportV1(base_url=C["explorer_base_url"], fetch_impl=transport.explorer)


def _outcome(result: Any) -> tuple[object, object]:
    return (result.status, result.reason_code)


def _expected(cell: Mapping[str, Any]) -> tuple[object, object]:
    return (cell["expect"]["status"], cell["expect"]["reason_code"])


@pytest.mark.parametrize("cell", _cells("core_authorized_cells"))
def test_authorized_core_read(cell: dict[str, Any]) -> None:
    transport = _Transport(lambda url: cell["response"])
    request = {**C["core_request"], **cell.get("request", {})}
    out = asyncio.run(
        resolve_authorized_hcs_evidence_v1(
            _core(transport), AuthorizedHcsEvidenceV1Request(**request)
        )
    )
    assert _outcome(out) == _expected(cell)


@pytest.mark.parametrize("cell", _cells("core_anchor_request_cells"))
def test_core_anchor_request(cell: dict[str, Any]) -> None:
    transport = _Transport(lambda url: cell["response"])
    out = asyncio.run(
        resolve_authorized_anchor_request_v1(
            _core(transport), AuthorizedAnchorRequestV1Request(**C["anchor_request"])
        )
    )
    assert _outcome(out) == _expected(cell)


@pytest.mark.parametrize("cell", _cells("mirror_message_cells"))
def test_mirror_message_from_evidence(cell: dict[str, Any]) -> None:
    def handler(url: str) -> Mapping[str, Any]:
        if "/transactions/" in url:
            transaction = _merge(
                MATRIX["bases"]["mirror_transactions"]["transactions"][0],
                cell["mirror"].get("transactions_patch", {}),
            )
            return {"body_json": {"transactions": [transaction]}}
        return {
            "body_base": "mirror_topic_message",
            "patch": cell["mirror"].get("message_patch", {}),
        }

    transport = _Transport(handler)
    out = asyncio.run(
        resolve_hedera_publication_v1(
            _mirror({}, transport),
            ExplorerPublicationV1(**{**C["publication"], **cell["publication"]}),
            C["dataset_subject"],
        )
    )
    assert _outcome(out) == _expected(cell)


@pytest.mark.parametrize("cell", _cells("caller_error_cases"))
def test_caller_error_before_any_request(cell: dict[str, Any]) -> None:
    transport = _Transport(lambda url: {"status": 500})
    mirror = _mirror(cell.get("mirror_config", {}), transport)
    entry = cell["entry"]
    run: Any
    if entry == "resolve_hedera_message":
        locator = {
            "hedera_network": "testnet",
            "topic_id": C["publication"]["topic_id"],
            "sequence_number": C["publication"]["sequence_number"],
            "transaction_id": C["publication"]["transaction_id"],
            **cell["locator"],
        }
        run = resolve_hedera_message_v1(
            mirror, HederaMessageLocatorV1(**locator), C["dataset_subject"]
        )
    elif entry == "core_authorized":
        request = {"network": "testnet", "include_decrypted": True, **cell["request"]}
        run = resolve_authorized_hcs_evidence_v1(
            _core(transport), AuthorizedHcsEvidenceV1Request(**request)
        )
    elif entry == "authorized_dataset":
        run = triangulate_authorized_dataset_v1(
            AuthorizedHcsObservationsV1Config(core=_core(transport), mirror=mirror),
            cast(
                Any,
                {
                    "intent": {"subject": C["dataset_subject"], "expected": []},
                    "hcs_reference": cell["hcs_reference"],
                },
            ),
        )
    elif entry == "authorized_ingest":
        run = triangulate_authorized_ingest_v1(
            AuthorizedHcsObservationsV1Config(core=_core(transport), mirror=mirror),
            cast(
                Any,
                {
                    "intent": {"subject": C["ingest_subject"], "expected": []},
                    "anchor_request": {
                        "id": C["anchor_request"]["id"],
                        "proof_date": C["anchor_request"]["proof_date"],
                    },
                    "hcs_reference": cell["hcs_reference"],
                },
            ),
        )
    else:
        run = triangulate_dataset_v1(
            PublicTriangulationV1Config(explorer=_explorer(transport), mirror=mirror),
            bundle={},
            files=[],
            intent={"subject": C["dataset_subject"], "expected": []},
        )
    with pytest.raises(TypeError):
        asyncio.run(run)
    assert transport.calls == []


@pytest.mark.parametrize("cell", _cells("explorer_dataset_cells"))
def test_explorer_public_record(cell: dict[str, Any]) -> None:
    transport = _Transport(lambda url: cell["response"])
    out = asyncio.run(
        resolve_explorer_dataset_v1(
            _explorer(transport), ExplorerDatasetV1Request(**C["explorer_dataset_request"])
        )
    )
    assert _outcome(out) == _expected(cell)


@pytest.mark.parametrize("cell", _cells("explorer_publication_cells"))
def test_explorer_publication_disclosure(cell: dict[str, Any]) -> None:
    transport = _Transport(
        lambda url: cell["response"]
        if url.endswith("/v1/hcs/verify-decrypt")
        else {"body_base": "explorer_dataset_row"}
    )
    out = asyncio.run(
        resolve_explorer_dataset_publication_v1(
            _explorer(transport), ExplorerDatasetV1Request(**C["explorer_dataset_request"])
        )
    )
    assert out.public_record.status == "resolved"
    assert _outcome(out.disclosure) == _expected(cell)


@pytest.mark.parametrize("cell", _cells("explorer_execution_cells"))
def test_explorer_execution(cell: dict[str, Any]) -> None:
    transport = _Transport(lambda url: cell["response"])
    out = asyncio.run(
        resolve_explorer_execution_v1(
            _explorer(transport), ExplorerExecutionV1Request(**C["execution_request"])
        )
    )
    assert _outcome(out) == _expected(cell)


@pytest.mark.parametrize("cell", _cells("dataset_registry_event_cells"))
def test_dataset_registry_event(cell: dict[str, Any]) -> None:
    payload = (
        cell["payload"]
        if "payload" in cell
        else _merge(MATRIX["bases"]["dataset_registry_event"], cell["patch"])
    )
    out = parse_dataset_registry_version_created_v1(payload, "testnet")
    assert _outcome(out) == _expected(cell)


def test_matrix_covers_every_section() -> None:
    sections = {name: len(MATRIX[name]) for name in MATRIX if name.endswith(("_cells", "_cases"))}
    assert sum(sections.values()) == 88

"""Caller-authorized read of one Merkle anchor request from Vera Anchor Core.

``GET /v1/merkle/anchor/requests/<id>?proof_date=<YYYY-MM-DD>&hedera_network=<network>``.
Core is an evidence provider here; nothing it returns is trusted as a verdict. For an
Ingest anchor, ``payload_json`` is the committed receipt; it is untrusted input and never
copied into a report.
"""

import asyncio
import math
import re
import socket
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal, cast
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, build_opener

from ..auth.auth_provider_v1 import (
    AuthProviderContractErrorV1,
    CoreAuthorizationRequestV1,
    resolve_core_authorization_v1,
)
from ..contracts import HederaNetwork
from .core_authorized_v1 import (
    HEDERA_TRANSACTION_ID_RE,
    CoreAuthorizedFetchResponseV1,
    CoreAuthorizedV1Config,
    _AuthorizedCoreReadFailure,
    _AuthorizedRequestTimeout,
    _bounds,
    _core_origin,
    _http_failure,
    _js_length,
    _NoRedirect,
    _read_bounded,
    _read_json_bounded,
    _trim,
    _utf8_bytes,
)

_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_YMD_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$", re.ASCII)
_MIDNIGHT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T00:00:00(\.000)?Z$", re.ASCII)
_HASH_RE = re.compile(r"^[0-9a-f]{128}$", re.IGNORECASE | re.ASCII)
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_MAX_TEXT = 512
_MAX_SAFE_INTEGER = (1 << 53) - 1

type AuthorizedAnchorRequestStatusV1 = Literal[
    "resolved",
    "unauthorized",
    "forbidden",
    "not_found",
    "rate_limited",
    "unavailable",
    "invalid",
]


@dataclass(frozen=True, slots=True)
class AuthorizedAnchorRequestV1Request:
    network: HederaNetwork
    #: Lowercase anchor request UUID.
    id: str
    #: YYYY-MM-DD
    proof_date: str


@dataclass(frozen=True, slots=True)
class AuthorizedAnchorRequestV1:
    """Core's stored anchor request."""

    id: str
    proof_date: str
    hedera_network: HederaNetwork
    domain: str
    anchor_kind: str
    payload_type: str | None
    payload_hash: str | None
    payload_bytes: int | None
    anchor_hash: str
    leaf_id: str | None
    leaf_hash: str | None
    hcs_topic_id: str | None
    hcs_transaction_id: str | None
    hcs_message_id: str | None
    payload_json_present: bool
    payload_json: object


@dataclass(frozen=True, slots=True)
class AuthorizedAnchorRequestV1Result:
    status: AuthorizedAnchorRequestStatusV1
    reason_code: str | None
    anchor_request: AuthorizedAnchorRequestV1 | None


class _AnchorReadFailure(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _fail() -> _AnchorReadFailure:
    return _AnchorReadFailure("CORE_ANCHOR_REQUEST_RESPONSE_INVALID")


def _record(value: object) -> Mapping[str, object]:
    if not isinstance(value, dict):
        raise _fail()
    return cast(Mapping[str, object], value)


def _text(value: object, maximum: int = _MAX_TEXT) -> str:
    if (
        not isinstance(value, str)
        or not value
        or _js_length(value) > maximum
        or _trim(value) != value
        or _CONTROL_RE.search(value) is not None
    ):
        raise _fail()
    return value


def _nullable_text(value: object, maximum: int = _MAX_TEXT) -> str | None:
    return None if value is None else _text(value, maximum)


def _nullable_hash(value: object) -> str | None:
    if value is None:
        return None
    digest = _text(value, 128)
    if _HASH_RE.fullmatch(digest) is None:
        raise _fail()
    return digest.lower()


def _proof_date(value: object) -> str:
    raw = _text(value, 64)
    if _YMD_RE.fullmatch(raw):
        return raw
    if _MIDNIGHT_RE.fullmatch(raw):
        return raw[:10]
    raise _fail()


def _payload_bytes(value: object) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool):
        raise _fail()
    if isinstance(value, int):
        number = value
    elif isinstance(value, float) and math.isfinite(value) and value.is_integer():
        number = int(value)
    else:
        raise _fail()
    if number < 0 or number > _MAX_SAFE_INTEGER:
        raise _fail()
    return number


#: Well-formed rows that contradict the requested record. Every other failure leaves
#: the evidence unavailable.
_CONTRADICTION_CODES = frozenset(
    {"CORE_ANCHOR_REQUEST_LOCATOR_MISMATCH", "CORE_ANCHOR_REQUEST_NETWORK_MISMATCH"}
)
#: Body-read codes of the shared Core reader, renamed for this resolver.
_READ_CODES = {
    "CORE_AUTHORIZED_RESPONSE_NOT_JSON": "CORE_ANCHOR_REQUEST_RESPONSE_NOT_JSON",
    "CORE_AUTHORIZED_RESPONSE_EMPTY": "CORE_ANCHOR_REQUEST_RESPONSE_EMPTY",
    "CORE_AUTHORIZED_RESPONSE_UNPARSEABLE": "CORE_ANCHOR_REQUEST_RESPONSE_UNPARSEABLE",
    "CORE_AUTHORIZED_REQUEST_TIMEOUT": "CORE_ANCHOR_REQUEST_TIMEOUT",
    "CORE_AUTHORIZED_REQUEST_UNAVAILABLE": "CORE_ANCHOR_REQUEST_UNAVAILABLE",
}


def _validate(body: object, request: AuthorizedAnchorRequestV1Request) -> AuthorizedAnchorRequestV1:
    outer = _record(body)
    if outer.get("ok") is not True:
        raise _fail()
    row = _record(outer.get("result"))
    # Core withholds these from a reader who may not see the row: the evidence is unavailable.
    if row.get("id") is None or row.get("anchor_hash") is None:
        raise _AnchorReadFailure("CORE_ANCHOR_REQUEST_EVIDENCE_WITHHELD")
    row_id = _text(row.get("id"), 64).lower()
    proof_date = _proof_date(row.get("proof_date"))
    if row.get("hedera_network") not in ("mainnet", "testnet"):
        raise _fail()
    anchor_hash = _nullable_hash(row.get("anchor_hash"))
    if anchor_hash is None:
        raise _fail()
    payload_bytes = _payload_bytes(row.get("payload_bytes"))
    transaction_id = _nullable_text(row.get("hcs_transaction_id"), 256)
    if transaction_id is not None and HEDERA_TRANSACTION_ID_RE.fullmatch(transaction_id) is None:
        raise _fail()
    # The authorized HCS read bounds a message id at 256 UTF-8 bytes.
    message_id = _nullable_text(row.get("hcs_message_id"), 256)
    if message_id is not None and _utf8_bytes(message_id) > 256:
        raise _fail()
    has_payload = "payload_json" in row
    validated = AuthorizedAnchorRequestV1(
        id=row_id,
        proof_date=request.proof_date,
        hedera_network=request.network,
        domain=_text(row.get("domain"), 256),
        anchor_kind=_text(row.get("anchor_kind"), 32),
        payload_type=_nullable_text(row.get("payload_type"), 64),
        payload_hash=_nullable_hash(row.get("payload_hash")),
        payload_bytes=payload_bytes,
        anchor_hash=anchor_hash,
        leaf_id=_nullable_text(row.get("leaf_id"), 64),
        leaf_hash=_nullable_hash(row.get("leaf_hash")),
        hcs_topic_id=_nullable_text(row.get("hcs_topic_id"), 64),
        hcs_transaction_id=transaction_id,
        hcs_message_id=message_id,
        payload_json_present=has_payload and row.get("payload_json") is not None,
        payload_json=row.get("payload_json") if has_payload else None,
    )
    # Compared only after the whole row is known to be well-formed.
    if row_id != request.id or proof_date != request.proof_date:
        raise _AnchorReadFailure("CORE_ANCHOR_REQUEST_LOCATOR_MISMATCH")
    if row.get("hedera_network") != request.network:
        raise _AnchorReadFailure("CORE_ANCHOR_REQUEST_NETWORK_MISMATCH")
    return validated


def _failure(
    status: AuthorizedAnchorRequestStatusV1, reason_code: str
) -> AuthorizedAnchorRequestV1Result:
    return AuthorizedAnchorRequestV1Result(
        status=status, reason_code=reason_code, anchor_request=None
    )


def _default_get_sync(
    url: str,
    headers: Mapping[str, str],
    timeout_ms: int,
    max_response_bytes: int,
) -> CoreAuthorizedFetchResponseV1:
    request = Request(url, headers=dict(headers), method="GET")
    opener = build_opener(_NoRedirect())
    try:
        with opener.open(request, timeout=timeout_ms / 1000) as response:
            return CoreAuthorizedFetchResponseV1(
                status=int(response.getcode()),
                headers={key.lower(): value for key, value in response.headers.items()},
                body=_read_bounded(response, max_response_bytes),
            )
    except HTTPError as exc:
        if 300 <= exc.code < 400:
            raise OSError("Core redirect rejected") from exc
        response_headers = (
            {}
            if exc.headers is None
            else {key.lower(): value for key, value in exc.headers.items()}
        )
        return CoreAuthorizedFetchResponseV1(status=exc.code, headers=response_headers, body=b"")
    except TimeoutError as exc:
        raise _AuthorizedRequestTimeout() from exc
    except URLError as exc:
        if isinstance(exc.reason, (TimeoutError, socket.timeout)):
            raise _AuthorizedRequestTimeout() from exc
        raise


async def _default_get(
    url: str,
    headers: Mapping[str, str],
    timeout_ms: int,
    max_response_bytes: int,
) -> CoreAuthorizedFetchResponseV1:
    return await asyncio.to_thread(_default_get_sync, url, headers, timeout_ms, max_response_bytes)


async def resolve_authorized_anchor_request_v1(
    config: CoreAuthorizedV1Config,
    request: AuthorizedAnchorRequestV1Request,
) -> AuthorizedAnchorRequestV1Result:
    """Read one Merkle anchor request with caller authorization."""
    if config is None or config.auth_provider is None:
        raise TypeError("Authorized Core resolver requires auth_provider")
    if (
        request is None
        or request.network not in ("mainnet", "testnet")
        or not isinstance(request.id, str)
        or _UUID_RE.fullmatch(request.id) is None
        or not isinstance(request.proof_date, str)
        or _YMD_RE.fullmatch(request.proof_date) is None
    ):
        raise TypeError(
            "Anchor request read requires network, lowercase UUID and YYYY-MM-DD proof date"
        )
    origin = _core_origin(config.base_url)
    timeout, budget = _bounds(config)
    path = f"/v1/merkle/anchor/requests/{request.id}"
    try:
        authorization = (
            await resolve_core_authorization_v1(
                config.auth_provider,
                CoreAuthorizationRequestV1(
                    origin=origin, path=path, method="GET", network=request.network
                ),
            )
        ).authorization
    except AuthProviderContractErrorV1:
        raise
    except Exception:
        return _failure("unavailable", "AUTH_PROVIDER_UNAVAILABLE")

    query = urlencode({"proof_date": request.proof_date, "hedera_network": request.network})
    headers = {"Accept": "application/json", "Authorization": authorization}
    get = config.get_impl or _default_get
    try:
        response = await get(f"{origin}{path}?{query}", headers, timeout, budget)
    except (TimeoutError, _AuthorizedRequestTimeout):
        return _failure("unavailable", "CORE_ANCHOR_REQUEST_TIMEOUT")
    except Exception:
        return _failure("unavailable", "CORE_ANCHOR_REQUEST_UNAVAILABLE")

    if not 200 <= response.status < 300:
        mapped = _http_failure(response.status)
        # Core rejected the read: not evidence about the record.
        return _failure(
            mapped.status,
            "CORE_ANCHOR_REQUEST_NOT_FOUND"
            if mapped.status == "not_found"
            else cast(str, mapped.reason_code),
        )
    try:
        parsed = _read_json_bounded(response, budget)
        return AuthorizedAnchorRequestV1Result(
            status="resolved", reason_code=None, anchor_request=_validate(parsed, request)
        )
    except Exception as exc:
        code = (
            _READ_CODES.get(exc.code, exc.code)
            if isinstance(exc, (_AnchorReadFailure, _AuthorizedCoreReadFailure))
            else "CORE_ANCHOR_REQUEST_RESPONSE_INVALID"
        )
        return _failure("invalid" if code in _CONTRADICTION_CODES else "unavailable", code)

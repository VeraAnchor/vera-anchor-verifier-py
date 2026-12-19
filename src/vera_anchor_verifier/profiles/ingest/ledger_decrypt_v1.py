"""Local decryption of a Core anchor event message.

Message bytes are JSON {"iv","tag","ciphertext"}: 12-byte IV as lowercase hex, 16-byte
AES-GCM tag as lowercase hex, ciphertext as canonical base64, no additional data.
A successful decrypt verifies the tag, so the plaintext is exactly the bytes encrypted
under the supplied key. Nothing here decides whether those bytes are on the ledger:
the caller binds the message bytes to an independent Mirror observation.

AES-256-GCM uses the optional ``cryptography`` package (install the ``decrypt`` extra).
Without it, decryption reports ``unavailable`` and never passes. Unlike the JavaScript
SDK (WebCrypto, asynchronous), this function is synchronous.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from dataclasses import dataclass
from typing import Final, Literal

_IV_HEX: Final = re.compile(r"[0-9a-f]{24}")
_TAG_HEX: Final = re.compile(r"[0-9a-f]{32}")
_MAX_MESSAGE_BYTES: Final = 256 * 1024


@dataclass(frozen=True, slots=True)
class LedgerMessageV1:
    iv: bytes
    tag: bytes
    ciphertext: bytes


@dataclass(frozen=True, slots=True)
class LedgerMessageV1Parse:
    status: Literal["ok", "invalid_encoding"]
    reason_code: str | None
    message: LedgerMessageV1 | None


LedgerDecryptStatus = Literal[
    "decrypted", "invalid_encoding", "invalid_key", "decrypt_failed", "unavailable"
]


@dataclass(frozen=True, slots=True)
class LedgerDecryptV1Result:
    status: LedgerDecryptStatus
    reason_code: str | None
    plaintext: bytes | None


def _invalid(reason_code: str) -> LedgerMessageV1Parse:
    return LedgerMessageV1Parse(status="invalid_encoding", reason_code=reason_code, message=None)


def _reject_constant(_name: str) -> object:
    raise ValueError("non-JSON constant")


def parse_ledger_message_v1(data: bytes) -> LedgerMessageV1Parse:
    if not isinstance(data, (bytes, bytearray)) or len(data) == 0 or len(data) > _MAX_MESSAGE_BYTES:
        return _invalid("LEDGER_MESSAGE_SIZE_INVALID")
    try:
        row = json.loads(bytes(data).decode("utf-8"), parse_constant=_reject_constant)
    except (UnicodeDecodeError, ValueError):
        return _invalid("LEDGER_MESSAGE_NOT_JSON")
    if not isinstance(row, dict):
        return _invalid("LEDGER_MESSAGE_NOT_OBJECT")
    if set(row) != {"iv", "tag", "ciphertext"}:
        return _invalid("LEDGER_MESSAGE_FIELDS_INVALID")
    iv, tag, ciphertext = row["iv"], row["tag"], row["ciphertext"]
    if not isinstance(iv, str) or not _IV_HEX.fullmatch(iv):
        return _invalid("LEDGER_MESSAGE_IV_INVALID")
    if not isinstance(tag, str) or not _TAG_HEX.fullmatch(tag):
        return _invalid("LEDGER_MESSAGE_TAG_INVALID")
    if not isinstance(ciphertext, str) or not ciphertext:
        return _invalid("LEDGER_MESSAGE_CIPHERTEXT_INVALID")
    try:
        body = base64.b64decode(ciphertext.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError):
        return _invalid("LEDGER_MESSAGE_CIPHERTEXT_INVALID")
    if not body or base64.b64encode(body).decode("ascii") != ciphertext:
        return _invalid("LEDGER_MESSAGE_CIPHERTEXT_INVALID")
    return LedgerMessageV1Parse(
        status="ok",
        reason_code=None,
        message=LedgerMessageV1(iv=bytes.fromhex(iv), tag=bytes.fromhex(tag), ciphertext=body),
    )


def _failed(status: LedgerDecryptStatus, reason_code: str) -> LedgerDecryptV1Result:
    return LedgerDecryptV1Result(status=status, reason_code=reason_code, plaintext=None)


def decrypt_ledger_message_v1(message_bytes: bytes, key: bytes) -> LedgerDecryptV1Result:
    """AES-256-GCM decrypt with tag verification. ``key`` is the 32-byte raw data key."""
    if not isinstance(key, (bytes, bytearray)) or len(key) != 32:
        return _failed("invalid_key", "LEDGER_KEY_INVALID")
    parsed = parse_ledger_message_v1(message_bytes)
    if parsed.status != "ok" or parsed.message is None:
        return _failed("invalid_encoding", parsed.reason_code or "LEDGER_MESSAGE_INVALID")
    try:
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError:
        return _failed("unavailable", "LEDGER_DECRYPT_UNAVAILABLE")
    message = parsed.message
    try:
        plaintext = AESGCM(bytes(key)).decrypt(message.iv, message.ciphertext + message.tag, None)
    except InvalidTag:
        return _failed("decrypt_failed", "LEDGER_DECRYPT_AUTHENTICATION_FAILED")
    return LedgerDecryptV1Result(status="decrypted", reason_code=None, plaintext=plaintext)

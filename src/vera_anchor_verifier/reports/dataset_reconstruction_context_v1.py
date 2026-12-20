"""Optional portable-report record of the Dataset reconstruction context.

Records whether a Dataset source rebuild used the reconstruction context Core
stores for the dataset version (the rebuild rules recorded when the version was
created). The report keeps only a canonical digest of the context used, never
the rule values. Core's stored context is a Core claim: it is not committed on
the ledger, so the record says so.
"""

import json
import re
from collections.abc import Mapping, Sequence
from typing import Literal, NoReturn, TypedDict

from ..crypto.sha3 import sha3_512_hex
from ..profiles.source_v1_helpers import source_v1_trim

DATASET_RECONSTRUCTION_CONTEXT_VERSION: Literal[1] = 1
_DOMAIN = "va:dataset-reconstruction-context:v1"
_MAX_ITEMS = 256
_MAX_GLOB = 256
_MAX_SUFFIX = 32
_MAX_LABEL = 64
_MAX_TOTAL_BYTES = 16 * 1024
_DIGEST_RE = re.compile(r"^[0-9a-f]{128}$", re.ASCII)
_CONTROL_RE = re.compile(r"[\u0000-\u001f\u007f-\u009f]")
_KEYS = (
    "context_version",
    "version_label",
    "redact_paths",
    "follow_symlinks",
    "include_globs",
    "exclude_globs",
    "allowed_suffixes",
)
_BLOCK_KEYS = ("stored_context_used", "trust", "context_version", "context_sha3_512")


class DatasetReconstructionContextV1(TypedDict):
    """The stored context as Core's read model returns it.

    A None list means not given, distinct from [].
    """

    context_version: Literal[1]
    version_label: str | None
    redact_paths: bool
    follow_symlinks: bool
    include_globs: Sequence[str] | None
    exclude_globs: Sequence[str] | None
    allowed_suffixes: Sequence[str] | None


class DatasetReconstructionContextUsedV1(TypedDict):
    stored_context_used: Literal[True]
    context: DatasetReconstructionContextV1


class DatasetReconstructionContextNotUsedV1(TypedDict):
    stored_context_used: Literal[False]


type DatasetReconstructionContextUseV1 = (
    DatasetReconstructionContextUsedV1 | DatasetReconstructionContextNotUsedV1
)
"""Builder input: whether the rebuild used the stored context, and the context it used."""


class DatasetReconstructionContextTrustV1(TypedDict):
    source: Literal["core_stored"]
    ledger_authenticated: Literal[False]


class PortableDatasetReconstructionContextV1(TypedDict):
    """The block recorded under ``context.reconstruction_context``."""

    stored_context_used: bool
    trust: DatasetReconstructionContextTrustV1 | None
    context_version: Literal[1] | None
    context_sha3_512: str | None


def _invalid() -> NoReturn:
    raise TypeError("Invalid Dataset reconstruction context")


def _record(value: object, keys: Sequence[str]) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        _invalid()
    if len(value) != len(keys) or not all(key in value for key in keys):
        _invalid()
    return value


def _is_bool(value: object) -> bool:
    return type(value) is bool


def _is_version(value: object) -> bool:
    # Matches JavaScript `=== 1`: a boolean is never the number 1.
    return type(value) in (int, float) and value == DATASET_RECONSTRUCTION_CONTEXT_VERSION


def _item(value: object, maximum: int) -> str:
    """Normalized text only (as Core stores it).

    Trimmed, no control characters, well-formed UTF-16.
    """
    if not isinstance(value, str):
        _invalid()
    try:
        # Pairs surrogate code points into one character, as UTF-16 would; a lone one fails.
        text = value.encode("utf-16-le", "surrogatepass").decode("utf-16-le")
    except UnicodeError:
        _invalid()
    units = len(value.encode("utf-16-le", "surrogatepass")) // 2
    if (
        units == 0
        or units > maximum
        or source_v1_trim(text) != text
        or _CONTROL_RE.search(text) is not None
    ):
        _invalid()
    return text


def _list(value: object, maximum: int, suffix: bool) -> list[str] | None:
    if value is None:
        return None
    if not isinstance(value, (list, tuple)) or len(value) > _MAX_ITEMS:
        _invalid()
    items: list[str] = []
    for entry in value:
        text = _item(entry, maximum)
        # Core stores suffixes lowercased; case is not re-checked here, so both SDKs agree
        # on any text.
        if suffix and (not text.startswith(".") or len(text.encode("utf-16-le")) // 2 < 2):
            _invalid()
        items.append(text)
    return items


def _canonical(value: object) -> str:
    row = _record(value, _KEYS)
    if (
        not _is_version(row["context_version"])
        or not _is_bool(row["redact_paths"])
        or not _is_bool(row["follow_symlinks"])
    ):
        _invalid()
    label = None if row["version_label"] is None else _item(row["version_label"], _MAX_LABEL)
    include = _list(row["include_globs"], _MAX_GLOB, False)
    exclude = _list(row["exclude_globs"], _MAX_GLOB, False)
    suffixes = _list(row["allowed_suffixes"], _MAX_SUFFIX, True)
    texts = [label, *(include or []), *(exclude or []), *(suffixes or [])]
    total = sum(len(text.encode("utf-8")) for text in texts if text is not None)
    if total > _MAX_TOTAL_BYTES:
        _invalid()
    # Keys in code-unit order; lists keep their order; None (not given) stays distinct from [].
    return json.dumps(
        {
            "allowed_suffixes": suffixes,
            "context_version": DATASET_RECONSTRUCTION_CONTEXT_VERSION,
            "exclude_globs": exclude,
            "follow_symlinks": row["follow_symlinks"],
            "include_globs": include,
            "redact_paths": row["redact_paths"],
            "version_label": label,
        },
        ensure_ascii=False,
        separators=(",", ":"),
    )


def compute_dataset_reconstruction_context_digest_v1(
    context: DatasetReconstructionContextV1,
) -> str:
    """Domain-separated SHA3-512 over the canonical context (sorted keys, lists in order)."""
    canonical = _canonical(context)
    return sha3_512_hex(_DOMAIN.encode("utf-8") + b"\x00" + canonical.encode("utf-8"))


def portable_dataset_reconstruction_context_v1(
    value: object,
) -> PortableDatasetReconstructionContextV1:
    """Builder (internal): the portable block for a caller-supplied use record."""
    used = isinstance(value, Mapping) and value.get("stored_context_used") is True
    row = _record(value, ("stored_context_used", "context") if used else ("stored_context_used",))
    if row["stored_context_used"] is False:
        return {
            "stored_context_used": False,
            "trust": None,
            "context_version": None,
            "context_sha3_512": None,
        }
    if row["stored_context_used"] is not True:
        _invalid()
    return {
        "stored_context_used": True,
        "trust": {"source": "core_stored", "ledger_authenticated": False},
        "context_version": DATASET_RECONSTRUCTION_CONTEXT_VERSION,
        "context_sha3_512": compute_dataset_reconstruction_context_digest_v1(
            row["context"]  # type: ignore[arg-type]
        ),
    }


def check_portable_dataset_reconstruction_context_v1(value: object) -> None:
    """Validator (internal): a saved block is exactly one of the two shapes the builder emits."""
    row = _record(value, _BLOCK_KEYS)
    if row["stored_context_used"] is False:
        if (
            row["trust"] is not None
            or row["context_version"] is not None
            or row["context_sha3_512"] is not None
        ):
            _invalid()
        return
    if row["stored_context_used"] is not True:
        _invalid()
    trust = _record(row["trust"], ("source", "ledger_authenticated"))
    digest = row["context_sha3_512"]
    if (
        trust["source"] != "core_stored"
        or trust["ledger_authenticated"] is not False
        or not _is_version(row["context_version"])
        or not isinstance(digest, str)
        or _DIGEST_RE.fullmatch(digest) is None
    ):
        _invalid()


__all__ = [
    "DATASET_RECONSTRUCTION_CONTEXT_VERSION",
    "DatasetReconstructionContextNotUsedV1",
    "DatasetReconstructionContextTrustV1",
    "DatasetReconstructionContextUseV1",
    "DatasetReconstructionContextUsedV1",
    "DatasetReconstructionContextV1",
    "PortableDatasetReconstructionContextV1",
    "check_portable_dataset_reconstruction_context_v1",
    "compute_dataset_reconstruction_context_digest_v1",
    "portable_dataset_reconstruction_context_v1",
]

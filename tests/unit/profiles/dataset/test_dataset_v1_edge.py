"""Shared dataset v1 edge-case vectors.

The vector file is byte-identical in vera-anchor-js, vera-anchor-py,
vera-anchor-verifier and vera-anchor-verifier-py.
"""

import asyncio
import base64
import hashlib
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from vera_anchor_verifier import (
    verify_dataset_v1_bundle,
    verify_dataset_v1_receipt,
    verify_dataset_v1_sources,
)

VECTOR_SHA256 = "df3986b1636bd363746bd019c37296324885a25537c4021d51e6cfb06169de08"
RAW = (
    Path(__file__).parents[3]
    / "fixtures"
    / "conformance"
    / "dataset-v1-edge-vectors.json"
).read_text(encoding="utf-8")
VECTORS: dict[str, Any] = json.loads(RAW)
CASES = [
    case
    for case in VECTORS["cases"]
    if case["kind"] in {"bundle", "receipt", "sources"}
]


def _verdict(fn: Callable[[], Any]) -> str:
    try:
        return "accept" if fn().ok else "reject"
    except Exception:
        return "reject"


def test_vector_file_is_the_shared_copy() -> None:
    normalized = RAW.replace("\r\n", "\n").replace("\r", "\n").encode("utf-8")
    assert hashlib.sha256(normalized).hexdigest() == VECTOR_SHA256
    assert VECTORS["vector_schema"] == "vera.dataset.edge-conformance.v1"


@pytest.mark.parametrize("vector", CASES, ids=[case["case_id"] for case in CASES])
def test_edge_vector(vector: dict[str, Any]) -> None:
    kind = vector["kind"]
    if kind == "bundle":
        actual = _verdict(lambda: verify_dataset_v1_bundle(vector["bundle"]))
    elif kind == "receipt":
        actual = _verdict(lambda: verify_dataset_v1_receipt(vector["receipt"]))
    else:
        files = [
            {
                "path_rel": item["path_rel"],
                "source": [base64.b64decode(item["content_base64"])],
            }
            for item in vector["files"]
        ]
        actual = _verdict(
            lambda: asyncio.run(
                verify_dataset_v1_sources(bundle=vector["bundle"], files=files)
            )
        )
    assert actual == vector["expect"]

"""Resolution states that contradict the evidence (internal).

Only well-formed evidence that contradicts the request or another observation is a
contradiction; malformed, unusable or unavailable evidence never is. The builders,
validation's current interpretation and policy all use these predicates.

- The message Mirror resolver and the Dataset and Ingest profiles report malformed
  input as ``unavailable``; their ``conflict`` is a contradiction. A saved report that
  records Mirror or profile ``invalid`` was built from malformed input.
- An authorized Core read is ``invalid`` only for a locator, disclosure or network
  mismatch. A saved report does not record why, so ``invalid`` stays a contradiction.
- The Explorer resolvers report malformed responses as ``unavailable``. A saved public
  ``invalid`` cannot be told apart from a mismatch, so it stays a contradiction.
"""

from collections.abc import Mapping


def _contradicts(status: object) -> bool:
    return status in ("conflict", "invalid")


def _field(resolution: object, key: str) -> object:
    if isinstance(resolution, Mapping):
        return resolution.get(key)
    return getattr(resolution, key, None)


def public_resolution_contradiction_v1(resolution: object) -> bool:
    """Public triangulation: public record, publication disclosure or Mirror."""
    return (
        _contradicts(_field(resolution, "public_record"))
        or _contradicts(_field(resolution, "publication_disclosure"))
        or _field(resolution, "hedera_mirror") == "conflict"
    )


def authorized_resolution_contradiction_v1(resolution: object, profile_status: object) -> bool:
    """Authorized triangulation: authorized Core read, Mirror, or the private profile record."""
    return (
        _field(resolution, "authorized_core") == "invalid"
        or _field(resolution, "hedera_mirror") == "conflict"
        or profile_status == "conflict"
    )


def execution_mirror_contradiction_v1(mirror_status: object) -> bool:
    """Resolved execution triangulation: a Mirror conflict only.

    The execution Mirror resolver reports a malformed response as ``invalid``, which
    leaves the evidence unestablished (incomplete), never contradicted.
    """
    return mirror_status == "conflict"

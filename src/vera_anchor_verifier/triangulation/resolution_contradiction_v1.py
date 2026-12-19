"""Resolution states that contradict the evidence (internal).

Since 0.4.0 the triangulation aggregate is ``conflict`` for each of them, in the
builders, in validation's current interpretation and in policy alike. An
``invalid`` public record, publication disclosure or authorized Core read is
evidence that cannot describe the requested subject. The message Mirror resolver
reports a malformed or failed response as ``unavailable``, never ``invalid``; its
``invalid`` means the evidence's own transaction reference is malformed, and its
``conflict`` means well-formed Mirror data contradicts the evidence.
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
        or _contradicts(_field(resolution, "hedera_mirror"))
    )


def authorized_resolution_contradiction_v1(resolution: object, profile_status: object) -> bool:
    """Authorized triangulation: authorized Core read, Mirror, or the private profile record."""
    return (
        _field(resolution, "authorized_core") == "invalid"
        or _contradicts(_field(resolution, "hedera_mirror"))
        or _contradicts(profile_status)
    )


def execution_mirror_contradiction_v1(mirror_status: object) -> bool:
    """Resolved execution triangulation: a Mirror conflict only.

    The execution Mirror resolver reports a malformed response as ``invalid``, which
    leaves the evidence unestablished (incomplete), never contradicted.
    """
    return mirror_status == "conflict"

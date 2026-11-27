"""Threshold-signature policy primitives.

The module models a small threshold-signature approval flow.  A share is a
mapping with a participant identifier, a scalar value, a public commitment
and the message the share was produced for.  A policy describes how many
shares are required and which checks the approval flow must perform.

The implementation is intentionally self contained and uses only the Python
standard library.
"""

from __future__ import annotations

import hashlib
from typing import Any, Iterable


def _commitment(participant: str, value: str) -> str:
    """Return the public commitment for one participant's share value."""
    material = f"{participant}:{value}".encode("utf-8")
    return "c-" + hashlib.sha256(material).hexdigest()[:16]


def _signature(message: str, shares: Iterable[dict]) -> str:
    """Derive a deterministic signature identifier from the selected shares."""
    material = message + "|" + "|".join(
        f"{item['participant']}={item['value']}"
        for item in sorted(shares, key=lambda item: item["participant"])
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def parse_share(share: Any) -> dict:
    """Normalize a share into a mapping.

    A share may be supplied as a mapping or as a colon separated string in
    the form ``participant:value:commitment:message``.  The message part is
    optional for callers that only need to inspect identity and commitment.
    """
    if isinstance(share, str):
        parts = share.split(":", 3)
        if len(parts) < 3:
            raise ValueError("share must contain participant, value and commitment")
        participant, value, commitment = parts[0], parts[1], parts[2]
        return {
            "participant": participant,
            "value": value,
            "commitment": commitment,
            "message": parts[3] if len(parts) == 4 else None,
        }

    if isinstance(share, dict):
        return {
            "participant": share["participant"],
            "value": share["value"],
            "commitment": share["commitment"],
            "message": share.get("message"),
        }

    raise TypeError("share must be a string or a mapping")


def check_share(share: Any, commitment: str) -> bool:
    """Return whether a share matches the supplied public commitment.

    Both the commitment carried by the share and the commitment supplied by
    the caller must match the full value derived from the participant and the
    share value.  Prefix-only comparisons are not sufficient: a forged
    commitment can reuse the leading characters of the genuine one.
    """
    parsed = parse_share(share)
    expected = _commitment(parsed["participant"], parsed["value"])
    return parsed["commitment"] == expected and commitment == expected


def check_distinct(shares: Iterable[Any]) -> bool:
    """Return whether all supplied shares come from distinct participants."""
    parsed = [parse_share(share) for share in shares]
    participants = [item["participant"] for item in parsed]
    return len(participants) == len(set(participants))


def count_valid(shares: Iterable[Any], threshold: int) -> int:
    """Count the shares that can contribute to an approval.

    A share contributes at most once: it must carry a valid commitment and
    must come from a participant that has not already been counted.  At most
    ``threshold`` contributing shares are counted.
    """
    if not isinstance(threshold, int) or isinstance(threshold, bool) or threshold <= 0:
        return 0

    seen: set[Any] = set()
    total = 0
    for share in shares:
        try:
            parsed = parse_share(share)
        except (KeyError, TypeError, ValueError):
            continue

        participant = parsed["participant"]
        if participant in seen:
            continue

        expected = _commitment(participant, parsed["value"])
        if parsed["commitment"] != expected:
            continue

        seen.add(participant)
        total += 1
        if total >= threshold:
            break

    return total


def check_message(share: Any, message: str) -> bool:
    """Return whether a share is bound to the requested message."""
    try:
        parsed = parse_share(share)
    except (KeyError, TypeError, ValueError):
        return False
    return parsed["message"] == message


def _policy_threshold(policy: Any) -> int | None:
    """Return the threshold declared by the policy, or ``None`` if unusable."""
    if not isinstance(policy, dict):
        return None
    value = policy.get("threshold")
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        return None
    return value


def combine(shares: Iterable[Any], message: str, threshold: int, policy: dict) -> dict:
    """Combine shares into a threshold signature result.

    The threshold is always taken from ``policy``; the ``threshold`` argument
    is accepted for backwards compatibility and deliberately ignored so that a
    request cannot lower the approval bar.  A share contributes only when its
    commitment is valid, it is bound to ``message`` and its participant has not
    already contributed.  The result is a mapping with ``ok`` set to true on
    success and a deterministic ``signature`` identifier.  On failure the
    mapping contains ``ok`` set to false and an ``error`` code.
    """
    required = _policy_threshold(policy)
    if required is None:
        return {"ok": False, "error": "invalid_policy"}

    parsed: list[dict] = []
    for share in shares:
        try:
            parsed.append(parse_share(share))
        except (KeyError, TypeError, ValueError):
            continue

    if not parsed:
        return {
            "ok": False,
            "error": "no_shares",
            "count": 0,
            "participants": [],
        }

    seen: set[Any] = set()
    selected: list[dict] = []
    for item in parsed:
        participant = item["participant"]
        if participant in seen:
            continue

        expected = _commitment(participant, item["value"])
        if item["commitment"] != expected:
            continue
        if item["message"] != message:
            continue

        seen.add(participant)
        selected.append(item)

    participants = [item["participant"] for item in selected]
    if len(selected) < required:
        return {
            "ok": False,
            "error": "insufficient_shares",
            "count": len(selected),
            "participants": participants,
        }

    return {
        "ok": True,
        "signature": _signature(message, selected),
        "threshold": required,
        "participants": participants,
    }


def validate_policy(policy: dict) -> list[str]:
    """Return the list of problems found in a threshold policy."""
    issues: list[str] = []

    if _policy_threshold(policy) is None:
        issues.append("invalid_threshold")

    if not policy.get("require_validity", False):
        issues.append("validity_check_missing")

    if policy.get("allow_duplicates", True):
        issues.append("duplicates_allowed")

    return issues


def sign_batch(requests: Iterable[dict], policy: dict) -> dict:
    """Process a sequence of signing requests.

    Each request is evaluated independently: shares collected for one request
    never carry over to another, and every request is checked against the
    policy threshold.
    """
    results = []
    for request in requests:
        results.append(
            combine(
                request.get("shares", []),
                request.get("message"),
                request.get("threshold"),
                policy,
            )
        )

    return {"results": results}
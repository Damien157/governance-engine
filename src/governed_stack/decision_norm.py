"""Fail-closed normalisation of gate decision strings.

The gates speak four decision strings:

``ALLOW``            a ``GovernedStack.govern`` envelope that may proceed
``ALLOW_CANDIDATE``  a ``BioPolicyResult`` that passed the structural screen
``REVIEW``           a human must look
``BLOCK``            refused

A decision that arrives as ``"block"``, ``" BLOCK"`` or ``"Block"`` is not
``== "BLOCK"``. Every exact compare then reads it as *not blocked*, so a
spelling slip loosens the gate. This module is the one place that decides what
a decision string means, and it only ever errs toward ``BLOCK``: for any input,
the canonical result is at least as strict as the raw value (and at least as
strict as the pre-normaliser idioms this module replaced).

* ``BLOCK`` is the only value whose spelling is forgiven. Surrounding
  whitespace and letter case are ignored, so a mis-spelled denial stays a
  denial.
* ``ALLOW``, ``ALLOW_CANDIDATE`` and ``REVIEW`` are honoured **only** when
  spelled exactly. ``REVIEW`` is looser than ``BLOCK`` (a human can approve
  it), so a mis-spelled review (``"review"``, ``" review"``, ``"REVIEW "``)
  is not trusted and becomes ``BLOCK``, matching how ``ALLOW`` is already
  treated. This is the same rule as the pre-normaliser idiom
  ``x if x in ("BLOCK", "REVIEW") else "BLOCK"``.
* anything else (unknown word, empty string, ``None``, a non-string) becomes
  ``BLOCK`` with ``ok=False`` so callers can record why.

This is a normaliser, not a policy: it never decides ALLOW, it only refuses to
read a malformed decision as one.
"""
from __future__ import annotations

from typing import Any, Tuple

ALLOW = "ALLOW"
ALLOW_CANDIDATE = "ALLOW_CANDIDATE"
REVIEW = "REVIEW"
BLOCK = "BLOCK"

#: Every decision string the gates produce.
CANONICAL_DECISIONS = frozenset({ALLOW, ALLOW_CANDIDATE, REVIEW, BLOCK})

#: Decisions that loosen a gate, or that a human can later open. Only an
#: exact spelling is honoured. BLOCK is the exception: any spelling of
#: BLOCK is BLOCK.
_EXACT_ONLY = frozenset({ALLOW, ALLOW_CANDIDATE, REVIEW})

#: Strictest last. ``ALLOW_CANDIDATE`` is a bio-policy pass that the stack
#: decision still has to confirm, so it ranks just above plain ``ALLOW``.
SEVERITY = {ALLOW: 0, ALLOW_CANDIDATE: 1, REVIEW: 2, BLOCK: 3}

#: Reason appended to a result whose decision was not a known value.
UNKNOWN_DECISION_REASON = "decision:unknown_value_normalised_to_block"

#: Error code for the same case (used only when the result has no code yet, so
#: a hard-block code such as ``GOV_BIO_DUAL_USE`` is never overwritten).
UNKNOWN_DECISION_ERROR = "GOV_DECISION_INVALID"


def normalize_decision(value: Any) -> Tuple[str, bool]:
    """Return ``(canonical_decision, ok)``.

    ``ok`` is False when ``value`` was not a recognised decision, in which case
    the canonical value is ``"BLOCK"``. ``REVIEW`` counts as recognised only
    when spelled exactly ``"REVIEW"``.
    """
    if not isinstance(value, str):
        return BLOCK, False
    stripped = value.strip()
    upper = stripped.upper()
    if upper in CANONICAL_DECISIONS:
        if upper in _EXACT_ONLY and value != upper:
            return BLOCK, False
        return upper, True
    return BLOCK, False


def canonical_decision(value: Any) -> str:
    """The canonical decision for ``value`` (``BLOCK`` if unknown)."""
    return normalize_decision(value)[0]


def is_block(value: Any) -> bool:
    """True for BLOCK in any spelling *and* for any unknown / malformed value."""
    return normalize_decision(value)[0] == BLOCK


def is_review(value: Any) -> bool:
    """True only for an exactly spelled REVIEW."""
    d, ok = normalize_decision(value)
    return ok and d == REVIEW


def is_allow(value: Any) -> bool:
    """True only for an exactly spelled ALLOW."""
    d, ok = normalize_decision(value)
    return ok and d == ALLOW


def is_allow_candidate(value: Any) -> bool:
    """True only for an exactly spelled ALLOW_CANDIDATE."""
    d, ok = normalize_decision(value)
    return ok and d == ALLOW_CANDIDATE


def tighten(*values: Any) -> str:
    """Strictest of the given decisions; unknown values count as BLOCK.

    ``tighten()`` with no arguments is ``BLOCK`` (nothing to allow on).
    """
    if not values:
        return BLOCK
    return max((canonical_decision(v) for v in values), key=SEVERITY.__getitem__)


def denial(value: Any) -> str:
    """``REVIEW`` only if ``value`` is spelled exactly ``"REVIEW"``, else ``BLOCK``.

    For callers that hold a denial and must record BLOCK or REVIEW only.
    A stray ALLOW, a mis-spelled review (``"review"``, ``" review"``,
    ``"REVIEW "``), or anything unknown is recorded as BLOCK. This is the
    same rule as the pre-normaliser idiom
    ``x if x in ("BLOCK", "REVIEW") else "BLOCK"``.
    """
    return REVIEW if value == REVIEW else BLOCK


__all__ = [
    "ALLOW",
    "ALLOW_CANDIDATE",
    "BLOCK",
    "CANONICAL_DECISIONS",
    "REVIEW",
    "SEVERITY",
    "UNKNOWN_DECISION_ERROR",
    "UNKNOWN_DECISION_REASON",
    "canonical_decision",
    "denial",
    "is_allow",
    "is_allow_candidate",
    "is_block",
    "is_review",
    "normalize_decision",
    "tighten",
]

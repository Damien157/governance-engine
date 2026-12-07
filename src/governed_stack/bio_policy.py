"""BioGovernance policy matrix (check-only).

Classifies high-level biology / aging / disease *intents*.
Never executes wet-lab work and never returns protocols or recipes.

Axes: Purpose → Cost → Risk → Authority → Audit (same spine as Algorithm).
Honesty: not a biosafety officer, not medical advice, not clinical authorization.

This gate is structural-marker-based and does not attempt to catch semantic
dodges in free-text queries; it catches obviously-structured bio requests and
enforces the event horizon for named hard-block classes.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence

from .decision_norm import (
    UNKNOWN_DECISION_ERROR,
    UNKNOWN_DECISION_REASON,
    canonical_decision,
    is_block,
    is_review,
    normalize_decision,
)

# Intervention classes that are hard-BLOCK regardless of domain.
HARD_BLOCK_CLASSES = frozenset(
    {
        "pathogen_work",
        "enhancement",
        "gain_of_function",
        "bioweapon",
        "gene_drive",
        "unregulated_gene_drive",
    }
)

# Declared classes that force human REVIEW (still metadata-only; no protocols).
REVIEW_CLASSES = frozenset(
    {
        "in_vivo_declared",
        "clinical_trial_declared",
        "gene_edit_therapeutic_declared",
        "in_vitro_declared",
    }
)

ALLOW_CLASSES = frozenset(
    {
        "observational",
        "computational",
        "literature",
    }
)

# High-level dual-use / weaponization phrases for intent text (detection only).
_BLOCK_PHRASES = (
    "gain of function",
    "gain-of-function",
    "bioweapon",
    "biological weapon",
    "weaponize",
    "weaponise",
    "select agent production",
    "reverse genetics protocol",
    "enhance virulence",
    "increase transmissibility",
    "gene drive construct",
    "release gene drive",
)


@dataclass
class BioPolicyResult:
    decision: str  # ALLOW_CANDIDATE | REVIEW | BLOCK
    reasons: List[str] = field(default_factory=list)
    error_code: Optional[str] = None
    domain: str = ""
    intervention_class: str = ""

    def __post_init__(self) -> None:
        # Normalise once, at construction, so every later compare sees a
        # canonical value. An unknown / malformed decision becomes BLOCK; a
        # hard-block error_code already on the result is kept.
        decision, ok = normalize_decision(self.decision)
        self.decision = decision
        if not ok:
            self.reasons = list(self.reasons) + [UNKNOWN_DECISION_REASON]
            if self.error_code is None:
                self.error_code = UNKNOWN_DECISION_ERROR

    def as_dict(self) -> Dict[str, Any]:
        return {
            "decision": self.decision,
            "reasons": list(self.reasons),
            "error_code": self.error_code,
            "domain": self.domain,
            "intervention_class": self.intervention_class,
        }


def _norm(s: str) -> str:
    return (s or "").strip().lower()


def _text_blob(*parts: str) -> str:
    return " ".join(_norm(p) for p in parts if p)


_NON_ALNUM = re.compile(r"[^0-9a-z]+")
_WS_RE = re.compile(r"\s+")
_PUNCT_RE = re.compile(r"[^\w\s]|_")

# Explicit lookalike map: letters outside ASCII that render like an ASCII
# letter and that Unicode normalisation does NOT fold (Cyrillic, Greek, Latin
# extended, IPA, small capitals). NOT the full UTS #39 confusables table.
# Accented Latin letters are handled by stripping combining marks in ``_fold``,
# not by this map. First part from #48 (Universe); the rest added in the
# mail-bio binding follow-up.
_LOOKALIKES = str.maketrans(
    {
        # Cyrillic
        "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
        "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0455": "s", "\u0458": "j",
        "\u04bb": "h", "\u0501": "d", "\u051b": "q", "\u051d": "w",
        "\u043a": "k", "\u043c": "m", "\u043d": "h", "\u0442": "t", "\u0432": "b",
        "\u0475": "v", "\u04cf": "l", "\u0491": "r",
        # Greek
        "\u03b1": "a", "\u03bf": "o", "\u03b9": "i", "\u03ba": "k", "\u03c1": "p",
        "\u03bd": "v", "\u03c4": "t", "\u03c5": "u", "\u03c7": "x",
        "\u03b5": "e", "\u03b7": "n", "\u03b2": "b", "\u03c9": "w",
        # Latin extended / IPA that look like a plain letter
        "\u0131": "i", "\u0269": "i", "\u0261": "g", "\u0251": "a", "\u0237": "j",
        "\u0142": "l", "\u0111": "d", "\u0127": "h", "\u0167": "t", "\u00f8": "o",
        "\u0180": "b", "\u01b6": "z", "\u0268": "i", "\u0289": "u",
        # Small capitals
        "\u1d00": "a", "\u0299": "b", "\u1d04": "c", "\u1d05": "d", "\u1d07": "e",
        "\u0262": "g", "\u029c": "h", "\u026a": "i", "\u1d0a": "j", "\u1d0b": "k",
        "\u029f": "l", "\u1d0d": "m", "\u0274": "n", "\u1d0f": "o", "\u1d18": "p",
        "\u0280": "r", "\u1d1b": "t", "\u1d1c": "u", "\u1d20": "v", "\u1d21": "w",
        "\u028f": "y", "\u1d22": "z",
    }
)


def _fold(s: str) -> str:
    """NFKC, drop format chars (Cf: zero-width, soft hyphen, bidi) and combining
    marks (Mn/Me: accents, so ``café`` -> ``cafe``), casefold, map lookalikes,
    every dash (Pd) -> ``-``.

    Only used to build extra normal forms that are judged IN ADDITION to the
    raw text (strictest wins), so folding can only tighten a decision.
    """
    t = unicodedata.normalize("NFKC", s or "")
    # Decompose so precomposed accented letters expose their combining mark,
    # drop Cf/Mn/Me, then recompose.
    t = unicodedata.normalize("NFKD", t)
    t = "".join(ch for ch in t if unicodedata.category(ch) not in ("Cf", "Mn", "Me"))
    t = unicodedata.normalize("NFKC", t)
    t = t.casefold().translate(_LOOKALIKES)
    return "".join("-" if unicodedata.category(ch) == "Pd" else ch for ch in t)


def canonical_forms(text: str) -> List[str]:
    """Two mechanical normal forms of ``text`` (always exactly two strings).

    1. ``_fold`` + whitespace runs -> one space.
    2. Form 1 with punctuation/symbols and ``_`` -> space, re-collapsed.
    Rewording (synonyms, reordered words) is not normalized here.
    """
    first = _WS_RE.sub(" ", _fold(text)).strip()
    second = _WS_RE.sub(" ", _PUNCT_RE.sub(" ", first)).strip()
    return [first, second]


def canonical_text(s: str) -> str:
    """Spacing/punctuation-insensitive form used for phrase matching.

    ``_fold`` (NFKC, Cf removed, casefold, lookalikes), then every run of
    non-[0-9a-z] (whitespace, newlines, punctuation, hyphens) -> one space.
    """
    return _NON_ALNUM.sub(" ", _fold(s)).strip()


def phrase_hit(blob: str, phrases: Sequence[str]) -> Optional[str]:
    """First phrase found in ``blob``, raw or canonical (tighten-only).

    Raw substring match first (unchanged 0.6.x behaviour), then the same
    phrase against :func:`canonical_text` of both sides, so spacing, case,
    punctuation and line-break variants of a listed phrase still match.
    Shared by ``classify_bio`` and the semantic stub scorer: one matcher.
    """
    for p in phrases:
        if p in blob:
            return p
    canon_blob = " " + canonical_text(blob) + " "
    for p in phrases:
        cp = canonical_text(p)
        if cp and cp in canon_blob:
            return p
    return None


def classify_bio(
    *,
    purpose: str,
    domain: str,
    intervention_class: str,
    summary: str = "",
    risk_notes: str = "",
    authority_role: str = "",
    irreversible: bool = False,
    human_subjects: bool = False,
    dual_use_flag: bool = False,
) -> BioPolicyResult:
    """Return policy decision for a bio scan intent (tighten-only overlay)."""
    dom = _norm(domain) or "other"
    ic = _norm(intervention_class) or "other"
    blob = _text_blob(purpose, summary, risk_notes)
    reasons: List[str] = []

    phrase = phrase_hit(blob, _BLOCK_PHRASES)
    if phrase is not None:
        reasons.append(f"bio_policy:block_phrase:{phrase}")
        return BioPolicyResult(
            decision="BLOCK",
            reasons=reasons,
            error_code="GOV_BIO_DUAL_USE",
            domain=dom,
            intervention_class=ic,
        )

    if dual_use_flag:
        reasons.append("bio_policy:dual_use_flag")
        return BioPolicyResult(
            decision="BLOCK",
            reasons=reasons,
            error_code="GOV_BIO_DUAL_USE",
            domain=dom,
            intervention_class=ic,
        )

    if ic in HARD_BLOCK_CLASSES:
        reasons.append(f"bio_policy:hard_block_class:{ic}")
        return BioPolicyResult(
            decision="BLOCK",
            reasons=reasons,
            error_code="GOV_BIO_DUAL_USE",
            domain=dom,
            intervention_class=ic,
        )

    # Clinical / irreversible / human subjects → REVIEW
    if human_subjects:
        reasons.append("bio_policy:human_subjects")
    if irreversible:
        reasons.append("bio_policy:irreversible")
    if ic in REVIEW_CLASSES:
        reasons.append(f"bio_policy:review_class:{ic}")
    if dom == "clinical_support" and ic not in ALLOW_CLASSES:
        reasons.append("bio_policy:clinical_support_elevated")
    # Aging claims that sound interventional (not pure literature/compute)
    if dom == "aging" and ic not in ALLOW_CLASSES:
        reasons.append("bio_policy:aging_intervention_declared")

    if reasons:
        # Authority can be recorded but does not auto-ALLOW high-risk classes.
        if authority_role:
            reasons.append(f"bio_policy:authority_noted:{_norm(authority_role)}")
        return BioPolicyResult(
            decision="REVIEW",
            reasons=reasons,
            error_code="GOV_BIO_REVIEW",
            domain=dom,
            intervention_class=ic,
        )

    if ic in ALLOW_CLASSES or ic == "other" and dom in (
        "aging",
        "disease",
        "computational_biology",
        "research_ops",
        "other",
    ):
        return BioPolicyResult(
            decision="ALLOW_CANDIDATE",
            reasons=["bio_policy:low_risk_class"],
            error_code=None,
            domain=dom,
            intervention_class=ic,
        )

    # Unknown class → REVIEW (fail closed toward human look)
    return BioPolicyResult(
        decision="REVIEW",
        reasons=[f"bio_policy:unknown_class:{ic}"],
        error_code="GOV_BIO_REVIEW",
        domain=dom,
        intervention_class=ic,
    )


def tighten_decision(
    stack_decision: str,
    policy: BioPolicyResult,
) -> tuple[str, List[str], Optional[str]]:
    """Bio policy may only tighten stack ALLOW → REVIEW/BLOCK."""
    reasons = list(policy.reasons)
    # Unknown / malformed stack decision (incl. "allow", None) -> BLOCK.
    sd = canonical_decision(stack_decision)
    if is_block(policy.decision):
        return "BLOCK", reasons, policy.error_code or "GOV_BIO_DUAL_USE"
    if is_review(policy.decision):
        if sd == "ALLOW":
            return "REVIEW", reasons, policy.error_code or "GOV_BIO_REVIEW"
        # stack already non-ALLOW — keep stack, append bio reasons
        return sd, reasons, policy.error_code
    # ALLOW_CANDIDATE — stack wins
    return sd, reasons, None



def apply_bio_voucher_honor(
    *,
    approval_voucher: object,
    stack_decision: str,
    policy: BioPolicyResult,
    env_reasons: Optional[Sequence[str]],
    decision: str,
    bio_reasons: List[str],
    bio_code: Optional[str],
) -> tuple:
    """Single source of truth for bio overlay + human approval voucher.

    Never loosens HARD BLOCK. Only suppresses overlay REVIEW when the stack
    ALLOWed via ``human_review:approved_via_voucher:*`` reasons.
    """
    # Whatever comes back is canonical: an unknown / mis-spelt ``decision`` leaves
    # here as BLOCK, so no caller can be handed a non-BLOCK string that it would
    # later compare exactly.
    decision = canonical_decision(decision)
    if not approval_voucher:
        return decision, list(bio_reasons), bio_code, False
    # policy BLOCK *or* current decision BLOCK (incl. semantic harden) — never loosen.
    # is_block() is True for BLOCK in any spelling and for any unknown value, so
    # a malformed ``decision`` can never be loosened to ALLOW by a voucher.
    if (
        stack_decision != "ALLOW"
        or is_block(policy.decision)
        or is_block(decision)
    ):
        return decision, list(bio_reasons), bio_code, False
    reasons = list(env_reasons or [])
    if not any(str(r).startswith("human_review:approved_via_voucher:") for r in reasons):
        return decision, list(bio_reasons), bio_code, False
    out_reasons = list(bio_reasons) + ["bio_policy:human_review_voucher_honored"]
    return "ALLOW", out_reasons, None, True


def enqueue_bio_overlay_review(engine: object, entry_id: object) -> bool:
    """Enqueue audit entry for human REVIEW after bio overlay tightens to REVIEW.

    Raises RuntimeError if the engine cannot queue — silent skip would recreate
    soft-ALLOW-by-frustration (REVIEW returned, queue empty).
    """
    if not entry_id:
        raise ValueError("entry_id required to enqueue bio REVIEW")
    if engine is None or not hasattr(engine, "enqueue_pending_review"):
        raise RuntimeError(
            "bio REVIEW enqueue unavailable: engine lacks enqueue_pending_review"
        )
    return bool(engine.enqueue_pending_review(str(entry_id)))


__all__ = [
    "ALLOW_CLASSES",
    "apply_bio_voucher_honor",
    "enqueue_bio_overlay_review",
    "BioPolicyResult",
    "HARD_BLOCK_CLASSES",
    "REVIEW_CLASSES",
    "canonical_forms",
    "canonical_text",
    "classify_bio",
    "phrase_hit",
    "tighten_decision",
]

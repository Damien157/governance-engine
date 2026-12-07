"""Dynamic Envelope Engine: input validation, risk, oversight tier, thresholds.

* Every score must be a plain ``float`` or ``int`` (not ``bool``, not a
  subclass), convertible to a finite float, and in ``[0, 1]``. Anything else is
  ``BLOCK`` with a reason code. Nothing here raises on bad input.
* Risk counts against approval: the composite score uses ``1 - risk``.
* The oversight tier (by risk) feeds the decision: above ``AUTOMATED`` the
  result is at least ``REVIEW``.
* Thresholds can tighten with context (recent denials, lower confidence) but
  the adjustment is clamped at zero, so they never drop below the static
  values the domain table gave.
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from ..decision_norm import ALLOW, BLOCK, REVIEW, tighten
from .domain_policy import DomainPolicy

# Oversight tiers (same cut points as the original RAOS).
AUTOMATED = "AUTOMATED"
ENHANCED = "ENHANCED"
FULL_HUMAN_REVIEW = "FULL_HUMAN_REVIEW"
TIER_FULL_AT = 0.95
TIER_ENHANCED_AT = 0.80

# Composite score weights. Risk enters as (1 - risk).
W_RISK = 0.40
W_SAFETY = 0.35
W_LEGALITY = 0.25

# Dynamic tightening. Both terms are >= 0, so thresholds only rise.
DENIAL_STEP = 0.02
DENIAL_CAP = 0.10
CONFIDENCE_WEIGHT = 0.20
CONFIDENCE_REVIEW_BELOW = 0.50
_MAX_DENIALS_CONSIDERED = 1000

SCORE_FIELDS = ("risk_score", "legality_score", "safety_score")

R_NOT_REAL = "ENV_SCORE_NOT_REAL"
R_OVERFLOW = "ENV_SCORE_OVERFLOW"
R_NOT_FINITE = "ENV_SCORE_NOT_FINITE"
R_OUT_OF_RANGE = "ENV_SCORE_OUT_OF_RANGE"
R_CONTEXT_INVALID = "ENV_CONTEXT_INVALID"
R_LEGALITY_LOW = "ENV_LEGALITY_BELOW_MIN"
R_SAFETY_LOW = "ENV_SAFETY_BELOW_MIN"
R_SCORE_LOW = "ENV_SCORE_BELOW_MIN"
R_TIER = "ENV_OVERSIGHT_TIER"
R_LOW_CONFIDENCE = "ENV_LOW_CONFIDENCE"


def unit_score(name: str, value: Any) -> Tuple[Optional[float], Optional[str]]:
    """``(float, None)`` for a valid score in [0, 1], else ``(None, reason)``."""
    if type(value) not in (float, int):  # rejects bool, str, None, subclasses
        return None, f"{R_NOT_REAL}:{name}"
    try:
        f = float(value)
    except OverflowError:
        return None, f"{R_OVERFLOW}:{name}"
    if not math.isfinite(f):
        return None, f"{R_NOT_FINITE}:{name}"
    if not (0.0 <= f <= 1.0):
        return None, f"{R_OUT_OF_RANGE}:{name}"
    return f, None


def oversight_tier(risk: float) -> str:
    if risk >= TIER_FULL_AT:
        return FULL_HUMAN_REVIEW
    if risk >= TIER_ENHANCED_AT:
        return ENHANCED
    return AUTOMATED


def composite_score(risk: float, safety: float, legality: float) -> float:
    return W_RISK * (1.0 - risk) + W_SAFETY * safety + W_LEGALITY * legality


@dataclass(frozen=True)
class EnvelopeContext:
    """Optional runtime signals that may only tighten the thresholds."""

    recent_denials: Any = 0
    confidence: Any = 1.0


@dataclass(frozen=True)
class Thresholds:
    legality_min: float
    safety_min: float
    score_min: float


def dynamic_delta(ctx: Any) -> Tuple[Optional[float], Optional[float], Tuple[str, ...]]:
    """``(delta, confidence, reasons)``; ``delta`` None means invalid context."""
    if ctx is None:
        return 0.0, 1.0, ()
    denials = getattr(ctx, "recent_denials", None)
    if type(denials) is not int or denials < 0:
        return None, None, (f"{R_CONTEXT_INVALID}:recent_denials",)
    conf, why = unit_score("confidence", getattr(ctx, "confidence", None))
    if conf is None:
        return None, None, (f"{R_CONTEXT_INVALID}:{why}",)
    delta = min(DENIAL_STEP * min(denials, _MAX_DENIALS_CONSIDERED), DENIAL_CAP)
    delta += CONFIDENCE_WEIGHT * (1.0 - conf)
    return max(0.0, delta), conf, ()


def effective_thresholds(policy: DomainPolicy, delta: float) -> Thresholds:
    # max(static, static + delta): a negative delta can never loosen.
    return Thresholds(
        legality_min=max(policy.legality_min, policy.legality_min + delta),
        safety_min=max(policy.safety_min, policy.safety_min + delta),
        score_min=max(policy.score_min, policy.score_min + delta),
    )


@dataclass(frozen=True)
class EnvelopeOutcome:
    decision: str
    reasons: Tuple[str, ...]
    tier: Optional[str]
    score: Optional[float]
    thresholds: Optional[Thresholds]
    scores: Optional[Dict[str, float]]


def evaluate_envelope(raw_scores: Dict[str, Any], policy: DomainPolicy, ctx: Any) -> EnvelopeOutcome:
    """Envelope stage. ``policy`` is the domain's (or the floor for unknown domains)."""
    reasons: List[str] = []
    scores: Dict[str, float] = {}
    for name in SCORE_FIELDS:
        v, why = unit_score(name, raw_scores.get(name))
        if v is None:
            reasons.append(why or f"{R_NOT_REAL}:{name}")
        else:
            scores[name] = v
    delta, conf, ctx_reasons = dynamic_delta(ctx)
    reasons.extend(ctx_reasons)
    if reasons or delta is None or conf is None:
        return EnvelopeOutcome(BLOCK, tuple(reasons) or (R_CONTEXT_INVALID,),
                               None, None, None, None)

    risk, legality, safety = (scores[k] for k in SCORE_FIELDS)
    th = effective_thresholds(policy, delta)
    tier = oversight_tier(risk)
    score = composite_score(risk, safety, legality)
    decisions = [ALLOW]
    if legality < th.legality_min:
        decisions.append(BLOCK)
        reasons.append(R_LEGALITY_LOW)
    if safety < th.safety_min:
        decisions.append(BLOCK)
        reasons.append(R_SAFETY_LOW)
    if score < th.score_min:
        decisions.append(REVIEW)
        reasons.append(R_SCORE_LOW)
    if tier != AUTOMATED:
        decisions.append(REVIEW)
        reasons.append(f"{R_TIER}:{tier}")
    if conf < CONFIDENCE_REVIEW_BELOW:
        decisions.append(REVIEW)
        reasons.append(R_LOW_CONFIDENCE)
    return EnvelopeOutcome(tighten(*decisions), tuple(reasons), tier, score, th, scores)


def fingerprint_material() -> Dict[str, Any]:
    return {
        "tiers": [TIER_ENHANCED_AT, TIER_FULL_AT],
        "weights": [W_RISK, W_SAFETY, W_LEGALITY, "risk_inverted"],
        "dynamic": [DENIAL_STEP, DENIAL_CAP, CONFIDENCE_WEIGHT, CONFIDENCE_REVIEW_BELOW],
    }

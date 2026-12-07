"""Dynamic Envelope Engine: input validation, risk, oversight tier, thresholds.

* Every score must be a plain ``float`` or ``int`` (not ``bool``, not a
  subclass), convertible to a finite float, and in ``[0, 1]``. Anything else is
  ``BLOCK`` with a reason code. Nothing here raises on bad input.
* ``risk_score`` is real risk (higher is more dangerous) and counts against
  approval: the composite score uses ``1 - effective_risk``.
* Optional ``confidence_score`` (higher is safer / more likely to succeed) is
  converted at input to ``1 - confidence_score``. The engine never infers
  which meaning a field has.
* If both are present, ``effective_risk = max(risk_score, 1 - confidence_score)``
  (the stricter of the two). A reason is recorded when they disagree by more
  than ``RISK_CONF_DISAGREE_AT``. If neither is present, the result is BLOCK.
  If exactly one is present, that one is used.
* The oversight tier (by effective risk) feeds the decision: above
  ``AUTOMATED`` the result is at least ``REVIEW``.
* Thresholds can tighten with context (recent denials, or a lower
  ``EnvelopeContext.confidence`` — a separate runtime signal, not the
  proposal's ``confidence_score``) but the adjustment is clamped at zero, so
  they never drop below the static values the domain table gave.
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

# legality and safety are always required. risk_score and confidence_score
# are resolved separately (at least one must be present).
SCORE_FIELDS = ("legality_score", "safety_score")

# When both risk and confidence are supplied, a gap above this (comparing
# risk_score with 1 - confidence_score) is recorded. It does not itself
# change the decision: the stricter effective risk already does.
RISK_CONF_DISAGREE_AT = 0.25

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
R_RISK_OR_CONFIDENCE_REQUIRED = "ENV_RISK_OR_CONFIDENCE_REQUIRED"
R_RISK_CONF_DISAGREE = "ENV_RISK_CONFIDENCE_DISAGREE"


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


def resolve_effective_risk(raw: Dict[str, Any]) -> Tuple[Optional[float], Tuple[str, ...], Dict[str, float]]:
    """Resolve ``effective_risk`` from optional ``risk_score`` / ``confidence_score``.

    A field is used only when its key is present in ``raw``. A present but
    invalid value is a BLOCK reason. ``None`` as the first result means the
    envelope must BLOCK.
    """
    reasons: List[str] = []
    parsed: Dict[str, float] = {}
    risk_v: Optional[float] = None
    conf_v: Optional[float] = None
    if "risk_score" in raw:
        v, why = unit_score("risk_score", raw["risk_score"])
        if v is None:
            reasons.append(why or f"{R_NOT_REAL}:risk_score")
        else:
            risk_v = v
            parsed["risk_score"] = v
    if "confidence_score" in raw:
        v, why = unit_score("confidence_score", raw["confidence_score"])
        if v is None:
            reasons.append(why or f"{R_NOT_REAL}:confidence_score")
        else:
            conf_v = v
            parsed["confidence_score"] = v
    if reasons:
        return None, tuple(reasons), parsed
    if risk_v is None and conf_v is None:
        return None, (R_RISK_OR_CONFIDENCE_REQUIRED,), parsed
    if risk_v is not None and conf_v is not None:
        implied = 1.0 - conf_v
        extra: Tuple[str, ...] = (
            (R_RISK_CONF_DISAGREE,) if abs(risk_v - implied) > RISK_CONF_DISAGREE_AT else ()
        )
        return max(risk_v, implied), extra, parsed
    if risk_v is not None:
        return risk_v, (), parsed
    assert conf_v is not None
    return 1.0 - conf_v, (), parsed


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
    effective_risk: Optional[float] = None


def evaluate_envelope(raw_scores: Dict[str, Any], policy: DomainPolicy, ctx: Any) -> EnvelopeOutcome:
    """Envelope stage. ``policy`` is the domain's (or the floor for unknown domains)."""
    reasons: List[str] = []
    scores: Dict[str, float] = {}
    for name in SCORE_FIELDS:
        if name not in raw_scores:
            reasons.append(f"{R_NOT_REAL}:{name}")
            continue
        v, why = unit_score(name, raw_scores[name])
        if v is None:
            reasons.append(why or f"{R_NOT_REAL}:{name}")
        else:
            scores[name] = v
    risk, risk_notes, risk_parts = resolve_effective_risk(raw_scores)
    scores.update(risk_parts)
    if risk is None:
        reasons.extend(risk_notes)
    delta, conf, ctx_reasons = dynamic_delta(ctx)
    reasons.extend(ctx_reasons)
    if reasons or delta is None or conf is None or risk is None:
        return EnvelopeOutcome(BLOCK, tuple(reasons) or (R_CONTEXT_INVALID,),
                               None, None, None, None, None)

    legality, safety = scores["legality_score"], scores["safety_score"]
    scores["effective_risk"] = risk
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
    reasons.extend(risk_notes)  # disagreement: recorded, does not itself tighten
    return EnvelopeOutcome(tighten(*decisions), tuple(reasons), tier, score, th, scores, risk)


def fingerprint_material() -> Dict[str, Any]:
    return {
        "tiers": [TIER_ENHANCED_AT, TIER_FULL_AT],
        "weights": [W_RISK, W_SAFETY, W_LEGALITY, "risk_inverted"],
        "dynamic": [DENIAL_STEP, DENIAL_CAP, CONFIDENCE_WEIGHT, CONFIDENCE_REVIEW_BELOW],
        "risk_resolution": ["max(risk, 1-confidence)", RISK_CONF_DISAGREE_AT],
    }

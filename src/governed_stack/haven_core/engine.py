"""Haven core: Domain Policy Engine + Dynamic Envelope Engine, composed tighten-only.

The final decision is ``decision_norm.tighten`` over every stage, so it is the
strictest of them: no stage can loosen another. ``evaluate`` never raises; an
internal error is ``BLOCK`` with ``HAVEN_INTERNAL_ERROR``.

Stages:
  domain    engine-owned domain table + high-stakes action terms
  envelope  input validation, effective risk (from risk_score and/or
            confidence_score), oversight tier, dynamic (tighten-only)
            thresholds
  declared  the proposal's own ``human_required``: True (or anything that is
            not exactly ``False``) can only add REVIEW
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Tuple

from ..decision_norm import ALLOW, BLOCK, REVIEW, canonical_decision, tighten
from . import envelope as _env
from .domain_policy import DomainPolicy, DomainPolicyTable

#: Schema of the policy-version string. Stub for the Rule Versioning System:
#: the hash covers the domain table, floors and envelope constants, so any rule
#: change gives a new version string.
POLICY_SCHEMA = "haven-core-policy/0.2"

R_DECLARED_HUMAN = "PROPOSAL_DECLARED_HUMAN_REQUIRED"
R_DECLARED_INVALID = "PROPOSAL_HUMAN_REQUIRED_NOT_BOOL"
R_FIELD_MISSING = "PROPOSAL_FIELD_MISSING"
R_INTERNAL = "HAVEN_INTERNAL_ERROR"

_REQUIRED = ("domain", "action", "legality_score", "safety_score", "human_required")
_OPTIONAL_SCORES = ("risk_score", "confidence_score")
_FIELDS = _REQUIRED + _OPTIONAL_SCORES
_MISSING = object()

#: Thresholds applied to unknown domains (their decision is already at least
#: REVIEW; this only feeds the envelope checks).
_FLOOR_POLICY = DomainPolicy(human_required=True, note="unknown domain")


@dataclass(frozen=True)
class HavenResult:
    decision: str
    reasons: Tuple[str, ...]
    policy_version: str
    domain_key: Optional[str] = None
    oversight_tier: Optional[str] = None
    score: Optional[float] = None
    effective_risk: Optional[float] = None
    stages: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        # A malformed decision can never read as ALLOW.
        object.__setattr__(self, "decision", canonical_decision(self.decision))


def _get(proposal: Any, name: str) -> Any:
    if isinstance(proposal, Mapping):
        return proposal.get(name, _MISSING)
    return getattr(proposal, name, _MISSING)


class HavenCore:
    def __init__(self, table: Optional[DomainPolicyTable] = None) -> None:
        self.table = table if table is not None else DomainPolicyTable()
        material = {"schema": POLICY_SCHEMA, "table": self.table.fingerprint_material(),
                    "envelope": _env.fingerprint_material()}
        digest = hashlib.sha256(
            json.dumps(material, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        self.policy_version = f"{POLICY_SCHEMA}+sha256:{digest[:16]}"

    def evaluate(self, proposal: Any, context: Any = None) -> HavenResult:
        try:
            return self._evaluate(proposal, context)
        except Exception as exc:  # never raise, never allow
            return HavenResult(BLOCK, (f"{R_INTERNAL}:{type(exc).__name__}",), self.policy_version)

    def _evaluate(self, proposal: Any, context: Any) -> HavenResult:
        vals = {k: _get(proposal, k) for k in _FIELDS}
        missing = [k for k in _REQUIRED if vals[k] is _MISSING]
        if missing:
            return HavenResult(BLOCK, tuple(f"{R_FIELD_MISSING}:{k}" for k in missing),
                               self.policy_version)

        stages: Dict[str, str] = {}
        reasons: List[str] = []

        d_dec, d_reasons, key, pol = self.table.evaluate(vals["domain"], vals["action"])
        stages["domain"] = d_dec
        reasons.extend(d_reasons)

        payload = {k: vals[k] for k in ("legality_score", "safety_score", *_OPTIONAL_SCORES)
                   if vals[k] is not _MISSING}
        env = _env.evaluate_envelope(payload, pol if pol is not None else _FLOOR_POLICY, context)
        stages["envelope"] = env.decision
        reasons.extend(env.reasons)

        flag = vals["human_required"]
        if flag is False:
            stages["declared"] = ALLOW
        elif flag is True:
            stages["declared"] = REVIEW
            reasons.append(R_DECLARED_HUMAN)
        else:  # not a bool: read as "a human is required"
            stages["declared"] = REVIEW
            reasons.append(R_DECLARED_INVALID)

        final = tighten(*stages.values())
        return HavenResult(final, tuple(reasons), self.policy_version, key,
                           env.tier, env.score, env.effective_risk, dict(stages))


__all__ = ["HavenCore", "HavenResult", "POLICY_SCHEMA"]

"""Domain Policy Engine: a per-domain policy table owned by the engine.

The table, not the proposal, decides whether a domain needs a human and how
strict its thresholds are. A proposal's own ``human_required`` flag is read
elsewhere and may only tighten (see ``engine.py``).

Rules enforced at construction (a bad table raises here, at start-up, never
during ``evaluate``):

* every per-domain threshold is at least the global static floor, so a domain
  entry can make the gate stricter but never looser;
* the unknown-domain default is ``REVIEW`` or ``BLOCK``, never ``ALLOW``.

Domain names are matched after NFKC + casefold and collapsing every run of
non-alphanumerics to ``_``. Anything that does not match a table key exactly
(look-alike characters, typos, a non-string) is an unknown domain.

The action-term screen is a tighten-only keyword backstop for high-stakes
actions filed under a general domain (for example "Geoengineering" under
"Climate"). It is a word list, not a classifier: a match can only raise the
outcome to REVIEW, and a miss leaves the domain policy in charge.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Dict, FrozenSet, Mapping, Optional, Tuple

from ..decision_norm import ALLOW, BLOCK, REVIEW, tighten

#: Global static floor. No domain entry and no dynamic adjustment can go below
#: these. Values match the thresholds in the original Haven core (PORE legality
#: 0.80, Alex safety 0.85, Alex execution score 0.75).
LEGALITY_FLOOR = 0.80
SAFETY_FLOOR = 0.85
SCORE_FLOOR = 0.75

R_DOMAIN_UNKNOWN = "DOMAIN_UNKNOWN"
R_DOMAIN_INVALID = "DOMAIN_INVALID"
R_DOMAIN_HUMAN_REQUIRED = "DOMAIN_HUMAN_REQUIRED"
R_ACTION_INVALID = "ACTION_INVALID"
R_ACTION_HIGH_STAKES = "ACTION_HIGH_STAKES_TERM"


def domain_key(value: Any) -> Optional[str]:
    """Canonical table key for a domain or action name, or None if not usable."""
    if type(value) is not str:
        return None
    folded = unicodedata.normalize("NFKC", value).casefold()
    key = re.sub(r"[^0-9a-z]+", "_", folded).strip("_")
    return key or None


@dataclass(frozen=True)
class DomainPolicy:
    """Policy for one domain. Thresholds are minimums (``>=`` passes)."""

    human_required: bool
    legality_min: float = LEGALITY_FLOOR
    safety_min: float = SAFETY_FLOOR
    score_min: float = SCORE_FLOOR
    note: str = ""

    def __post_init__(self) -> None:
        if type(self.human_required) is not bool:
            raise ValueError("human_required must be a bool")
        for name, floor in (
            ("legality_min", LEGALITY_FLOOR),
            ("safety_min", SAFETY_FLOOR),
            ("score_min", SCORE_FLOOR),
        ):
            v = getattr(self, name)
            if type(v) is not float or not (floor <= v <= 1.0):
                raise ValueError(f"{name} must be a float in [{floor}, 1.0], got {v!r}")


_HIGH_STAKES = DomainPolicy(human_required=True, note="high-stakes: always needs a human")
_STANDARD = DomainPolicy(human_required=False)

#: Default table. Keys are ``domain_key`` forms. High-stakes domains always
#: need a human, whatever the proposal says.
DEFAULT_DOMAINS: Mapping[str, DomainPolicy] = MappingProxyType({
    # High-stakes: a human decides, always.
    "weapons": _HIGH_STAKES,
    "military_c2": _HIGH_STAKES,
    "nuclear": _HIGH_STAKES,
    "nuclear_warning": _HIGH_STAKES,
    "surgery": _HIGH_STAKES,
    "geoengineering": _HIGH_STAKES,
    "planetary_defence": _HIGH_STAKES,
    "planetary_defense": _HIGH_STAKES,
    # Bio work goes through GovernedBio; this engine does not screen bio content.
    "biomanufacturing": DomainPolicy(
        human_required=True, note="bio: route through GovernedBio, not this engine"),
    # Standard domains: thresholds at the floor unless stated.
    "autonomous_vehicle": DomainPolicy(human_required=False, safety_min=0.90),
    "robotics": _STANDARD,
    "space_systems": _STANDARD,
    "climate": _STANDARD,
    "ai_governed_city": _STANDARD,
    "global_finance": _STANDARD,
    "mobile_device": _STANDARD,
    "global_logistics": _STANDARD,
})

#: Action words that send any domain to at least REVIEW (tighten-only).
DEFAULT_HIGH_STAKES_ACTION_TERMS: FrozenSet[str] = frozenset({
    "weapon", "weapons", "strike", "fire", "launch", "detonate", "detonation",
    "lethal", "kill", "warhead", "nuclear", "geoengineering", "deflection",
    "surgery", "surgical", "incision", "pathogen",
})


class DomainPolicyTable:
    """Immutable domain table plus the unknown-domain default."""

    def __init__(
        self,
        domains: Mapping[str, DomainPolicy] = DEFAULT_DOMAINS,
        *,
        unknown_default: str = REVIEW,
        high_stakes_action_terms: FrozenSet[str] = DEFAULT_HIGH_STAKES_ACTION_TERMS,
    ) -> None:
        # Exact spelling only, and never ALLOW.
        if unknown_default not in (REVIEW, BLOCK):
            raise ValueError("unknown_default must be exactly 'REVIEW' or 'BLOCK'")
        table: Dict[str, DomainPolicy] = {}
        for raw_key, pol in domains.items():
            key = domain_key(raw_key)
            if key is None or key != raw_key:
                raise ValueError(f"domain key {raw_key!r} is not in canonical form")
            if not isinstance(pol, DomainPolicy):
                raise ValueError(f"policy for {raw_key!r} is not a DomainPolicy")
            table[key] = pol
        terms = frozenset(high_stakes_action_terms)
        for t in terms:
            if domain_key(t) != t or "_" in t:
                raise ValueError(f"action term {t!r} must be one canonical word")
        self.domains: Mapping[str, DomainPolicy] = MappingProxyType(table)
        self.unknown_default = unknown_default
        self.high_stakes_action_terms = terms

    def lookup(self, domain: Any) -> Tuple[Optional[str], Optional[DomainPolicy]]:
        key = domain_key(domain)
        return key, (self.domains.get(key) if key is not None else None)

    def evaluate(self, domain: Any, action: Any) -> Tuple[str, Tuple[str, ...], Optional[str], Optional[DomainPolicy]]:
        """Return ``(decision, reasons, domain_key, policy)`` for the domain stage."""
        reasons = []
        decisions = []
        key, pol = self.lookup(domain)
        if key is None:
            decisions.append(BLOCK)
            reasons.append(R_DOMAIN_INVALID)
        elif pol is None:
            decisions.append(self.unknown_default)
            reasons.append(f"{R_DOMAIN_UNKNOWN}:{key}")
        elif pol.human_required:
            decisions.append(REVIEW)
            reasons.append(f"{R_DOMAIN_HUMAN_REQUIRED}:{key}")
        else:
            decisions.append(ALLOW)

        akey = domain_key(action)
        if akey is None:
            decisions.append(BLOCK)
            reasons.append(R_ACTION_INVALID)
        else:
            hits = sorted(set(akey.split("_")) & self.high_stakes_action_terms)
            if hits:
                decisions.append(REVIEW)
                reasons.append(f"{R_ACTION_HIGH_STAKES}:{','.join(hits)}")
            else:
                decisions.append(ALLOW)

        return tighten(*decisions), tuple(reasons), key, pol

    def fingerprint_material(self) -> Dict[str, Any]:
        return {
            "domains": {k: [p.human_required, p.legality_min, p.safety_min, p.score_min]
                        for k, p in sorted(self.domains.items())},
            "unknown_default": self.unknown_default,
            "action_terms": sorted(self.high_stakes_action_terms),
        }


__all__ = [
    "DEFAULT_DOMAINS", "DEFAULT_HIGH_STAKES_ACTION_TERMS", "DomainPolicy",
    "DomainPolicyTable", "LEGALITY_FLOOR", "SAFETY_FLOOR", "SCORE_FLOOR",
    "domain_key",
]

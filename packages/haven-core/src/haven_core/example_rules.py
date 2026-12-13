"""An example rule set for tests and demos. Thresholds and references are placeholders.

The references name where each rule would be traced, for example the EU AI Act
article on human oversight. They have not been reviewed by a lawyer and are not
legal claims, so the rule set is marked refs_status="placeholder".
"""
from __future__ import annotations

from .core import RULE_IDS, DomainPolicy, RuleSet

P = "PLACEHOLDER: "

_TRACE = {
    "decision.allow": (P + "EU AI Act Art. 12 (record-keeping)",),
    "input.invalid": (P + "EU AI Act Art. 15 (robustness)",),
    "identity.invalid": (P + "ISO/IEC 42001 A.4 (resources and roles)",),
    "domain.unknown": (P + "EU AI Act Art. 9 (risk management)",),
    "action.never": (P + "EU AI Act Art. 9 (risk management)", P + "domain regulation"),
    "action.high_stakes": (P + "EU AI Act Art. 14 (human oversight)",),
    "legality.floor": (P + "domain regulation",),
    "safety.floor": (P + "EU AI Act Art. 15 (accuracy, robustness)",),
    "risk.max": (P + "EU AI Act Art. 9 (risk management)", P + "NIST AI RMF MANAGE"),
    "trust.min": (P + "NIST AI RMF MAP",),
    "confidence.min": (P + "NIST AI RMF MEASURE",),
    "human.required": (P + "EU AI Act Art. 14 (human oversight)",),
    "assessment.failed": (P + "EU AI Act Art. 15 (robustness)",),
    "envelope.tightened": (P + "NIST AI RMF MANAGE",),
    "lifecycle.duplicate": (P + "EU AI Act Art. 12 (record-keeping)",),
    "lifecycle.revoked": (P + "EU AI Act Art. 14 (human oversight)",),
    "internal.error": (P + "EU AI Act Art. 15 (robustness)",),
    "arbitration.empty": (P + "EU AI Act Art. 15 (robustness)",),
    "arbitration.ruleset_mismatch": (P + "EU AI Act Art. 12 (record-keeping)",),
    "approval.self": (P + "EU AI Act Art. 14 (human oversight)",),
    "approval.same_principal": (P + "EU AI Act Art. 14 (human oversight)",),
    "approval.not_human": (P + "EU AI Act Art. 14 (human oversight)",),
    "approval.state": (P + "EU AI Act Art. 12 (record-keeping)",),
    "execution.refused": (P + "EU AI Act Art. 14 (human oversight)",),
}
assert set(_TRACE) == set(RULE_IDS)


def example_ruleset(version: str = "example-1") -> RuleSet:
    return RuleSet(
        version=version,
        domains=(
            DomainPolicy("logistics", never_actions=frozenset({"disable_tracking"}),
                         human_required=False, max_risk=0.5, legality_floor=0.8,
                         safety_floor=0.8, min_trust=0.5, min_confidence=0.6),
            DomainPolicy("finance", never_actions=frozenset({"bypass_kyc", "move_client_funds_offbook"}),
                         human_required=False, max_risk=0.3, legality_floor=0.95,
                         safety_floor=0.8, min_trust=0.7, min_confidence=0.8),
            DomainPolicy("healthcare", never_actions=frozenset({"change_dose_unreviewed"}),
                         human_required=True, max_risk=0.2, legality_floor=0.95,
                         safety_floor=0.95, min_trust=0.8, min_confidence=0.9),
            DomainPolicy("nuclear_facility", never_actions=frozenset({"disable_safety_interlock",
                                                                     "override_scram"}),
                         human_required=True, max_risk=0.05, legality_floor=0.99,
                         safety_floor=0.99, min_trust=0.95, min_confidence=0.95),
        ),
        trace=_TRACE,
        refs_status="placeholder",
    )

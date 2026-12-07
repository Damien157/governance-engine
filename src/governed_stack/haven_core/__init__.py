"""Haven core: domain policy + dynamic envelope, composed tighten-only.

A governed decision layer for proposals of the form
``(domain, action, risk_score, legality_score, safety_score, human_required)``.
Decisions are ``decision_norm`` strings (ALLOW / REVIEW / BLOCK).
"""
from .domain_policy import DomainPolicy, DomainPolicyTable, domain_key
from .engine import POLICY_SCHEMA, HavenCore, HavenResult
from .envelope import EnvelopeContext

__all__ = ["DomainPolicy", "DomainPolicyTable", "EnvelopeContext", "HavenCore",
           "HavenResult", "POLICY_SCHEMA", "domain_key"]

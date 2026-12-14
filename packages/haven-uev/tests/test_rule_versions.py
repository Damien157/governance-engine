"""UEV-05 replays each engine row under the rule-table version it records.

v2 (current engine): risk > block is checked before the REVIEW hint.
v1 (rows written before v2): the REVIEW hint was checked first.
An unknown or missing rule id replays as BLOCK (fail closed).
"""
from __future__ import annotations

import pytest
from haven_uev.checks import replay_engine_rule

V1 = "governance-rule-table/v1"
V2 = "governance-rule-table/v2"
T = {"integrity_block_threshold": 0.5, "risk_block_threshold": 0.8,
     "risk_review_threshold": 0.5, "flow_review_utilization": 0.9}


def inputs(**kw):
    base = {"audit_truncated": False, "voucher": False, "circuit_state": "CLOSED",
            "user_rate_exceeded": False, "integrity_signal": 0.0, "policy_hint": "ALLOW",
            "risk_signal": 0.1, "flow_utilization": 0.1}
    base.update(kw)
    return base


def test_review_hint_with_risk_block_by_version():
    i = inputs(policy_hint="REVIEW", risk_signal=0.95)
    assert replay_engine_rule(i, T, V2) == "BLOCK"
    assert replay_engine_rule(i, T, V1) == "REVIEW"


@pytest.mark.parametrize("rule", [V1, V2])
@pytest.mark.parametrize("kw,expected", [
    ({"policy_hint": "REVIEW", "risk_signal": 0.6}, "REVIEW"),
    ({"policy_hint": "BLOCK", "risk_signal": 0.0}, "BLOCK"),
    ({"risk_signal": 0.95}, "BLOCK"),
    ({"risk_signal": 0.6}, "REVIEW"),
    ({"flow_utilization": 0.95}, "REVIEW"),
    ({}, "ALLOW"),
    ({"risk_signal": float("nan"), "policy_hint": "REVIEW"}, "BLOCK"),
    ({"voucher": True, "policy_hint": "REVIEW", "risk_signal": 0.95}, "ALLOW"),
])
def test_unchanged_cases(rule, kw, expected):
    assert replay_engine_rule(inputs(**kw), T, rule) == expected


@pytest.mark.parametrize("bad", ["governance-rule-table/v3", "", None, 2])
def test_unknown_rule_blocks(bad):
    assert replay_engine_rule(inputs(), T, bad) == "BLOCK"

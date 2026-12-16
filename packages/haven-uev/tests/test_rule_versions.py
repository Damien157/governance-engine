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
V3 = "governance-rule-table/v3"
T = {"integrity_block_threshold": 0.5, "risk_block_threshold": 0.8,
     "risk_review_threshold": 0.5, "flow_review_utilization": 0.9,
     "voucher_risk_ceiling": 0.8}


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


@pytest.mark.parametrize("bad", ["governance-rule-table/v9", "", None, 2])
def test_unknown_rule_blocks(bad):
    assert replay_engine_rule(inputs(), T, bad) == "BLOCK"


# --- v3: hard ceiling on vouchers ---------------------------------------------

@pytest.mark.parametrize("risk,expected", [(0.1, "ALLOW"), (0.8, "ALLOW"), (0.81, "BLOCK"), (0.95, "BLOCK")])
def test_v3_voucher_ceiling(risk, expected):
    assert replay_engine_rule(inputs(voucher=True, risk_signal=risk), T, V3) == expected


@pytest.mark.parametrize("rule", [V1, V2])
def test_v1_v2_voucher_ignores_the_ceiling(rule):
    assert replay_engine_rule(inputs(voucher=True, risk_signal=0.95), T, rule) == "ALLOW"


@pytest.mark.parametrize("bad", [None, "nan", float("nan"), float("inf"), "0.9", True])
def test_v3_missing_or_invalid_ceiling_blocks(bad):
    t = dict(T)
    if bad is None:
        del t["voucher_risk_ceiling"]
    else:
        t["voucher_risk_ceiling"] = bad
    assert replay_engine_rule(inputs(voucher=True), t, V3) == "BLOCK"


def test_v3_ceiling_above_the_block_line_is_capped_at_it():
    t = dict(T, voucher_risk_ceiling=0.9)
    assert replay_engine_rule(inputs(voucher=True, risk_signal=0.8), t, V3) == "ALLOW"
    assert replay_engine_rule(inputs(voucher=True, risk_signal=0.85), t, V3) == "BLOCK"


def test_v3_matches_v2_without_a_voucher():
    for hint in ("ALLOW", "REVIEW", "BLOCK"):
        for risk in (0.0, 0.5, 0.6, 0.8, 0.81, 1.0):
            i = inputs(policy_hint=hint, risk_signal=risk)
            assert replay_engine_rule(i, T, V3) == replay_engine_rule(i, T, V2)


def test_v3_voucher_with_a_policy_block_blocks():
    assert replay_engine_rule(inputs(voucher=True, policy_hint="BLOCK", risk_signal=0.0), T, V3) == "BLOCK"
    for rule in (V1, V2):
        assert replay_engine_rule(inputs(voucher=True, policy_hint="BLOCK", risk_signal=0.0), T, rule) == "ALLOW"


# --- v4: exposure budgets ------------------------------------------------------

V4 = "governance-rule-table/v4"


def _exp(**kw):
    base = {"key": "agent-1", "window_start": 1000.0, "used": 0.0, "limit": 1.0, "on_exceed": "REVIEW"}
    base.update(kw)
    return base


def test_v4_without_exposure_matches_v3():
    for hint in ("ALLOW", "REVIEW", "BLOCK"):
        for risk in (0.0, 0.5, 0.6, 0.8, 0.81, 1.0):
            for voucher in (False, True):
                i = inputs(policy_hint=hint, risk_signal=risk, voucher=voucher)
                assert replay_engine_rule(i, T, V4) == replay_engine_rule(i, T, V3)


@pytest.mark.parametrize("used,risk,on,expected", [(0.0, 0.1, "REVIEW", "ALLOW"), (0.9, 0.1, "REVIEW", "ALLOW"),
                                                   (0.9, 0.2, "REVIEW", "REVIEW"), (0.9, 0.2, "BLOCK", "BLOCK")])
def test_v4_exposure_step(used, risk, on, expected):
    i = inputs(risk_signal=risk, exposure=_exp(used=used, on_exceed=on))
    assert replay_engine_rule(i, T, V4) == expected


@pytest.mark.parametrize("bad", [None, {}, _exp(used=-1.0), _exp(limit=0.0), _exp(used=float("nan")),
                                 _exp(key=""), _exp(on_exceed="ALLOW"), _exp(window_start="x")])
def test_v4_invalid_exposure_blocks(bad):
    assert replay_engine_rule(inputs(exposure=bad), T, V4) == "BLOCK"

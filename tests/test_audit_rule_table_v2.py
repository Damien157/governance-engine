"""Rule table v2: a risk BLOCK takes precedence over a policy REVIEW hint.

Under rule table v1 the order was hard gates, BLOCK hint, REVIEW hint, risk >
block, ... so a REVIEW hint returned REVIEW before the risk-block check ran and
softened a risk BLOCK to REVIEW (fail-open ordering). v2 checks risk > block
before the REVIEW hint. New decisions record governance-rule-table/v2; the
auditor replays each row under the rule id it records, so v1 rows still replay
without false mismatches, and an unknown or missing rule id fails closed.
"""
from __future__ import annotations

import asyncio
import json
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

import certified_governance_unified as cg
import pytest

ROOT = Path(__file__).resolve().parents[1]

V1 = "governance-rule-table/v1"
V2 = "governance-rule-table/v2"
V3 = "governance-rule-table/v3"
V4 = "governance-rule-table/v4"  # current rule table (v3 + exposure budgets)

THRESHOLDS = {
    "integrity_block_threshold": 0.5,
    "risk_block_threshold": 0.8,
    "risk_review_threshold": 0.5,
    "flow_review_utilization": 0.9,
    "voucher_risk_ceiling": 0.8,
}


def inputs(**kw):
    base = {
        "audit_truncated": False, "voucher": False, "circuit_state": "CLOSED",
        "user_rate_exceeded": False, "integrity_signal": 0.0, "policy_hint": "ALLOW",
        "risk_signal": 0.1, "flow_utilization": 0.1,
    }
    base.update(kw)
    return base


@pytest.fixture(scope="module")
def crypto():
    return cg.CryptoEngine(private_key_path=None)


@pytest.fixture()
def eng(crypto):
    d = tempfile.TemporaryDirectory()
    cfg = {
        "db_path": str(Path(d.name) / "audit.db"),
        "risk_block_threshold": 0.8,
        "risk_review_threshold": 0.5,
        "cache_ttl_seconds": 0,
        "log_level": 50,
    }
    e = cg.CertifiedGovernanceEngine(cfg, crypto=crypto)
    yield e
    e.storage.close()
    d.cleanup()


def decide(eng, hint, risk, **kw):
    args = dict(policy_hint=hint, policy_reasons=[], risk_signal=risk, anomaly_signal=0.0,
                flow_utilization=0.1, integrity_signal=0.0, circuit_state="CLOSED",
                user_rate_exceeded=False, user_id="u", role="r", intent={})
    args.update(kw)
    return eng._decide(**args)


def run(eng, hint, risk):
    """Drive execute_governed_action with a chosen policy hint and risk."""
    eng.policy_engine.evaluate = lambda intent: {"decision_hint": hint, "reasons": [f"test:{hint}"]}
    eng.signals.risk_signal = lambda **kw: {"risk_signal": risk, "qualitative_level": "test"}
    token = eng.security.generate_token("tester", "operator")
    return asyncio.run(eng.execute_governed_action({"action": "ping"}, token))["result"]


def row(eng, entry_id):
    r = eng.storage.conn.execute(
        "SELECT decision, metadata, policy_reasons FROM audit_log WHERE id = ?", (entry_id,)).fetchone()
    return {"decision": r["decision"], "metadata": json.loads(r["metadata"]),
            "policy_reasons": json.loads(r["policy_reasons"])}


def write_row(eng, decision, rule, **kw):
    """A validly signed row as an earlier engine version would have written it."""
    md = {"decision_inputs": inputs(**kw), "decision_thresholds": THRESHOLDS}
    if rule is not _MISSING:
        md["decision_replay"] = {"rule": rule, "engine": decision, "replay": decision}
    return eng.storage.log_decision(
        intent={"action": "x"}, decision=decision, result="r", verification_score=0.3,
        risk_signal=kw.get("risk_signal", 0.1), anomaly_signal=0.0, policy_reasons=[], metadata=md)


_MISSING = object()


# ============================================================================
# The versions
# ============================================================================

def test_current_rule_id_is_v3():
    assert cg.DECISION_RULE_ID == V4
    assert cg.DECISION_RULE_ID_V1 == V1 and cg.DECISION_RULE_ID_V2 == V2
    assert cg.DECISION_RULE_ID_V3 == V3 and cg.DECISION_RULE_ID_V4 == V4
    assert cg.DECISION_RULE_IDS == (V1, V2, V3, V4)


# ============================================================================
# Key case: risk >= block threshold plus a REVIEW hint
# ============================================================================

@pytest.mark.parametrize("risk", [0.81, 0.95, 1.0])
def test_review_hint_does_not_soften_risk_block_live(eng, risk):
    assert decide(eng, "REVIEW", risk) == "BLOCK"


@pytest.mark.parametrize("risk", [0.81, 0.95, 1.0])
def test_review_hint_does_not_soften_risk_block_replay_v2(risk):
    i = inputs(policy_hint="REVIEW", risk_signal=risk)
    assert cg.replay_decision(i, THRESHOLDS, V2) == "BLOCK"
    assert cg.replay_decision(i, THRESHOLDS) == "BLOCK"   # default is the current rule (v2)


@pytest.mark.parametrize("risk", [0.81, 0.95, 1.0])
def test_v1_row_still_replays_as_review(risk):
    assert cg.replay_decision(inputs(policy_hint="REVIEW", risk_signal=risk), THRESHOLDS, V1) == "REVIEW"


def test_review_hint_with_risk_block_end_to_end(eng):
    res = run(eng, "REVIEW", 0.95)
    assert res["decision"] == "BLOCK"
    r = row(eng, res["entry_id"])
    assert r["decision"] == "BLOCK"
    assert r["metadata"]["decision_replay"] == {"rule": V4, "engine": "BLOCK", "replay": "BLOCK"}
    assert not any(p.startswith("decision_replay_mismatch") for p in r["policy_reasons"])
    out = eng.storage.replay_decisions()
    assert out["valid"] and out["looser"] == [] and out["recorded_mismatches"] == []
    assert out["rule"] == V4 and out["rules"] == {V4: 1}


def test_risk_exactly_at_block_threshold_is_not_a_block(eng):
    # The rule is risk > block threshold (strict); unchanged by v2.
    assert decide(eng, "REVIEW", 0.8) == "REVIEW"
    assert cg.replay_decision(inputs(policy_hint="REVIEW", risk_signal=0.8), THRESHOLDS, V2) == "REVIEW"


# ============================================================================
# Unchanged cases
# ============================================================================

@pytest.mark.parametrize("rule", [V1, V2])
def test_risk_block_without_review_hint_unchanged(eng, rule):
    assert cg.replay_decision(inputs(risk_signal=0.95), THRESHOLDS, rule) == "BLOCK"
    assert decide(eng, "ALLOW", 0.95) == "BLOCK"


@pytest.mark.parametrize("rule", [V1, V2])
@pytest.mark.parametrize("risk", [0.0, 0.3, 0.5, 0.6, 0.8])
def test_review_hint_below_block_threshold_is_still_review(eng, rule, risk):
    assert cg.replay_decision(inputs(policy_hint="REVIEW", risk_signal=risk), THRESHOLDS, rule) == "REVIEW"
    assert decide(eng, "REVIEW", risk) == "REVIEW"


@pytest.mark.parametrize("rule", [V1, V2])
@pytest.mark.parametrize("risk", [0.0, 0.6, 0.95])
def test_block_hint_still_wins(eng, rule, risk):
    assert cg.replay_decision(inputs(policy_hint="BLOCK", risk_signal=risk), THRESHOLDS, rule) == "BLOCK"
    assert decide(eng, "BLOCK", risk) == "BLOCK"


@pytest.mark.parametrize("rule", [V1, V2])
def test_voucher_and_hard_gates_unchanged(rule):
    assert cg.replay_decision(inputs(voucher=True, policy_hint="REVIEW", risk_signal=0.95),
                              THRESHOLDS, rule) == "ALLOW"
    assert cg.replay_decision(inputs(voucher=True, circuit_state="OPEN"), THRESHOLDS, rule) == "BLOCK"
    assert cg.replay_decision(inputs(policy_hint="REVIEW", integrity_signal=0.9), THRESHOLDS, rule) == "BLOCK"


def test_v1_and_v2_differ_only_on_review_hint_with_risk_block():
    """Exhaustive over a grid: the two versions disagree only where the REVIEW
    hint met risk > block, and there v2 is the stricter."""
    vals = [0.0, 0.3, 0.5, 0.6, 0.8, 0.81, 0.95, 1.0]
    for hint in cg._POLICY_HINTS:
        for circuit in cg._CIRCUIT_STATES:
            for risk in vals:
                for flow in (0.1, 0.95):
                    for integ in (0.0, 0.6):
                        for rate in (False, True):
                            i = inputs(policy_hint=hint, circuit_state=circuit, risk_signal=risk,
                                       flow_utilization=flow, integrity_signal=integ,
                                       user_rate_exceeded=rate)
                            a = cg.replay_decision(i, THRESHOLDS, V1)
                            b = cg.replay_decision(i, THRESHOLDS, V2)
                            if a != b:
                                assert (a, b) == ("REVIEW", "BLOCK"), i
                                assert hint == "REVIEW" and risk > 0.8, i
                            assert cg.stricter_decision(a, b) == b


# ============================================================================
# Unknown or missing rule id fails closed
# ============================================================================

@pytest.mark.parametrize("bad", ["governance-rule-table/v9", "governance-rule-table/V2", "", None,
                                 2, b"governance-rule-table/v2", ["governance-rule-table/v2"]])
def test_unknown_rule_id_replays_as_block(bad):
    assert cg.replay_decision(inputs(), THRESHOLDS, bad) == "BLOCK"
    assert cg.replay_decision(inputs(policy_hint="REVIEW"), THRESHOLDS, bad) == "BLOCK"


@pytest.mark.parametrize("bad", ["governance-rule-table/v9", None, 7, _MISSING])
def test_row_with_unknown_or_missing_rule_id_is_reported_looser(eng, bad):
    entry = write_row(eng, "REVIEW", bad, policy_hint="REVIEW", risk_signal=0.3)
    out = eng.storage.replay_decisions()
    assert out["valid"] is False
    assert [x["id"] for x in out["looser"]] == [entry]
    assert out["looser"][0]["rule_gives"] == "BLOCK"


def test_row_with_unknown_rule_id_that_logged_block_is_not_looser(eng):
    write_row(eng, "BLOCK", "governance-rule-table/v9")
    out = eng.storage.replay_decisions()
    assert out["valid"] and out["looser"] == []


def test_non_dict_decision_replay_record_fails_closed(eng):
    md = {"decision_inputs": inputs(), "decision_thresholds": THRESHOLDS, "decision_replay": "v1"}
    eng.storage.log_decision(intent={"action": "x"}, decision="ALLOW", result="r",
                             verification_score=0.9, risk_signal=0.1, anomaly_signal=0.0,
                             policy_reasons=[], metadata=md)
    out = eng.storage.replay_decisions()
    assert out["valid"] is False and out["looser"][0]["rule_gives"] == "BLOCK"


# ============================================================================
# v1 rows written before the change
# ============================================================================

def test_v1_row_written_before_the_change_replays_with_no_mismatch(eng):
    """A v1 engine logged REVIEW for REVIEW hint + risk 0.95 (the softened
    case). Replayed under its own rule id it is consistent: not looser, no
    recorded mismatch, chain still valid."""
    v1_soft = write_row(eng, "REVIEW", V1, policy_hint="REVIEW", risk_signal=0.95)
    write_row(eng, "ALLOW", V1, risk_signal=0.1)
    write_row(eng, "BLOCK", V1, risk_signal=0.95)
    res = run(eng, "REVIEW", 0.95)                       # a new v2 decision in the same log
    assert res["decision"] == "BLOCK"
    out = eng.storage.replay_decisions()
    assert out["valid"], out
    assert out["looser"] == [] and out["recorded_mismatches"] == []
    assert out["checked"] == 4 and out["rules"] == {V1: 3, V4: 1}
    assert row(eng, v1_soft)["decision"] == "REVIEW"


def test_same_row_claiming_v2_is_looser(eng):
    """Dispatch is on the recorded rule id: the same REVIEW decision under a v2
    label is looser than the v2 rule allows."""
    entry = write_row(eng, "REVIEW", V2, policy_hint="REVIEW", risk_signal=0.95)
    out = eng.storage.replay_decisions()
    assert out["valid"] is False
    assert out["looser"] == [{"id": entry, "logged": "REVIEW", "rule_gives": "BLOCK", "rule": V2}]


# ============================================================================
# NaN risk still blocks
# ============================================================================

@pytest.mark.parametrize("rule", [V1, V2, V3])
@pytest.mark.parametrize("hint", ["ALLOW", "REVIEW"])
def test_nan_risk_replays_as_block(rule, hint):
    assert cg.replay_decision(inputs(policy_hint=hint, risk_signal="nan"), THRESHOLDS, rule) == "BLOCK"
    assert cg.replay_decision(inputs(policy_hint=hint, risk_signal=float("nan")), THRESHOLDS, rule) == "BLOCK"


@pytest.mark.parametrize("hint", ["ALLOW", "REVIEW"])
def test_nan_risk_blocks_end_to_end(eng, hint):
    res = run(eng, hint, float("nan"))
    assert res["decision"] == "BLOCK"
    r = row(eng, res["entry_id"])
    assert r["metadata"]["decision_inputs"]["risk_signal"] == "nan"
    assert r["metadata"]["decision_replay"]["rule"] == V4
    assert eng.storage.replay_decisions()["valid"]


# ============================================================================
# The hais/ reference copy of _decide uses the same order
# ============================================================================

def _hais_cg():
    for p in reversed((ROOT, ROOT / "hais")):
        if str(p) not in sys.path:
            sys.path.insert(0, str(p))
    import certified_governance as hais_cg
    return hais_cg


@pytest.mark.parametrize("hint,risk,expected", [
    ("REVIEW", 0.95, "BLOCK"), ("REVIEW", 0.6, "REVIEW"), ("ALLOW", 0.95, "BLOCK"),
    ("BLOCK", 0.0, "BLOCK"), ("ALLOW", 0.6, "REVIEW"), ("ALLOW", 0.1, "ALLOW"),
])
def test_hais_reference_decide_matches_v2(hint, risk, expected):
    hais_cg = _hais_cg()
    fake = SimpleNamespace(config={"integrity_block_threshold": 0.5, "risk_block_threshold": 0.8,
                                   "risk_review_threshold": 0.5})
    got = hais_cg.CertifiedGovernanceEngine._decide(
        fake, policy_hint=hint, policy_reasons=[], risk_signal=risk, anomaly_signal=0.0,
        flow_utilization=0.1, integrity_signal=0.0, circuit_state="CLOSED",
        user_rate_exceeded=False, user_id="u", role="r", intent={})
    assert got == expected
    assert got == cg.replay_decision(inputs(policy_hint=hint, risk_signal=risk), THRESHOLDS, V2)


# ============================================================================
# Rule versions only move forward along the log
# ============================================================================

def test_v1_row_after_a_v2_row_is_a_downgrade(eng):
    """An old engine (or a rollback) still writing v1 rows after v2 rows exist:
    its softened REVIEW would replay cleanly under v1, so the audit must flag
    the downgrade itself."""
    res = run(eng, "REVIEW", 0.95)
    assert res["decision"] == "BLOCK"
    late = write_row(eng, "REVIEW", V1, policy_hint="REVIEW", risk_signal=0.95)
    out = eng.storage.replay_decisions()
    assert out["valid"] is False
    assert out["looser"] == []
    assert out["rule_downgrades"] == [{"id": late, "rule": V1, "after": V4}]


def test_upgrade_v1_then_v2_then_v3_has_no_downgrade(eng):
    write_row(eng, "BLOCK", V1, risk_signal=0.95)
    write_row(eng, "BLOCK", V2, risk_signal=0.95)
    run(eng, "ALLOW", 0.1)
    out = eng.storage.replay_decisions()
    assert out["valid"], out
    assert out["rule_downgrades"] == []


def test_v2_row_after_a_v3_row_is_a_downgrade(eng):
    """A v2 engine still running after v3 would let a voucher over the ceiling
    through; its row must not pass as a clean v2 replay."""
    run(eng, "ALLOW", 0.1)
    late = write_row(eng, "BLOCK", V2, risk_signal=0.95)
    out = eng.storage.replay_decisions()
    assert out["valid"] is False
    assert out["rule_downgrades"] == [{"id": late, "rule": V2, "after": V4}]

"""Rule table v4: cumulative exposure budgets (opt-in, tighten-only).

With engine config exposure_budget = {"window_seconds": W, "limit": L,
"on_exceed": "REVIEW"|"BLOCK"}, an agent's ALLOWed risk over the last W
seconds plus this action's risk may not exceed L. The row records the
exposure inputs; the auditor recomputes ``used`` from the signed log.
"""
from __future__ import annotations

import asyncio
import json
import random
import time

import certified_governance_unified as cg
import pytest

V3, V4 = cg.DECISION_RULE_ID_V3, cg.DECISION_RULE_ID_V4
T = {"integrity_block_threshold": 0.5, "risk_block_threshold": 0.8, "risk_review_threshold": 0.5,
     "flow_review_utilization": 0.9, "voucher_risk_ceiling": 0.8}


def inputs(**kw):
    base = {"audit_truncated": False, "voucher": False, "circuit_state": "CLOSED",
            "user_rate_exceeded": False, "integrity_signal": 0.0, "policy_hint": "ALLOW",
            "risk_signal": 0.1, "flow_utilization": 0.1}
    base.update(kw)
    return base


def exposure(**kw):
    base = {"key": "agent-1", "window_start": 1000.0, "used": 0.0, "limit": 1.0, "on_exceed": "REVIEW"}
    base.update(kw)
    return base


# ===========================================================================
# The replay
# ===========================================================================

def test_v4_without_exposure_is_exactly_v3():
    rnd = random.Random(7)
    for _ in range(5000):
        i = inputs(voucher=rnd.random() < 0.3, policy_hint=rnd.choice(("ALLOW", "REVIEW", "BLOCK")),
                   risk_signal=rnd.choice((0.0, 0.5, 0.8, rnd.random())),
                   integrity_signal=rnd.choice((0.0, 0.5, rnd.random())),
                   flow_utilization=rnd.choice((0.9, rnd.random())),
                   circuit_state=rnd.choice(("CLOSED", "OPEN", "HALF_OPEN")),
                   user_rate_exceeded=rnd.random() < 0.1, audit_truncated=rnd.random() < 0.05)
        th = dict(T, voucher_risk_ceiling=rnd.choice((0.8, 0.6, 0.95)))
        assert cg.replay_decision(i, th, V4) == cg.replay_decision(i, th, V3), (i, th)


@pytest.mark.parametrize("used,risk,on,expected", [
    (0.0, 0.1, "REVIEW", "ALLOW"),
    (0.9, 0.1, "REVIEW", "ALLOW"),          # exactly at the limit is allowed
    (0.9, 0.2, "REVIEW", "REVIEW"),
    (0.9, 0.2, "BLOCK", "BLOCK"),
    (2.0, 0.0, "REVIEW", "REVIEW"),
])
def test_exposure_step(used, risk, on, expected):
    i = inputs(risk_signal=risk, exposure=exposure(used=used, on_exceed=on))
    assert cg.replay_decision(i, T, V4) == expected


def test_exposure_only_tightens():
    # The rule table says BLOCK; a budget with room cannot loosen it.
    i = inputs(risk_signal=0.95, exposure=exposure(used=0.0, limit=5.0))
    assert cg.replay_decision(i, T, V4) == "BLOCK"
    # The rule table says REVIEW; exceeding with on_exceed=REVIEW stays REVIEW.
    i = inputs(risk_signal=0.6, exposure=exposure(used=0.9))
    assert cg.replay_decision(i, T, V4) == "REVIEW"


def test_vouchers_are_subject_to_the_budget():
    i = inputs(voucher=True, policy_hint="REVIEW", risk_signal=0.3, exposure=exposure(used=0.9))
    assert cg.replay_decision(i, T, V4) == "REVIEW"
    assert cg.replay_decision(i, T, V3) == "ALLOW"            # v3 rows ignore exposure


@pytest.mark.parametrize("bad", [
    None, "x", {}, {"invalid": "exposure_budget_config"},
    exposure(used=-0.1), exposure(limit=0.0), exposure(limit=-1.0), exposure(limit=float("inf")),
    exposure(used=float("nan")), exposure(used="0.5"), exposure(used=True), exposure(window_start=None),
    exposure(key=""), exposure(key=7), exposure(on_exceed="ALLOW"), exposure(on_exceed=None),
])
def test_invalid_exposure_replays_as_block(bad):
    assert cg.replay_decision(inputs(exposure=bad), T, V4) == "BLOCK"


# ===========================================================================
# The engine
# ===========================================================================

@pytest.fixture()
def eng(tmp_path):
    crypto = cg.CryptoEngine(private_key_path=str(tmp_path / "k.pem"))
    e = cg.CertifiedGovernanceEngine({"db_path": str(tmp_path / "audit.db"), "cache_ttl_seconds": 0,
                                      "log_level": 50, "risk_block_threshold": 0.8,
                                      "risk_review_threshold": 0.5}, crypto=crypto)
    e.policy_engine.evaluate = lambda intent: {"decision_hint": "ALLOW", "reasons": []}
    e.signals.risk_signal = lambda **kw: {"risk_signal": 0.1, "qualitative_level": "t"}
    yield e
    e.storage.close()


def act(eng, user="agent-1", voucher=None, intent=None):
    tok = eng.security.generate_token(user, "operator")
    kw = {"approval_voucher": voucher} if voucher else {}
    return asyncio.run(eng.execute_governed_action(intent or {"action": "pay", "n": time.time_ns()},
                                                   tok, **kw))["result"]


def md(eng, entry_id):
    r = eng.storage.conn.execute("SELECT metadata, policy_reasons FROM audit_log WHERE id = ?",
                                 (entry_id,)).fetchone()
    return json.loads(r[0]), json.loads(r[1])


def test_budget_off_by_default_records_nothing_and_changes_nothing(eng):
    assert eng.config["exposure_budget"] is None
    decisions = [act(eng)["decision"] for _ in range(12)]
    assert decisions == ["ALLOW"] * 12
    m, _ = md(eng, act(eng)["entry_id"])
    assert "exposure" not in m["decision_inputs"]
    assert m["decision_replay"]["rule"] == V4


def test_budget_caps_cumulative_risk_per_agent(eng):
    eng.config["exposure_budget"] = {"window_seconds": 3600, "limit": 0.25, "on_exceed": "REVIEW"}
    a, b, c = act(eng), act(eng), act(eng)
    assert (a["decision"], b["decision"], c["decision"]) == ("ALLOW", "ALLOW", "REVIEW")
    m, reasons = md(eng, c["entry_id"])
    e = m["decision_inputs"]["exposure"]
    assert e["key"] == "agent-1" and e["limit"] == 0.25 and e["on_exceed"] == "REVIEW"
    assert e["used"] == pytest.approx(0.2)
    assert "exposure_budget:exceeded" in reasons
    assert m["decision_replay"] == {"rule": V4, "engine": "REVIEW", "replay": "REVIEW"}
    # REVIEW rows don't use the budget; another agent has its own.
    assert act(eng)["decision"] == "REVIEW"
    assert act(eng, user="agent-2")["decision"] == "ALLOW"
    out = eng.storage.replay_decisions()
    assert out["valid"], out
    assert out["exposure_mismatches"] == [] and out["looser"] == []


def test_budget_window_expires(eng):
    eng.config["exposure_budget"] = {"window_seconds": 3.0, "limit": 0.15, "on_exceed": "BLOCK"}
    assert act(eng)["decision"] == "ALLOW"
    assert act(eng)["decision"] == "BLOCK"
    time.sleep(3.2)
    assert act(eng)["decision"] == "ALLOW"
    assert eng.storage.replay_decisions()["valid"]


@pytest.mark.parametrize("bad", ["on", {"window_seconds": 0, "limit": 1, "on_exceed": "REVIEW"},
                                 {"window_seconds": 60, "limit": float("nan"), "on_exceed": "REVIEW"},
                                 {"window_seconds": 60, "limit": 1, "on_exceed": "ALLOW"},
                                 {"window_seconds": 60, "limit": True, "on_exceed": "BLOCK"},
                                 {"limit": 1, "on_exceed": "BLOCK"}])
def test_invalid_budget_config_blocks(eng, bad):
    eng.config["exposure_budget"] = bad
    r = act(eng)
    assert r["decision"] == "BLOCK"
    m, reasons = md(eng, r["entry_id"])
    assert "exposure_budget:invalid_config" in reasons
    assert m["decision_replay"]["replay"] == "BLOCK"
    assert eng.storage.replay_decisions()["valid"]


def test_cached_decisions_are_not_served_while_a_budget_is_on(tmp_path):
    crypto = cg.CryptoEngine(private_key_path=str(tmp_path / "k.pem"))
    e = cg.CertifiedGovernanceEngine({"db_path": str(tmp_path / "audit.db"), "cache_ttl_seconds": 300,
                                      "log_level": 50}, crypto=crypto)
    e.policy_engine.evaluate = lambda intent: {"decision_hint": "ALLOW", "reasons": []}
    e.signals.risk_signal = lambda **kw: {"risk_signal": 0.1, "qualitative_level": "t"}
    e.config["exposure_budget"] = {"window_seconds": 3600, "limit": 0.25, "on_exceed": "BLOCK"}
    same = {"action": "pay", "n": 1}
    assert [act(e, intent=same)["decision"] for _ in range(3)] == ["ALLOW", "ALLOW", "BLOCK"]
    e.storage.close()


def test_voucher_is_subject_to_the_budget_end_to_end(eng):
    eng.config["risk_review_threshold"] = 0.05                # 0.1 risk -> REVIEW, so a voucher is issued
    review = act(eng, intent={"action": "pay", "n": 1})
    assert review["decision"] == "REVIEW"
    voucher = eng.resolve_review(review["entry_id"], "auditor", True)["approval_voucher"]
    eng.config["risk_review_threshold"] = 0.5
    eng.config["exposure_budget"] = {"window_seconds": 3600, "limit": 0.15, "on_exceed": "REVIEW"}
    assert act(eng)["decision"] == "ALLOW"                    # uses 0.1 of 0.15
    r = act(eng, voucher=voucher, intent={"action": "pay", "n": 1})
    assert r["decision"] == "REVIEW"
    assert "exposure_budget:exceeded" in md(eng, r["entry_id"])[1]
    assert eng.storage.replay_decisions()["valid"]


# ===========================================================================
# The auditor recomputes ``used``
# ===========================================================================

def test_an_undercounted_row_is_reported_looser(eng):
    """Two requests racing could both see the same ``used``. The auditor does
    not trust the recorded value: it recomputes it from the signed log."""
    eng.config["exposure_budget"] = {"window_seconds": 3600, "limit": 0.25, "on_exceed": "BLOCK"}
    act(eng), act(eng)
    raced = {"key": "agent-1", "window_start": time.time() - 3600, "used": 0.1, "limit": 0.25,
             "on_exceed": "BLOCK"}
    meta = {"decision_inputs": inputs(exposure=raced), "decision_thresholds": T,
            "decision_replay": {"rule": V4, "engine": "ALLOW", "replay": "ALLOW"}}
    rid = eng.storage.log_decision(intent={"action": "pay"}, decision="ALLOW", result="r",
                                   verification_score=0.9, risk_signal=0.1, anomaly_signal=0.0,
                                   policy_reasons=[], metadata=meta)
    out = eng.storage.replay_decisions()
    assert out["valid"] is False
    assert out["looser"] == [{"id": rid, "logged": "ALLOW", "rule_gives": "BLOCK", "rule": V4}]
    mm = out["exposure_mismatches"]
    assert len(mm) == 1 and mm[0]["id"] == rid and mm[0]["recorded"] == 0.1
    assert mm[0]["recomputed"] == pytest.approx(0.2)


def test_exposure_used_counts_only_allowed_rows_for_the_key_in_the_window(eng):
    eng.config["exposure_budget"] = {"window_seconds": 3600, "limit": 10.0, "on_exceed": "REVIEW"}
    act(eng), act(eng), act(eng, user="agent-2")
    eng.signals.risk_signal = lambda **kw: {"risk_signal": 0.6, "qualitative_level": "t"}
    act(eng)                                                   # REVIEW: not counted
    assert eng.storage.exposure_used("agent-1", 0.0) == pytest.approx(0.2)
    assert eng.storage.exposure_used("agent-2", 0.0) == pytest.approx(0.1)
    assert eng.storage.exposure_used("agent-1", time.time() + 1) == 0.0

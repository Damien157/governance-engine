"""Decision replay: every decision is recomputed from its signed inputs.

The engine records every input of the decision rule in the row's signed
metadata (decision_inputs + decision_thresholds), recomputes the decision with
a separately written rule table (cg.replay_decision), and takes the stricter of
the two (tighten-only). AuditStorage.replay_decisions() repeats the check for
the whole log, so an auditor can confirm no logged decision is looser than the
rule allows for its own inputs.
"""
from __future__ import annotations

import asyncio
import json
import random
import sqlite3
import tempfile
from pathlib import Path

import pytest

import certified_governance_unified as cg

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


def run(eng, intent, risk=None):
    if risk is not None:
        eng.signals.risk_signal = lambda **kw: {"risk_signal": risk, "qualitative_level": "test"}
    token = eng.security.generate_token("tester", "operator")
    return asyncio.run(eng.execute_governed_action(intent, token))["result"]


def row(eng, entry_id):
    r = eng.storage.conn.execute(
        "SELECT decision, risk_signal, metadata, policy_reasons FROM audit_log WHERE id = ?",
        (entry_id,)).fetchone()
    return {"decision": r["decision"], "risk_signal": r["risk_signal"],
            "metadata": json.loads(r["metadata"]), "policy_reasons": json.loads(r["policy_reasons"])}


# ============================================================================
# The rule table
# ============================================================================

@pytest.mark.parametrize("kw,expected", [
    ({}, "ALLOW"),
    ({"risk_signal": 0.5}, "ALLOW"),                  # REVIEW only when risk > threshold
    ({"risk_signal": 0.500001}, "REVIEW"),
    ({"risk_signal": 0.8}, "REVIEW"),
    ({"risk_signal": 0.81}, "BLOCK"),
    ({"flow_utilization": 0.95}, "REVIEW"),
    ({"policy_hint": "REVIEW"}, "REVIEW"),
    ({"policy_hint": "BLOCK"}, "BLOCK"),
    ({"policy_hint": "REVIEW", "risk_signal": 0.95}, "BLOCK"),    # rule table v2: risk BLOCK before REVIEW hint
    ({"integrity_signal": 0.6}, "BLOCK"),
    ({"circuit_state": "OPEN"}, "BLOCK"),
    ({"circuit_state": "HALF_OPEN"}, "ALLOW"),
    ({"user_rate_exceeded": True}, "BLOCK"),
    ({"audit_truncated": True}, "BLOCK"),
    ({"voucher": True, "risk_signal": 0.8, "policy_hint": "REVIEW"}, "ALLOW"),  # human approved, at the ceiling
    ({"voucher": True, "risk_signal": 0.99, "policy_hint": "BLOCK"}, "BLOCK"),  # rule table v3: over the voucher ceiling
    ({"voucher": True, "circuit_state": "OPEN"}, "BLOCK"),       # hard gates still apply
    ({"voucher": True, "integrity_signal": 0.9}, "BLOCK"),
    ({"voucher": True, "user_rate_exceeded": True}, "BLOCK"),
    ({"voucher": True, "audit_truncated": True}, "BLOCK"),
])
def test_rule_table(kw, expected):
    assert cg.replay_decision(inputs(**kw), THRESHOLDS) == expected


@pytest.mark.parametrize("kw", [
    {"risk_signal": "nan"}, {"risk_signal": float("nan")}, {"risk_signal": float("inf")},
    {"risk_signal": None}, {"risk_signal": True}, {"risk_signal": "0.1"},
    {"integrity_signal": "nan"}, {"flow_utilization": None},
    {"policy_hint": "allow"}, {"policy_hint": None}, {"policy_hint": "APPROVE"},
    {"circuit_state": "closed"}, {"circuit_state": None},
    {"voucher": 1}, {"audit_truncated": None}, {"user_rate_exceeded": "no"},
])
def test_invalid_inputs_replay_as_block(kw):
    assert cg.replay_decision(inputs(**kw), THRESHOLDS) == "BLOCK"


@pytest.mark.parametrize("bad", [{}, None, {"risk_review_threshold": float("nan")},
                                 {**THRESHOLDS, "risk_block_threshold": True}])
def test_invalid_thresholds_replay_as_block(bad):
    assert cg.replay_decision(inputs(), bad) == "BLOCK"


def test_replay_never_raises_on_junk():
    for junk in (None, [], "x", 5, {"circuit_state": object()}):
        assert cg.replay_decision(junk, THRESHOLDS) == "BLOCK"


@pytest.mark.parametrize("a,b,expected", [
    ("ALLOW", "REVIEW", "REVIEW"), ("REVIEW", "ALLOW", "REVIEW"), ("BLOCK", "ALLOW", "BLOCK"),
    ("ALLOW", "ALLOW", "ALLOW"), ("ALLOW", "bogus", "BLOCK"), (None, "ALLOW", "BLOCK"),
])
def test_stricter_decision(a, b, expected):
    assert cg.stricter_decision(a, b) == expected


def test_replay_agrees_with_engine_decide_on_20000_inputs(eng):
    """The two implementations of the rule table must not drift apart."""
    rng = random.Random(1)
    cfg = eng.config
    th = {
        "integrity_block_threshold": cfg["integrity_block_threshold"],
        "risk_block_threshold": cfg["risk_block_threshold"],
        "risk_review_threshold": cfg["risk_review_threshold"],
        "flow_review_utilization": cg.DECISION_FLOW_REVIEW_UTILIZATION,
        "voucher_risk_ceiling": eng._voucher_risk_ceiling(),
    }
    edges = [0.0, 0.5, 0.8, 0.9, 1.0, cfg["risk_review_threshold"], cfg["risk_block_threshold"],
             cfg["integrity_block_threshold"]]
    pick = lambda: rng.choice(edges) if rng.random() < 0.3 else rng.random()  # noqa: E731
    for _ in range(20000):
        i = inputs(
            circuit_state=rng.choice(cg._CIRCUIT_STATES),
            user_rate_exceeded=rng.random() < 0.1,
            integrity_signal=pick(), policy_hint=rng.choice(cg._POLICY_HINTS),
            risk_signal=pick(), flow_utilization=pick(),
        )
        engine = eng._decide(
            policy_hint=i["policy_hint"], policy_reasons=[], risk_signal=i["risk_signal"],
            anomaly_signal=0.0, flow_utilization=i["flow_utilization"],
            integrity_signal=i["integrity_signal"], circuit_state=i["circuit_state"],
            user_rate_exceeded=i["user_rate_exceeded"], user_id="u", role="r", intent={},
        )
        assert engine == cg.replay_decision(i, th), i


# ============================================================================
# In the engine
# ============================================================================

def test_inputs_are_recorded_in_signed_metadata(eng):
    res = run(eng, {"action": "ping"}, risk=0.3)
    r = row(eng, res["entry_id"])
    md = r["metadata"]
    assert md["decision_inputs"]["risk_signal"] == 0.3
    assert set(md["decision_inputs"]) == {"audit_truncated", "voucher", "circuit_state",
                                          "user_rate_exceeded", "integrity_signal",
                                          "policy_hint", "risk_signal", "flow_utilization"}
    assert md["decision_thresholds"]["risk_review_threshold"] == 0.5
    assert md["decision_replay"] == {"rule": cg.DECISION_RULE_ID, "engine": "ALLOW", "replay": "ALLOW"}
    assert eng.storage.verify_chain()["valid"]  # metadata is inside the signed v2 body


@pytest.mark.parametrize("risk,expected", [(0.1, "ALLOW"), (0.5, "ALLOW"), (0.6, "REVIEW"), (0.95, "BLOCK")])
def test_honest_engine_never_mismatches(eng, risk, expected):
    res = run(eng, {"action": "ping"}, risk=risk)
    assert res["decision"] == expected
    assert not any(p.startswith("decision_replay_mismatch") for p in row(eng, res["entry_id"])["policy_reasons"])


def test_buggy_engine_is_tightened(eng):
    """If _decide is wrong (here: always ALLOW), the replay catches it."""
    eng._decide = lambda **kw: "ALLOW"
    res = run(eng, {"action": "ping"}, risk=0.95)
    assert res["decision"] == "BLOCK"
    r = row(eng, res["entry_id"])
    assert r["decision"] == "BLOCK"
    assert "decision_replay_mismatch:ALLOW->BLOCK" in r["policy_reasons"]
    out = eng.storage.replay_decisions()
    assert out["valid"] and out["recorded_mismatches"][0]["engine"] == "ALLOW"


def test_stricter_engine_is_never_loosened(eng):
    eng._decide = lambda **kw: "BLOCK"
    res = run(eng, {"action": "ping"}, risk=0.1)
    assert res["decision"] == "BLOCK"
    assert "decision_replay_mismatch:BLOCK->ALLOW" in row(eng, res["entry_id"])["policy_reasons"]


def test_nan_risk_blocks_and_is_still_logged(eng):
    """_decide alone would ALLOW a NaN risk (every comparison with NaN is
    False). The replay treats it as invalid, so the action is blocked, and
    the row is still written (NaN is recorded as text, not dropped)."""
    res = run(eng, {"action": "ping"}, risk=float("nan"))
    assert res["decision"] == "BLOCK"
    r = row(eng, res["entry_id"])
    assert r["metadata"]["decision_inputs"]["risk_signal"] == "nan"
    assert "decision_replay_mismatch:ALLOW->BLOCK" in r["policy_reasons"]
    assert eng.storage.verify_chain()["valid"]


# ============================================================================
# Auditor replay over the whole log
# ============================================================================

def test_clean_log_replays(eng):
    for risk in (0.1, 0.3, 0.6, 0.9):
        run(eng, {"action": "ping"}, risk=risk)
    out = eng.storage.replay_decisions()
    assert out["valid"] and out["checked"] == 4 and out["looser"] == []
    assert out["recorded_mismatches"] == [] and out["risk_column_mismatches"] == []


def test_edited_risk_column_is_caught(eng):
    """risk_signal is an unsigned column: editing it doesn't break the chain,
    but it no longer matches the signed input, and the replay says so."""
    res = run(eng, {"action": "ping"}, risk=0.9)
    eng.storage.conn.execute("UPDATE audit_log SET risk_signal = 0.01 WHERE id = ?", (res["entry_id"],))
    eng.storage.conn.commit()
    assert eng.storage.verify_chain()["valid"]           # the chain alone can't see it
    out = eng.storage.replay_decisions()
    assert not out["valid"] and out["risk_column_mismatches"][0]["id"] == res["entry_id"]


def test_a_row_looser_than_the_rule_is_caught(eng):
    """A path that writes ALLOW for inputs the rule would REVIEW (bypassing
    the in-engine replay) is reported as looser."""
    eng.storage.log_decision(
        intent={"action": "x"}, decision="ALLOW", result="allowed", verification_score=0.9,
        risk_signal=0.7, anomaly_signal=0.0, policy_reasons=[],
        metadata={"decision_inputs": inputs(risk_signal=0.7), "decision_thresholds": THRESHOLDS,
                  "decision_replay": {"rule": cg.DECISION_RULE_ID, "engine": "ALLOW", "replay": "ALLOW"}},
    )
    out = eng.storage.replay_decisions()
    assert not out["valid"] and out["looser"][0]["rule_gives"] == "REVIEW"


def test_rows_without_inputs_are_counted_not_failed(eng):
    eng.storage.log_decision(intent={"action": "legacy"}, decision="ALLOW", result="allowed",
                             verification_score=0.9, risk_signal=0.1, anomaly_signal=0.0,
                             policy_reasons=[], metadata={"user": "x"})
    run(eng, {"action": "ping"}, risk=0.2)
    out = eng.storage.replay_decisions()
    assert out["valid"] and out["checked"] == 1 and out["not_replayable"] == 1


def test_replay_refuses_a_broken_chain(eng):
    res = run(eng, {"action": "ping"}, risk=0.9)
    eng.storage.conn.execute("UPDATE audit_log SET decision = 'ALLOW' WHERE id = ?", (res["entry_id"],))
    eng.storage.conn.commit()
    out = eng.storage.replay_decisions()
    assert out["valid"] is False and out["reason"] == "chain_invalid"

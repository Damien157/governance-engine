"""Rule table v3: limits on approval vouchers, checked at use time.

A policy BLOCK on the intent beats the voucher (the policy may have changed
since the review). So does a risk over the hard ceiling:

Under v1 and v2 a valid voucher returned ALLOW whatever the risk (only the
hard gates applied). v3 adds a ceiling: when the risk at use time is over
voucher_risk_ceiling (default: the risk-block threshold), a vouchered action
is BLOCKed. A voucher overrides a REVIEW, never a risk BLOCK. On the voucher
path the risk is computed from the policy's own verdict on the intent, not
from the voucher's ALLOW. A BLOCK under the ceiling does not consume the
voucher, so it can be used once the risk is back under the ceiling.
"""
from __future__ import annotations

import asyncio
import json
import sqlite3

import certified_governance_unified as cg
import pytest

V1 = "governance-rule-table/v1"
V2 = "governance-rule-table/v2"
V3 = "governance-rule-table/v3"
V4 = "governance-rule-table/v4"  # current: v3 + exposure budgets
T = {
    "integrity_block_threshold": 0.5,
    "risk_block_threshold": 0.8,
    "risk_review_threshold": 0.5,
    "flow_review_utilization": 0.9,
    "voucher_risk_ceiling": 0.8,
}
INTENT = {"action": "export", "scope": "partial"}


def vin(**kw):
    base = {"audit_truncated": False, "voucher": True, "circuit_state": "CLOSED",
            "user_rate_exceeded": False, "integrity_signal": 0.0, "policy_hint": "ALLOW",
            "risk_signal": 0.1, "flow_utilization": 0.1}
    base.update(kw)
    return base


# ============================================================================
# The replay
# ============================================================================

@pytest.mark.parametrize("risk,expected", [(0.1, "ALLOW"), (0.8, "ALLOW"), (0.8000001, "BLOCK"),
                                           (0.95, "BLOCK"), (1.0, "BLOCK")])
def test_v3_voucher_ceiling(risk, expected):
    assert cg.replay_decision(vin(risk_signal=risk), T, V3) == expected


@pytest.mark.parametrize("rule", [V1, V2])
def test_v1_and_v2_rows_keep_the_old_voucher_rule(rule):
    # Old rows replay as they were decided: a voucher was ALLOW whatever the risk.
    assert cg.replay_decision(vin(risk_signal=0.95), T, rule) == "ALLOW"
    no_ceiling = {k: v for k, v in T.items() if k != "voucher_risk_ceiling"}
    assert cg.replay_decision(vin(risk_signal=0.95), no_ceiling, rule) == "ALLOW"


@pytest.mark.parametrize("bad", [None, "nan", float("nan"), float("inf"), "0.9", True, [0.9]])
def test_v3_missing_or_invalid_ceiling_blocks(bad):
    th = dict(T)
    if bad is None:
        del th["voucher_risk_ceiling"]
    else:
        th["voucher_risk_ceiling"] = bad
    assert cg.replay_decision(vin(risk_signal=0.1), th, V3) == "BLOCK"
    assert cg.replay_decision(vin(voucher=False, risk_signal=0.1), th, V3) == "BLOCK"


@pytest.mark.parametrize("risk", [float("nan"), "nan", None])
def test_v3_voucher_with_invalid_risk_blocks(risk):
    assert cg.replay_decision(vin(risk_signal=risk), T, V3) == "BLOCK"


def test_v3_ceiling_above_the_block_line_is_capped_at_it():
    """A voucher never overrides a risk BLOCK: a recorded ceiling above the
    risk-block threshold replays as if it were the threshold."""
    th = dict(T, voucher_risk_ceiling=0.9)
    assert cg.replay_decision(vin(risk_signal=0.8), th, V3) == "ALLOW"
    assert cg.replay_decision(vin(risk_signal=0.85), th, V3) == "BLOCK"
    assert cg.replay_decision(vin(risk_signal=0.95), th, V3) == "BLOCK"
    # Without a voucher the block line is unchanged.
    assert cg.replay_decision(vin(voucher=False, risk_signal=0.85), th, V3) == "BLOCK"


def test_v3_ceiling_below_the_block_line_is_honoured():
    th = dict(T, voucher_risk_ceiling=0.6)
    assert cg.replay_decision(vin(risk_signal=0.6), th, V3) == "ALLOW"
    assert cg.replay_decision(vin(risk_signal=0.65), th, V3) == "BLOCK"


def test_hard_gates_still_come_first_under_v3():
    assert cg.replay_decision(vin(circuit_state="OPEN"), T, V3) == "BLOCK"
    assert cg.replay_decision(vin(integrity_signal=0.9), T, V3) == "BLOCK"


# ============================================================================
# The engine's own ceiling check
# ============================================================================

@pytest.fixture()
def eng(tmp_path):
    crypto = cg.CryptoEngine(private_key_path=str(tmp_path / "k.pem"))
    e = cg.CertifiedGovernanceEngine(
        {"db_path": str(tmp_path / "audit.db"), "cache_ttl_seconds": 0, "log_level": 50,
         "risk_review_threshold": 0.01, "risk_block_threshold": 0.8}, crypto=crypto)
    yield e
    e.storage.close()


def test_default_ceiling_is_the_block_threshold(eng):
    assert eng.config["voucher_risk_ceiling"] is None
    assert eng._voucher_risk_ceiling() == 0.8
    assert eng._within_voucher_ceiling(0.8) and not eng._within_voucher_ceiling(0.81)


@pytest.mark.parametrize("configured,effective", [(0.9, 0.8), (1.0, 0.8), (5, 0.8), (0.8, 0.8),
                                                  (0.6, 0.6), (0, 0)])
def test_engine_ceiling_is_capped_at_the_block_threshold(eng, configured, effective):
    eng.config["voucher_risk_ceiling"] = configured
    assert eng._voucher_risk_ceiling() == effective
    assert eng._within_voucher_ceiling(effective)
    assert not eng._within_voucher_ceiling(effective + 0.01)
    assert not eng._within_voucher_ceiling(0.85)


@pytest.mark.parametrize("block", [float("nan"), "0.8", None])
def test_invalid_block_threshold_blocks_every_voucher(eng, block):
    eng.config["risk_block_threshold"] = block
    for c in (None, 0.5):
        eng.config["voucher_risk_ceiling"] = c
        assert not eng._within_voucher_ceiling(0.0)


def test_voucher_with_ceiling_configured_above_block_is_blocked_end_to_end(eng):
    eng.config["voucher_risk_ceiling"] = 0.95
    token = eng.security.generate_token("agent", "operator")
    review = _run(eng, token)
    voucher = eng.resolve_review(review["entry_id"], "auditor", True)["approval_voucher"]
    eng.signals.risk_signal = lambda **kw: {"risk_signal": 0.9, "qualitative_level": "test"}
    res = _run(eng, token, approval_voucher=voucher)
    assert res["decision"] == "BLOCK"
    _, md, reasons = _row(eng, res["entry_id"])
    assert "voucher_risk_ceiling:exceeded" in reasons
    assert md["decision_thresholds"]["voucher_risk_ceiling"] == 0.8
    assert not any(p.startswith("decision_replay_mismatch") for p in reasons)
    assert _blacklisted(eng) == 0


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), "0.9", True])
def test_invalid_configured_ceiling_blocks_every_voucher(eng, bad):
    eng.config["voucher_risk_ceiling"] = bad
    assert not eng._within_voucher_ceiling(0.0)


@pytest.mark.parametrize("risk", [float("nan"), float("inf"), None, "0.1"])
def test_invalid_risk_fails_the_ceiling(eng, risk):
    assert not eng._within_voucher_ceiling(risk)


def test_replay_and_engine_agree_on_the_ceiling(eng):
    for c in (None, 0.5, 0.8, 0.9, 1.0):
        eng.config["voucher_risk_ceiling"] = c
        th = dict(T, voucher_risk_ceiling=eng._voucher_risk_ceiling())
        for i in range(0, 101):
            r = i / 100
            want = "ALLOW" if eng._within_voucher_ceiling(r) else "BLOCK"
            assert cg.replay_decision(vin(risk_signal=r), th, V3) == want, (c, r)


# ============================================================================
# End to end
# ============================================================================

def _run(eng, token, **kw):
    return asyncio.run(eng.execute_governed_action(INTENT, token, **kw))["result"]


def _row(eng, entry_id):
    r = eng.storage.conn.execute(
        "SELECT decision, metadata, policy_reasons FROM audit_log WHERE id = ?", (entry_id,)).fetchone()
    return r["decision"], json.loads(r["metadata"]), json.loads(r["policy_reasons"])


def _blacklisted(eng) -> int:
    c = sqlite3.connect(eng.storage.db_path)
    try:
        return c.execute("SELECT COUNT(*) FROM token_blacklist").fetchone()[0]
    finally:
        c.close()


def test_voucher_over_the_ceiling_is_blocked_and_not_consumed(eng):
    token = eng.security.generate_token("agent", "operator")
    review = _run(eng, token)
    assert review["decision"] == "REVIEW"
    voucher = eng.resolve_review(review["entry_id"], "auditor", True)["approval_voucher"]

    real = eng.signals.risk_signal
    eng.signals.risk_signal = lambda **kw: {"risk_signal": 0.9, "qualitative_level": "test"}
    blocked = _run(eng, token, approval_voucher=voucher)
    assert blocked["decision"] == "BLOCK"
    decision, md, reasons = _row(eng, blocked["entry_id"])
    assert decision == "BLOCK"
    assert "voucher_risk_ceiling:exceeded" in reasons
    assert md["decision_inputs"]["voucher"] is True
    assert md["decision_thresholds"]["voucher_risk_ceiling"] == 0.8
    assert md["decision_replay"] == {"rule": V4, "engine": "BLOCK", "replay": "BLOCK"}
    assert _blacklisted(eng) == 0                       # not used up

    eng.signals.risk_signal = real                      # risk back under the ceiling
    allowed = _run(eng, token, approval_voucher=voucher)
    assert allowed["decision"] == "ALLOW"
    assert _blacklisted(eng) == 1

    out = eng.storage.replay_decisions()
    assert out["valid"], out
    assert out["looser"] == [] and out["recorded_mismatches"] == []
    assert eng.storage.verify_chain()["valid"]


def test_voucher_risk_uses_the_policy_verdict_not_the_voucher(eng):
    """The voucher forces policy_hint ALLOW for the rule table, but the risk
    fed to the ceiling must come from the policy's real verdict."""
    token = eng.security.generate_token("agent", "operator")
    review = _run(eng, token)
    voucher = eng.resolve_review(review["entry_id"], "auditor", True)["approval_voucher"]
    seen = []
    real = eng.signals.risk_signal

    def spy(**kw):
        seen.append(kw["verification_score"])
        return real(**kw)
    eng.policy_engine.evaluate = lambda intent: {"decision_hint": "REVIEW", "reasons": ["t"]}
    eng.signals.risk_signal = spy
    _run(eng, token, approval_voucher=voucher)
    assert seen == [0.3]


def test_engine_bug_that_ignores_the_ceiling_is_tightened_by_replay(eng, monkeypatch):
    """If the engine's own ceiling check were wrong, the replay still blocks."""
    token = eng.security.generate_token("agent", "operator")
    review = _run(eng, token)
    voucher = eng.resolve_review(review["entry_id"], "auditor", True)["approval_voucher"]
    monkeypatch.setattr(eng, "_within_voucher_ceiling", lambda risk: True)
    eng.signals.risk_signal = lambda **kw: {"risk_signal": 0.9, "qualitative_level": "test"}
    res = _run(eng, token, approval_voucher=voucher)
    assert res["decision"] == "BLOCK"
    _, md, reasons = _row(eng, res["entry_id"])
    assert "decision_replay_mismatch:ALLOW->BLOCK" in reasons
    assert md["decision_replay"]["replay"] == "BLOCK"


def test_v3_row_records_the_ceiling(eng):
    token = eng.security.generate_token("agent", "operator")
    r = _run(eng, token)
    _, md, _ = _row(eng, r["entry_id"])
    assert md["decision_thresholds"]["voucher_risk_ceiling"] == 0.8
    assert md["decision_replay"]["rule"] == V4



# ============================================================================
# A policy BLOCK beats the voucher
# ============================================================================

def test_v3_voucher_with_a_policy_block_hint_blocks():
    assert cg.replay_decision(vin(policy_hint="BLOCK", risk_signal=0.0), T, V3) == "BLOCK"
    assert cg.replay_decision(vin(policy_hint="REVIEW", risk_signal=0.0), T, V3) == "ALLOW"


@pytest.mark.parametrize("rule", [V1, V2])
def test_v1_v2_voucher_ignores_the_hint(rule):
    assert cg.replay_decision(vin(policy_hint="BLOCK", risk_signal=0.0), T, rule) == "ALLOW"


def test_policy_turned_block_after_review_beats_the_voucher(eng):
    token = eng.security.generate_token("agent", "operator")
    review = _run(eng, token)
    voucher = eng.resolve_review(review["entry_id"], "auditor", True)["approval_voucher"]

    real = eng.policy_engine.evaluate
    eng.policy_engine.evaluate = lambda intent: {"decision_hint": "BLOCK", "reasons": ["new rule"]}
    blocked = _run(eng, token, approval_voucher=voucher)
    assert blocked["decision"] == "BLOCK"
    decision, md, reasons = _row(eng, blocked["entry_id"])
    assert decision == "BLOCK" and "voucher_overridden:policy_block" in reasons
    assert md["decision_inputs"]["policy_hint"] == "BLOCK"     # the policy's own verdict
    assert md["decision_replay"] == {"rule": V4, "engine": "BLOCK", "replay": "BLOCK"}
    assert _blacklisted(eng) == 0

    eng.policy_engine.evaluate = real
    assert _run(eng, token, approval_voucher=voucher)["decision"] == "ALLOW"
    out = eng.storage.replay_decisions()
    assert out["valid"] and out["looser"] == [] and out["recorded_mismatches"] == []


@pytest.mark.parametrize("verdict", ["bogus", None, "block", ""])
def test_unrecognised_policy_verdict_on_the_voucher_path_blocks(eng, verdict):
    token = eng.security.generate_token("agent", "operator")
    review = _run(eng, token)
    voucher = eng.resolve_review(review["entry_id"], "auditor", True)["approval_voucher"]
    eng.policy_engine.evaluate = lambda intent: {"decision_hint": verdict, "reasons": ["odd"]}
    res = _run(eng, token, approval_voucher=voucher)
    assert res["decision"] == "BLOCK"
    _, _, reasons = _row(eng, res["entry_id"])
    assert "voucher_overridden:policy_block" in reasons
    assert _blacklisted(eng) == 0


def test_policy_error_on_the_voucher_path_fails_closed(eng):
    token = eng.security.generate_token("agent", "operator")
    review = _run(eng, token)
    voucher = eng.resolve_review(review["entry_id"], "auditor", True)["approval_voucher"]

    def boom(intent):
        raise RuntimeError("policy engine down")
    eng.policy_engine.evaluate = boom
    n_rows = eng.storage.conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
    out = asyncio.run(eng.execute_governed_action(INTENT, token, approval_voucher=voucher))
    # The engine's error path: no decision, nothing allowed or executed.
    assert out["status"] == "error" and "result" not in out
    assert eng.storage.conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0] == n_rows
    assert _blacklisted(eng) == 0                       # voucher not used up


def test_review_verdict_with_voucher_under_the_ceiling_is_allowed(eng):
    token = eng.security.generate_token("agent", "operator")
    review = _run(eng, token)
    voucher = eng.resolve_review(review["entry_id"], "auditor", True)["approval_voucher"]
    eng.policy_engine.evaluate = lambda intent: {"decision_hint": "REVIEW", "reasons": ["r"]}
    eng.signals.risk_signal = lambda **kw: {"risk_signal": 0.5, "qualitative_level": "test"}
    res = _run(eng, token, approval_voucher=voucher)
    assert res["decision"] == "ALLOW"
    _, md, reasons = _row(eng, res["entry_id"])
    assert md["decision_inputs"]["policy_hint"] == "REVIEW"
    assert md["decision_replay"] == {"rule": V4, "engine": "ALLOW", "replay": "ALLOW"}
    assert _blacklisted(eng) == 1

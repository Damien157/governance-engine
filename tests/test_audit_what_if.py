"""What-if replay (governed_stack.what_if): replay the signed log under a
proposed rule change and report what would have decided differently."""
from __future__ import annotations

import asyncio
import json
import sqlite3
import subprocess
import sys
from pathlib import Path

import certified_governance_unified as cg
import pytest

from governed_stack.what_if import THRESHOLD_KEYS, render_markdown, what_if

ROOT = Path(__file__).resolve().parents[1]
V1, V2, V3 = cg.DECISION_RULE_ID_V1, cg.DECISION_RULE_ID_V2, cg.DECISION_RULE_ID_V3
T = {"integrity_block_threshold": 0.5, "risk_block_threshold": 0.8, "risk_review_threshold": 0.5,
     "flow_review_utilization": 0.9, "voucher_risk_ceiling": 0.8}


def inputs(**kw):
    base = {"audit_truncated": False, "voucher": False, "circuit_state": "CLOSED",
            "user_rate_exceeded": False, "integrity_signal": 0.0, "policy_hint": "ALLOW",
            "risk_signal": 0.1, "flow_utilization": 0.1}
    base.update(kw)
    return base


@pytest.fixture()
def eng(tmp_path):
    crypto = cg.CryptoEngine(private_key_path=str(tmp_path / "signing_key.pem"))
    e = cg.CertifiedGovernanceEngine({"db_path": str(tmp_path / "audit.db"), "cache_ttl_seconds": 0,
                                      "log_level": 50, "risk_block_threshold": 0.8,
                                      "risk_review_threshold": 0.5}, crypto=crypto)
    yield e
    e.storage.close()


def write(eng, decision, rule=V3, thresholds=None, **kw):
    """A validly signed row with recorded inputs, as the engine writes them."""
    replayed = cg.replay_decision(inputs(**kw), thresholds or T, rule)
    md = {"decision_inputs": inputs(**kw), "decision_thresholds": thresholds or T,
          "decision_replay": {"rule": rule, "engine": decision, "replay": replayed}}
    return eng.storage.log_decision(intent={"action": "x"}, decision=decision, result="r",
                                    verification_score=0.3, risk_signal=kw.get("risk_signal", 0.1),
                                    anomaly_signal=0.0, policy_reasons=[], metadata=md)


def fleet(eng):
    """Risk 0.1, 0.55, 0.65, 0.75, 0.85 under the current thresholds."""
    ids = {}
    for risk, d in ((0.1, "ALLOW"), (0.55, "REVIEW"), (0.65, "REVIEW"), (0.75, "REVIEW"), (0.85, "BLOCK")):
        ids[risk] = write(eng, d, risk_signal=risk)
    return ids


# ---------------------------------------------------------------------------

def test_no_change_means_nothing_moves(eng):
    fleet(eng)
    r = what_if(eng.storage)
    assert r["valid"] and r["checked"] == 5
    assert (r["tighter"], r["looser"], r["unchanged"]) == (0, 0, 5)
    assert r["transitions"]["REVIEW"]["REVIEW"] == 3


def test_lowering_the_block_threshold_tightens_the_right_rows(eng):
    ids = fleet(eng)
    r = what_if(eng.storage, thresholds={"risk_block_threshold": 0.7})
    assert (r["tighter"], r["looser"]) == (1, 0)
    assert [x["id"] for x in r["tighter_rows"]] == [ids[0.75]]
    assert r["tighter_rows"][0] == {"id": ids[0.75], "timestamp": r["tighter_rows"][0]["timestamp"],
                                    "logged": "REVIEW", "projected": "BLOCK"}
    assert r["transitions"]["REVIEW"]["BLOCK"] == 1


def test_raising_the_review_threshold_shows_the_loosened_rows(eng):
    ids = fleet(eng)
    r = what_if(eng.storage, thresholds={"risk_review_threshold": 0.7})
    assert (r["tighter"], r["looser"]) == (0, 2)
    assert {x["id"] for x in r["looser_rows"]} == {ids[0.55], ids[0.65]}
    assert all(x["projected"] == "ALLOW" for x in r["looser_rows"])
    assert "Decisions that would become looser" in render_markdown(r)


def test_tightenings_from_outside_the_rule_table_are_kept(eng):
    """A row the engine logged BLOCK although the rule table said ALLOW (an
    overlay or a failed write tightened it) stays BLOCK under a looser proposal."""
    rid = write(eng, "BLOCK", risk_signal=0.6)           # rule table: REVIEW; logged stricter
    r = what_if(eng.storage, thresholds={"risk_review_threshold": 0.9})
    assert r["rule_table_changes"]["REVIEW"]["ALLOW"] == 1
    assert r["transitions"]["BLOCK"]["BLOCK"] == 1 and r["looser"] == 0
    assert rid not in {x["id"] for x in r["looser_rows"]}


def test_rule_version_proposal_replays_every_row_under_it(eng):
    """A v1 row (REVIEW hint softened a risk BLOCK) replayed under v3 tightens."""
    rid = write(eng, "REVIEW", rule=V1, policy_hint="REVIEW", risk_signal=0.95)
    write(eng, "ALLOW")
    as_recorded = what_if(eng.storage)
    assert as_recorded["tighter"] == 0
    r = what_if(eng.storage, rule_id=V3)
    assert r["tighter"] == 1 and r["tighter_rows"][0]["id"] == rid
    assert r["tighter_rows"][0]["projected"] == "BLOCK"


def test_window_limits_the_rows(eng):
    fleet(eng)
    ts = [row[0] for row in eng.storage.conn.execute(
        "SELECT timestamp FROM audit_log ORDER BY timestamp").fetchall()]
    r = what_if(eng.storage, since=ts[1], until=ts[3])
    assert r["checked"] == 3 and r["outside_window"] == 2


def test_rows_without_inputs_are_counted_not_guessed(eng):
    eng.storage.log_decision(intent={"action": "x"}, decision="ALLOW", result="r",
                             verification_score=0.9, risk_signal=0.1, anomaly_signal=0.0,
                             policy_reasons=[], metadata={})
    write(eng, "ALLOW")
    r = what_if(eng.storage, thresholds={"risk_block_threshold": 0.01})
    assert r["checked"] == 1 and r["not_replayable"] == 1


def test_real_engine_rows_replay(eng):
    eng.policy_engine.evaluate = lambda intent: {"decision_hint": "ALLOW", "reasons": []}
    eng.signals.risk_signal = lambda **kw: {"risk_signal": 0.6, "qualitative_level": "t"}
    tok = eng.security.generate_token("u", "operator")
    res = asyncio.run(eng.execute_governed_action({"action": "ping"}, tok))["result"]
    assert res["decision"] == "REVIEW"
    r = what_if(eng.storage, thresholds={"risk_block_threshold": 0.55})
    assert r["checked"] >= 1 and r["tighter"] == 1


# ---------------------------------------------------------------------------
# Fail closed
# ---------------------------------------------------------------------------

def test_a_tampered_chain_gives_no_report(eng):
    fleet(eng)
    eng.storage.conn.execute("UPDATE audit_log SET decision = 'ALLOW' WHERE decision = 'BLOCK'")
    eng.storage.conn.commit()
    r = what_if(eng.storage, thresholds={"risk_block_threshold": 0.7})
    assert r["valid"] is False and r["reason"] == "chain_invalid"
    assert "tighter" not in r
    assert "NOT RUN" in render_markdown(r)


@pytest.mark.parametrize("bad", [{"risk_block_treshold": 0.7}, {"risk_block_threshold": float("nan")},
                                 {"risk_block_threshold": "0.7"}, {"risk_block_threshold": True},
                                 {"risk_block_threshold": float("inf")}, [("risk_block_threshold", 0.7)]])
def test_bad_proposals_are_refused_not_ignored(eng, bad):
    with pytest.raises(ValueError):
        what_if(eng.storage, thresholds=bad)


@pytest.mark.parametrize("kw", [{"rule_id": "governance-rule-table/v9"}, {"since": float("nan")},
                                {"until": "x"}, {"max_listed": -1}])
def test_bad_options_are_refused(eng, kw):
    with pytest.raises(ValueError):
        what_if(eng.storage, **kw)


def test_known_threshold_keys_match_what_the_engine_records(eng):
    write(eng, "ALLOW")
    eng.signals.risk_signal = lambda **kw: {"risk_signal": 0.1, "qualitative_level": "t"}
    tok = eng.security.generate_token("u", "operator")
    res = asyncio.run(eng.execute_governed_action({"action": "ping"}, tok))["result"]
    md = json.loads(eng.storage.conn.execute("SELECT metadata FROM audit_log WHERE id = ?",
                                             (res["entry_id"],)).fetchone()[0])
    assert set(md["decision_thresholds"]) == set(THRESHOLD_KEYS)


def test_listing_is_capped_but_counts_are_complete(eng):
    for _ in range(5):
        write(eng, "REVIEW", risk_signal=0.75)
    r = what_if(eng.storage, thresholds={"risk_block_threshold": 0.7}, max_listed=2)
    assert r["tighter"] == 5 and len(r["tighter_rows"]) == 2 and r["listed_capped"]


def test_read_only(eng):
    fleet(eng)
    before = eng.storage.conn.execute("SELECT COUNT(*), MAX(rowid) FROM audit_log").fetchone()
    what_if(eng.storage, thresholds={"risk_block_threshold": 0.5}, rule_id=V2)
    assert eng.storage.conn.execute("SELECT COUNT(*), MAX(rowid) FROM audit_log").fetchone() == before
    assert eng.storage.verify_chain()["valid"]


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def test_cli(eng, tmp_path):
    fleet(eng)
    eng.storage.close()
    db = Path(eng.config["db_path"])
    cmd = [sys.executable, str(ROOT / "scripts" / "what_if_replay.py"), "--db", str(db)]
    out = subprocess.run(cmd + ["--set", "risk_block_threshold=0.7", "--json"],
                         capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr
    assert json.loads(out.stdout)["tighter"] == 1
    out = subprocess.run(cmd + ["--set", "risk_block_treshold=0.7"], capture_output=True, text=True, timeout=120)
    assert out.returncode == 2 and "unknown threshold" in out.stderr
    con = sqlite3.connect(str(db))
    con.execute("UPDATE audit_log SET decision = 'ALLOW'")
    con.commit()
    con.close()
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    assert out.returncode == 1 and "NOT RUN" in out.stdout

"""Drift detection (governed_stack.drift): per-agent one-sided CUSUM over the
signed audit log, read-only."""
from __future__ import annotations

import random

import certified_governance_unified as cg
import pytest

from governed_stack.drift import cusum, detect_drift, render_markdown


@pytest.fixture()
def storage(tmp_path):
    crypto = cg.CryptoEngine(private_key_path=str(tmp_path / "k.pem"))
    s = cg.AuditStorage(str(tmp_path / "audit.db"), crypto)
    yield s
    s.close()


def log(storage, user, risk, decision="ALLOW"):
    md = {"user": user, "decision_inputs": {"risk_signal": risk}}
    return storage.log_decision(intent={"action": "x"}, decision=decision, result="r",
                                verification_score=0.9, risk_signal=risk if isinstance(risk, float) else 0.0,
                                anomaly_signal=0.0, policy_reasons=[], metadata=md)


def series(storage, user, n, mean, sd, seed):
    rnd = random.Random(seed)
    return [log(storage, user, max(0.0, rnd.gauss(mean, sd))) for _ in range(n)]


# ---------------------------------------------------------------------------
# The CUSUM itself
# ---------------------------------------------------------------------------

def test_cusum_alarm_index_and_reset_at_zero():
    assert cusum([0.0] * 10, 0.0, 0.1, 1.0) == (None, 0.0)
    # Each step adds 0.5 - 0 - 0.1 = 0.4: 0.4, 0.8, 1.2 > 1.0 at index 2.
    assert cusum([0.5] * 5, 0.0, 0.1, 1.0)[0] == 2
    # Falling values never accumulate below zero, so a later rise starts fresh.
    alarm, _ = cusum([-5.0] * 10 + [0.5] * 3, 0.0, 0.1, 1.0)
    assert alarm == 12


def test_cusum_needs_strictly_more_than_h():
    assert cusum([1.1], 0.0, 0.1, 1.0)[0] is None            # exactly h
    assert cusum([1.1000001], 0.0, 0.1, 1.0)[0] == 0


# ---------------------------------------------------------------------------
# Over the audit log
# ---------------------------------------------------------------------------

def test_a_stable_agent_raises_no_alarm(storage):
    series(storage, "agent-1", 300, 0.2, 0.05, seed=1)
    r = detect_drift(storage)
    assert r["valid"] and r["alarms"] == []
    assert r["agents"]["agent-1"]["status"] == "ok"


def test_an_upward_shift_is_caught_soon_after_it_starts(storage):
    series(storage, "agent-1", 100, 0.2, 0.05, seed=2)
    shifted = series(storage, "agent-1", 60, 0.3, 0.05, seed=3)   # +2 sd from decision 101
    r = detect_drift(storage, baseline=100)
    a = r["agents"]["agent-1"]
    assert r["alarms"] == ["agent-1"] and a["status"] == "alarm"
    assert a["alarm_after"] <= 15
    assert a["alarm_entry_id"] in shifted
    assert "agent-1" in render_markdown(r)


def test_a_downward_shift_is_not_flagged(storage):
    series(storage, "agent-1", 100, 0.4, 0.05, seed=4)
    series(storage, "agent-1", 100, 0.1, 0.05, seed=5)
    assert detect_drift(storage, baseline=100)["alarms"] == []


def test_agents_are_judged_separately(storage):
    series(storage, "calm", 160, 0.2, 0.05, seed=6)
    series(storage, "drifting", 100, 0.2, 0.05, seed=7)
    series(storage, "drifting", 60, 0.35, 0.05, seed=8)
    r = detect_drift(storage, baseline=100)
    assert r["alarms"] == ["drifting"] and r["agents"]["calm"]["status"] == "ok"


def test_escalation_rate_drift(storage):
    rnd = random.Random(9)
    for _ in range(100):
        log(storage, "agent-1", 0.1, "REVIEW" if rnd.random() < 0.05 else "ALLOW")
    for _ in range(60):
        log(storage, "agent-1", 0.1, "REVIEW" if rnd.random() < 0.5 else "ALLOW")
    assert detect_drift(storage, metric="escalation", baseline=100)["alarms"] == ["agent-1"]
    assert detect_drift(storage, metric="risk", baseline=100)["alarms"] == []


def test_short_histories_are_reported_not_judged(storage):
    series(storage, "new", 20, 0.9, 0.05, seed=10)
    r = detect_drift(storage, baseline=50)
    assert r["agents"]["new"] == {"status": "insufficient_data", "observations": 20}
    assert r["alarms"] == []


def test_a_constant_baseline_uses_the_sd_floor(storage):
    for _ in range(60):
        log(storage, "agent-1", 0.2)
    log(storage, "agent-1", 0.2000001)                        # a rounding-level change
    r = detect_drift(storage, baseline=60)
    assert r["agents"]["agent-1"]["status"] == "ok"
    for _ in range(10):
        log(storage, "agent-1", 0.3)                          # a real change: 10 floors up
    assert detect_drift(storage, baseline=60)["alarms"] == ["agent-1"]


def test_rows_without_a_user_or_a_finite_risk_are_skipped(storage):
    series(storage, "agent-1", 60, 0.2, 0.05, seed=11)
    storage.log_decision(intent={}, decision="ALLOW", result="r", verification_score=0.9,
                         risk_signal=0.0, anomaly_signal=0.0, policy_reasons=[], metadata={})
    log(storage, "agent-1", "nan")
    r = detect_drift(storage, baseline=50)
    assert r["rows_skipped"] == 2 and r["agents"]["agent-1"]["observations"] == 60


def test_deterministic(storage):
    series(storage, "agent-1", 120, 0.2, 0.05, seed=12)
    assert detect_drift(storage) == detect_drift(storage)


def test_read_only(storage):
    series(storage, "agent-1", 60, 0.2, 0.05, seed=13)
    before = storage.conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
    detect_drift(storage)
    assert storage.conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0] == before
    assert storage.verify_chain()["valid"]


def test_a_tampered_chain_gives_no_report(storage):
    series(storage, "agent-1", 60, 0.2, 0.05, seed=14)
    storage.conn.execute("UPDATE audit_log SET decision = 'BLOCK' WHERE rowid = 3")
    storage.conn.commit()
    r = detect_drift(storage)
    assert r["valid"] is False and r["reason"] == "chain_invalid" and "alarms" not in r
    assert "NOT RUN" in render_markdown(r)


@pytest.mark.parametrize("kw", [{"metric": "latency"}, {"baseline": 5}, {"baseline": 50.0},
                                {"k_sd": 0}, {"h_sd": float("nan")}, {"min_sd": -1},
                                {"since": "yesterday"}, {"k_sd": True}])
def test_bad_parameters_are_refused(storage, kw):
    with pytest.raises(ValueError):
        detect_drift(storage, **kw)


def test_the_baseline_is_the_first_decisions_not_the_whole_history(storage):
    """A long, sustained shift must not be absorbed into the reference: the
    baseline is the agent's first ``baseline`` decisions only."""
    series(storage, "agent-1", 50, 0.2, 0.02, seed=15)
    series(storage, "agent-1", 400, 0.3, 0.02, seed=16)
    r = detect_drift(storage, baseline=50)
    a = r["agents"]["agent-1"]
    assert a["baseline_mean"] == pytest.approx(0.2, abs=0.01)
    assert a["status"] == "alarm" and a["alarm_after"] <= 5


def test_cli_exit_codes(tmp_path):
    import json
    import subprocess
    import sys
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    crypto = cg.CryptoEngine(private_key_path=str(tmp_path / "signing_key.pem"))
    s = cg.AuditStorage(str(tmp_path / "audit.db"), crypto)
    series(s, "agent-1", 60, 0.2, 0.05, seed=17)
    s.close()
    cmd = [sys.executable, str(root / "scripts" / "drift_report.py"), "--db", str(tmp_path / "audit.db")]
    out = subprocess.run(cmd + ["--json"], capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr
    assert json.loads(out.stdout)["alarms"] == []
    s = cg.AuditStorage(str(tmp_path / "audit.db"), crypto)
    series(s, "agent-1", 30, 0.6, 0.05, seed=18)
    s.close()
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    assert out.returncode == 3 and "agent-1" in out.stdout
    assert subprocess.run(cmd + ["--metric", "latency"], capture_output=True, text=True,
                          timeout=120).returncode == 2


def test_an_unrecognised_decision_counts_as_an_escalation(storage):
    for _ in range(60):
        log(storage, "agent-1", 0.1, "ALLOW")
    for _ in range(10):
        log(storage, "agent-1", 0.1, "block")                 # not exactly ALLOW
    r = detect_drift(storage, metric="escalation", baseline=60)
    assert r["alarms"] == ["agent-1"] and r["rows_skipped"] == 0

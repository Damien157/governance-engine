"""Drift detection: flag agents whose behaviour has shifted upward.

A read-only monitor over the signed audit log. For each agent (the signed
``user`` in the row metadata), in chain order, it runs a one-sided CUSUM
(Page, 1954) on one of:

* ``risk``: the signed risk_signal of each decision;
* ``escalation``: 0 for each ALLOW, 1 for anything else (REVIEW, BLOCK, or
  an unrecognised value, which counts against the agent).

The first ``baseline`` observations of an agent set its reference mean and
standard deviation. After that, S = max(0, S + x - mean - k) and an alarm is
raised the first time S > h. Defaults are the textbook choices k = 0.5 sd and
h = 5 sd, so a sustained upward shift of about one standard deviation is
caught within roughly ten decisions while ordinary noise rarely trips it.
Only upward drift is flagged: falling risk is not a governance concern.

It decides nothing and writes nothing. It runs only on a chain that verifies,
so every value it reads is signed. Deterministic: the same log gives the same
report. A risk officer acts on an alarm through the existing controls (an
exposure budget or thresholds, checked first with governed_stack.what_if).
Feeding alarms into live decisions would need a new rule-table version and
thresholds calibrated on real data; it is deliberately not done here.
"""
from __future__ import annotations

import json
import math
import statistics
from typing import Any, Dict, List, Mapping, Optional, Tuple

METRICS = ("risk", "escalation")


def cusum(xs: List[float], mean: float, k: float, h: float) -> Tuple[Optional[int], float]:
    """One-sided upper CUSUM. Returns (index of the first alarm or None, the
    final statistic)."""
    s = 0.0
    alarm: Optional[int] = None
    for i, x in enumerate(xs):
        s = max(0.0, s + (x - mean - k))
        if alarm is None and s > h:
            alarm = i
    return alarm, s


def _finite(v: Any) -> Optional[float]:
    if type(v) in (int, float) and math.isfinite(v):
        return float(v)
    return None


def _check(name: str, v: Any, *, positive: bool = True, allow_none: bool = False) -> Optional[float]:
    if v is None and allow_none:
        return None
    f = _finite(v)
    if f is None or (positive and f <= 0):
        raise ValueError(f"{name} must be a finite {'positive ' if positive else ''}number, got {v!r}")
    return f


def detect_drift(
    storage: Any,
    *,
    metric: str = "risk",
    baseline: int = 50,
    k_sd: float = 0.5,
    h_sd: float = 5.0,
    min_sd: float = 0.01,
    since: Optional[float] = None,
) -> Dict[str, Any]:
    """Run the per-agent CUSUM over the verified log.

    ``baseline``: observations per agent used for the reference (>= 10).
    ``k_sd`` / ``h_sd``: allowance and decision interval in reference standard
    deviations. ``min_sd``: floor on the reference sd, so an agent whose
    baseline is perfectly constant is not alarmed by the first tiny change.
    ``since``: ignore rows before this timestamp.
    """
    if metric not in METRICS:
        raise ValueError(f"metric must be one of {METRICS}, got {metric!r}")
    if type(baseline) is not int or baseline < 10:
        raise ValueError("baseline must be an int >= 10")
    k_sd = _check("k_sd", k_sd)  # type: ignore[assignment]
    h_sd = _check("h_sd", h_sd)  # type: ignore[assignment]
    min_sd = _check("min_sd", min_sd)  # type: ignore[assignment]
    since = _check("since", since, positive=False, allow_none=True)

    chain = storage.verify_chain()
    if not chain.get("valid"):
        return {"valid": False, "reason": "chain_invalid", "chain": chain}

    series: Dict[str, List[Tuple[str, float]]] = {}
    skipped = 0
    for row in storage.conn.execute(
            "SELECT id, timestamp, decision, metadata FROM audit_log ORDER BY timestamp ASC, rowid ASC"):
        if since is not None and row["timestamp"] < since:
            continue
        try:
            md = json.loads(row["metadata"]) if row["metadata"] else {}
        except (TypeError, ValueError):
            md = {}
        user = md.get("user") if isinstance(md, dict) else None
        inputs = md.get("decision_inputs") if isinstance(md, dict) else None
        if type(user) is not str or not user or not isinstance(inputs, dict):
            skipped += 1
            continue
        if metric == "risk":
            x = _finite(inputs.get("risk_signal"))
            if x is None:
                skipped += 1
                continue
        else:
            # Anything that is not exactly ALLOW counts as an escalation
            # (fail closed: an odd value can only raise the rate).
            x = 0.0 if row["decision"] == "ALLOW" else 1.0
        series.setdefault(user, []).append((row["id"], x))

    agents: Dict[str, Dict[str, Any]] = {}
    alarms: List[str] = []
    for user in sorted(series):
        obs = series[user]
        if len(obs) <= baseline:
            agents[user] = {"status": "insufficient_data", "observations": len(obs)}
            continue
        ref = [x for _, x in obs[:baseline]]
        mean = statistics.fmean(ref)
        sd = max(statistics.pstdev(ref), float(min_sd))
        k, h = float(k_sd) * sd, float(h_sd) * sd
        rest = obs[baseline:]
        alarm_i, stat = cusum([x for _, x in rest], mean, k, h)
        entry = {"status": "alarm" if alarm_i is not None else "ok", "observations": len(obs),
                 "baseline_mean": mean, "baseline_sd": sd, "k": k, "h": h, "statistic": stat,
                 "alarm_entry_id": rest[alarm_i][0] if alarm_i is not None else None,
                 "alarm_after": alarm_i + 1 if alarm_i is not None else None}
        agents[user] = entry
        if alarm_i is not None:
            alarms.append(user)
    return {"valid": True, "metric": metric, "baseline": baseline, "k_sd": k_sd, "h_sd": h_sd,
            "agents": agents, "alarms": alarms, "rows_skipped": skipped}


def render_markdown(report: Mapping[str, Any]) -> str:
    if not report.get("valid"):
        return f"# Drift report\n\nNOT RUN: {report.get('reason', 'invalid')}. The audit chain did not verify.\n"
    lines = ["# Drift report", "",
             f"Metric: {report['metric']}. Baseline: first {report['baseline']} decisions per agent; "
             f"CUSUM k = {report['k_sd']} sd, h = {report['h_sd']} sd.", ""]
    if not report["alarms"]:
        lines.append("No agent has drifted upward.")
    for user in report["alarms"]:
        a = report["agents"][user]
        lines.append(f"- **{user}**: drift after {a['alarm_after']} decisions past the baseline "
                     f"(baseline mean {a['baseline_mean']:.3f}, first alarm at `{a['alarm_entry_id']}`)")
    short = [u for u, a in report["agents"].items() if a["status"] == "insufficient_data"]
    if short:
        lines += ["", f"Not enough history yet: {', '.join(short)}."]
    return "\n".join(lines) + "\n"

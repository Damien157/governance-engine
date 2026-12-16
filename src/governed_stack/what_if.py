"""What-if replay: how would a proposed rule change have decided past actions?

Before a threshold or rule-table version is changed, replay the logged
decisions under the proposal and report what would have come out differently.
Read-only: nothing is written to the audit log.

It runs only on a chain that verifies (signatures, links, anchor), so every
input it replays is the signed one. A row that cannot be replayed (written
before decision replay, or by a path that records no inputs) is counted, not
guessed.

For each replayable row three decisions are compared:

* ``logged``: what the engine recorded (the final decision);
* ``baseline``: the rule table's answer for the row's own inputs, under the
  rule version and thresholds the row recorded;
* ``proposed``: the rule table's answer for the same inputs under the proposed
  rule version and thresholds.

The projected final decision keeps every tightening that came from outside
the rule table: if the logged decision was stricter than the baseline (a
channel overlay, a failed audit write, a replay mismatch), the projection is
the stricter of that and the proposal. So a change can only move a row by what
the rule table itself would do differently.

Proposed thresholds must name known threshold keys with finite numbers; an
unknown key or a bad value raises ValueError instead of being ignored, so a
typo cannot produce a report that silently tested nothing.
"""
from __future__ import annotations

import json
import math
import sys
from typing import Any, Dict, Iterable, List, Mapping, Optional

DECISIONS = ("ALLOW", "REVIEW", "BLOCK")
THRESHOLD_KEYS = (
    "integrity_block_threshold",
    "risk_block_threshold",
    "risk_review_threshold",
    "flow_review_utilization",
    "voucher_risk_ceiling",
)


def _engine(storage: Any):
    """The engine module the storage object belongs to. hais/ has a re-export
    shim of the same name that loads the root module under another name, so
    use whichever module actually defined the storage class."""
    mod = sys.modules.get(type(storage).__module__)
    if mod is not None and hasattr(mod, "replay_decision") and hasattr(mod, "_DECISION_RANK"):
        return mod
    import certified_governance_unified as cg

    return cg


def _check_overrides(thresholds: Optional[Mapping[str, Any]]) -> Dict[str, float]:
    if thresholds is None:
        return {}
    if not isinstance(thresholds, Mapping):
        raise ValueError("thresholds must be a mapping")
    out: Dict[str, float] = {}
    for k, v in thresholds.items():
        if k not in THRESHOLD_KEYS:
            raise ValueError(f"unknown threshold {k!r}; known: {', '.join(THRESHOLD_KEYS)}")
        if type(v) not in (int, float) or not math.isfinite(v):
            raise ValueError(f"threshold {k!r} must be a finite number, got {v!r}")
        out[k] = float(v)
    return out


def what_if(
    storage: Any,
    *,
    thresholds: Optional[Mapping[str, Any]] = None,
    rule_id: Optional[str] = None,
    since: Optional[float] = None,
    until: Optional[float] = None,
    max_listed: int = 200,
) -> Dict[str, Any]:
    """Replay the verified log under a proposed rule change.

    ``thresholds``: overrides merged over each row's recorded thresholds.
    ``rule_id``: replay every row under this rule-table version (default: the
    version each row recorded). ``since`` / ``until``: optional timestamp
    window (inclusive). ``max_listed``: cap on the changed rows listed (counts
    are always complete).
    """
    cg = _engine(storage)
    overrides = _check_overrides(thresholds)
    if rule_id is not None and rule_id not in cg.DECISION_RULE_IDS:
        raise ValueError(f"unknown rule id {rule_id!r}; known: {', '.join(cg.DECISION_RULE_IDS)}")
    if type(max_listed) is not int or max_listed < 0:
        raise ValueError("max_listed must be a non-negative int")
    for name, t in (("since", since), ("until", until)):
        if t is not None and (type(t) not in (int, float) or not math.isfinite(t)):
            raise ValueError(f"{name} must be a finite timestamp")

    chain = storage.verify_chain()
    if not chain.get("valid"):
        return {"valid": False, "reason": "chain_invalid", "chain": chain}

    rank = cg._DECISION_RANK
    transitions: Dict[str, Dict[str, int]] = {a: {b: 0 for b in DECISIONS} for a in DECISIONS}
    rule_changes: Dict[str, Dict[str, int]] = {a: {b: 0 for b in DECISIONS} for a in DECISIONS}
    tighter: List[Dict[str, Any]] = []
    looser: List[Dict[str, Any]] = []
    n_tighter = n_looser = n_same = 0
    checked = not_replayable = outside_window = 0

    rows: Iterable[Any] = storage.conn.execute(
        "SELECT id, timestamp, decision, metadata, hash_schema FROM audit_log "
        "ORDER BY timestamp ASC, rowid ASC")
    for r in rows:
        ts = r["timestamp"]
        if (since is not None and ts < since) or (until is not None and ts > until):
            outside_window += 1
            continue
        try:
            md = json.loads(r["metadata"]) if r["metadata"] else {}
        except (TypeError, ValueError):
            md = {}
        inputs = md.get("decision_inputs") if isinstance(md, dict) else None
        recorded_t = md.get("decision_thresholds") if isinstance(md, dict) else None
        logged = r["decision"]
        if (r["hash_schema"] != 2 or not isinstance(inputs, dict)
                or not isinstance(recorded_t, dict) or logged not in rank):
            not_replayable += 1
            continue
        checked += 1
        rec = md.get("decision_replay")
        if not isinstance(rec, dict):
            rec = {}
        row_rule = rec.get("rule")
        baseline = cg.replay_decision(inputs, recorded_t, row_rule)
        proposed = cg.replay_decision(inputs, {**recorded_t, **overrides},
                                      rule_id if rule_id is not None else row_rule)
        # Keep tightenings from outside the rule table.
        final = cg.stricter_decision(proposed, logged) if rank[logged] > rank[baseline] else proposed
        rule_changes[baseline][proposed] += 1
        transitions[logged][final] += 1
        if rank[final] > rank[logged]:
            n_tighter += 1
            if len(tighter) < max_listed:
                tighter.append({"id": r["id"], "timestamp": ts, "logged": logged, "projected": final})
        elif rank[final] < rank[logged]:
            n_looser += 1
            if len(looser) < max_listed:
                looser.append({"id": r["id"], "timestamp": ts, "logged": logged, "projected": final})
        else:
            n_same += 1

    return {
        "valid": True,
        "proposal": {"thresholds": overrides, "rule_id": rule_id},
        "window": {"since": since, "until": until},
        "checked": checked,
        "not_replayable": not_replayable,
        "outside_window": outside_window,
        "unchanged": n_same,
        "tighter": n_tighter,
        "looser": n_looser,
        "transitions": transitions,          # logged -> projected final
        "rule_table_changes": rule_changes,  # baseline -> proposed (rule table only)
        "tighter_rows": tighter,
        "looser_rows": looser,
        "listed_capped": n_tighter > len(tighter) or n_looser > len(looser),
    }


def render_markdown(report: Mapping[str, Any]) -> str:
    """A short report a risk officer can read."""
    if not report.get("valid"):
        return f"# What-if replay\n\nNOT RUN: {report.get('reason', 'invalid')}. The audit chain did not verify.\n"
    p = report["proposal"]
    lines = ["# What-if replay", "",
             f"Proposal: thresholds {p['thresholds'] or '(unchanged)'}; "
             f"rule table {p['rule_id'] or '(as recorded per row)'}.", "",
             f"Decisions replayed: {report['checked']} "
             f"(not replayable: {report['not_replayable']}, outside window: {report['outside_window']}).", "",
             f"- Stricter under the proposal: **{report['tighter']}**",
             f"- Looser under the proposal: **{report['looser']}**",
             f"- Unchanged: {report['unchanged']}", "",
             "| Logged \\ Projected | ALLOW | REVIEW | BLOCK |", "|---|---|---|---|"]
    for a in DECISIONS:
        row = report["transitions"][a]
        lines.append(f"| {a} | {row['ALLOW']} | {row['REVIEW']} | {row['BLOCK']} |")
    if report["looser_rows"]:
        lines += ["", "## Decisions that would become looser", ""]
        lines += [f"- `{x['id']}`: {x['logged']} -> {x['projected']}" for x in report["looser_rows"]]
    if report["listed_capped"]:
        lines += ["", "(Row lists are capped; counts are complete.)"]
    return "\n".join(lines) + "\n"

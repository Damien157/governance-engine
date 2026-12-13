"""Checks for rows written by the haven-core gate (#71, governed_stack.haven_gate).

Three row kinds, identified by the ``result`` column and an ``engine_version``
starting with "haven-core":

* ``haven_gate``: one verdict. Final decision = strictest of the stack's
  decision and Haven's (tighten-only); carries the rule-set hash.
* ``haven_lifecycle``: approve / begin_execution / complete / revoke /
  rotate_rules, with ok, state and the rule-set hash at that moment.
* ``haven_rules``: a rule-set manifest (version, hash = sha256(snapshot),
  prev_hash) or a Rekor proof for one.

Re-implemented from the documented format; haven_core is not imported.
"""
from __future__ import annotations

import hashlib
from typing import Any, Dict, List, Optional

from .checks import CheckResult, kind_of
from .evidence import Evidence, Row
from .trust import TrustInputs

_RANK = {"ALLOW": 0, "REVIEW": 1, "BLOCK": 2}
_HEX = set("0123456789abcdef")

HAVEN_KINDS = ("haven_gate", "haven_lifecycle", "haven_rules")
# SQL pre-filter: a superset of haven rows (LIKE is case-insensitive), so no
# haven row is skipped; haven_kind() re-checks every row exactly.
HAVEN_WHERE = "o.engine_version LIKE 'haven-core%'"


def haven_kind(row: Row) -> Optional[str]:
    raw = row.raw
    if not str(raw.get("engine_version") or "").startswith("haven-core"):
        return None
    res = raw.get("result")
    return res if res in HAVEN_KINDS else None


def _hex64(v: Any) -> bool:
    return isinstance(v, str) and len(v) == 64 and set(v) <= _HEX


def _strictest(a: Any, b: Any) -> Optional[str]:
    if a not in _RANK or b not in _RANK:
        return None
    return a if _RANK[a] >= _RANK[b] else b


# ---------------------------------------------------------------------------
# UEV-05: replay the tighten-only rule
# ---------------------------------------------------------------------------

def replay(ev: Evidence, res: CheckResult) -> None:
    n = 0
    for row in ev.iter_rows(HAVEN_WHERE):
        if haven_kind(row) != "haven_gate":
            continue
        n += 1
        md = row.md()
        stack, haven, final = md.get("stack_decision"), md.get("haven_decision"), md.get("final_decision")
        expected = _strictest(stack, haven)
        if expected is None or final not in _RANK:
            res.fail("DECISION_EVIDENCE_MISSING", entry_id=row.id,
                     detail="haven gate row lacks valid stack/haven/final decisions")
            continue
        if row.decision not in _RANK or _RANK[row.decision] < _RANK[expected] or _RANK[final] < _RANK[expected]:
            res.fail("DECISION_LOOSER_THAN_RULE", entry_id=row.id, logged=row.decision,
                     rule_gives=expected, detail="haven gate: final must be the strictest of stack and haven")
        elif row.decision != final:
            res.fail("DECISION_INVALID", entry_id=row.id, detail="row decision differs from final_decision")
        link_id = md.get("haven_for")
        link = ev.get(link_id)
        if link is None or link.index >= row.index:
            res.fail("HAVEN_LINK_INVALID", entry_id=row.id, detail="stack row missing or later")
        elif link.decision not in _RANK or _RANK[str(stack)] < _RANK[link.decision]:
            res.fail("HAVEN_LINK_INVALID", entry_id=row.id,
                     detail=f"stack_decision {stack} is looser than the linked row's {link.decision}")
    res.stats["haven_gate_rows"] = n


# ---------------------------------------------------------------------------
# UEV-06: rule manifests and the rule set in force
# ---------------------------------------------------------------------------

def policy(ev: Evidence, trust: TrustInputs, res: CheckResult) -> None:
    current: Optional[str] = None
    last_version = 0
    manifests = 0
    unregistered_note = False
    reg = trust.policy
    for row in ev.iter_rows(HAVEN_WHERE):
        k = haven_kind(row)
        if k is None:
            continue
        md = row.md()
        if k == "haven_rules":
            if md.get("haven_rules") != "manifest":
                continue  # a proof row; Rekor receipts are not verified in this version
            m = md.get("manifest")
            problem = _manifest_problem(m, current, last_version)
            if problem or not isinstance(m, dict):
                res.fail("HAVEN_MANIFEST_INVALID", entry_id=row.id, detail=problem or "malformed")
                continue
            current, last_version = m["hash"], m["version"]
            manifests += 1
            continue
        rh = md.get("ruleset_hash")
        if not _hex64(rh):
            res.fail("POLICY_BINDING_MISMATCH", entry_id=row.id, detail="no rule-set hash recorded")
            continue
        if current is None or rh != current:
            res.fail("POLICY_NOT_MANIFESTED", entry_id=row.id,
                     detail="decision made under a rule set whose manifest is not the latest in the chain")
        if k == "haven_gate":
            if reg is None:
                continue  # registry absence already makes the check INDETERMINATE
            known = [e for e in reg.haven_rulesets if e.value == rh]
            if not reg.haven_rulesets and not unregistered_note:
                res.indeterminate("no trusted haven rule-set hashes supplied")
                unregistered_note = True
            elif reg.haven_rulesets and not known:
                res.fail("POLICY_UNKNOWN", entry_id=row.id, detail="haven rule set not in the trusted registry")
            elif known and not any(e.effective_at(row.ts) for e in known):
                res.fail("POLICY_NOT_EFFECTIVE", entry_id=row.id, detail="haven rule set not in force then")
    res.stats["haven_manifests"] = manifests
    if manifests:
        res.notes.append("Haven manifests: hashes, links and versions are checked; whether each "
                         "rotation was really tighten-only is not re-judged.")


def _manifest_problem(m: Any, prev: Optional[str], last_version: int) -> Optional[str]:
    if not isinstance(m, dict) or m.get("schema") != "haven-rule-manifest-1":
        return "malformed manifest"
    if set(m) - {"schema", "version", "hash", "prev_hash", "snapshot", "rekor_proof"}:
        return "unknown manifest fields"
    v, h, p, snap = m.get("version"), m.get("hash"), m.get("prev_hash"), m.get("snapshot")
    if type(v) is not int or v <= last_version:
        return "manifest version does not increase"
    if not _hex64(h) or not isinstance(snap, str) or hashlib.sha256(snap.encode("utf-8")).hexdigest() != h:
        return "manifest snapshot does not hash to its hash"
    if p != prev:
        return "manifest does not link to the previous manifest"
    return None


# ---------------------------------------------------------------------------
# UEV-10: Haven lifecycle (approval and execution)
# ---------------------------------------------------------------------------

def lifecycle(ev: Evidence, res: CheckResult) -> None:
    # Two passes so memory holds only proposals that have lifecycle steps,
    # not every gate verdict in the chain.
    steps: Dict[str, List[Row]] = {}
    for row in ev.iter_rows(HAVEN_WHERE):
        pid = row.md().get("proposal_id")
        if isinstance(pid, str) and haven_kind(row) == "haven_lifecycle":
            steps.setdefault(pid, []).append(row.slim())
    gates: Dict[str, List[Row]] = {}
    if steps:
        for row in ev.iter_rows(HAVEN_WHERE):
            pid = row.md().get("proposal_id")
            if isinstance(pid, str) and pid in steps and haven_kind(row) == "haven_gate":
                gates.setdefault(pid, []).append(row.slim())
    approvals = executions = 0
    for pid, rows in steps.items():
        ok = [r for r in rows if r.md().get("ok") is True and r.decision == "ALLOW"]
        gate_rows = gates.get(pid, [])
        execs = [r for r in ok if r.md().get("haven_lifecycle") == "begin_execution"]
        appr = [r for r in ok if r.md().get("haven_lifecycle") == "approve"]
        revokes = [r for r in ok if r.md().get("haven_lifecycle") == "revoke"]
        approvals += len(appr)
        executions += len(execs)
        for a in appr:
            g = _latest_before(gate_rows, a)
            if g is None:
                res.fail("APPROVAL_INVALID", entry_id=a.id, proposal_id=pid, detail="no verdict before approval")
            elif g.md().get("haven_decision") == "BLOCK" or g.md().get("final_decision") == "BLOCK":
                res.fail("APPROVAL_OVERRODE_BLOCK", entry_id=a.id, proposal_id=pid)
            elif g.md().get("haven_decision") != "REVIEW":
                res.fail("APPROVAL_INVALID", entry_id=a.id, proposal_id=pid,
                         detail="approved a proposal that was not under review")
        if len(execs) > 1:
            res.fail("EXECUTION_DUPLICATE", proposal_id=pid, uses=[e.id for e in execs])
        for e in execs:
            g = _latest_before(gate_rows, e)
            if g is None:
                res.fail("EXECUTION_WITHOUT_DECISION", entry_id=e.id, proposal_id=pid)
                continue
            gmd = g.md()
            if any(r.index < e.index for r in revokes):
                res.fail("EXECUTION_AFTER_REVOKE", entry_id=e.id, proposal_id=pid)
            if gmd.get("stack_decision") != "ALLOW" or gmd.get("haven_decision") not in ("ALLOW", "REVIEW"):
                res.fail("EXECUTION_UNAUTHORIZED", entry_id=e.id, proposal_id=pid,
                         detail=f"stack {gmd.get('stack_decision')}, haven {gmd.get('haven_decision')}")
            elif gmd.get("haven_decision") == "REVIEW" and not any(g.index < a.index < e.index for a in appr):
                res.fail("EXECUTION_UNAUTHORIZED", entry_id=e.id, proposal_id=pid,
                         detail="REVIEW verdict with no approval before execution")
            if e.md().get("ruleset_hash") != gmd.get("ruleset_hash"):
                res.fail("APPROVAL_INVALID", entry_id=e.id, proposal_id=pid,
                         detail="rule set changed between verdict and execution")
    res.stats["haven_approvals"] = approvals
    res.stats["haven_executions"] = executions
    if approvals:
        res.indeterminate("haven approve rows don't record the approver, so approver authority "
                          "can't be checked (needs #71 to log the approver's subject and kind)")


def _latest_before(rows: List[Row], ref: Row) -> Optional[Row]:
    before = [r for r in rows if r.index < ref.index]
    return before[-1] if before else None


def is_haven(row: Row) -> bool:
    return haven_kind(row) is not None


__all__ = ["haven_kind", "is_haven", "replay", "policy", "lifecycle", "kind_of"]

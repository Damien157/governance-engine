"""Mutation cases for the meta layers (collapse analytics, governance topology,
GovernedStack wiring). Loaded by ``mutation_check.load_cases``.

Every case LOOSENS something (floor ignored, NaN accepted, threshold inverted,
exception -> ALLOW, cycle undetected, ...). The three meta-layer test files
must be GREEN on the real tree and RED with the patch applied.
"""
from __future__ import annotations

from typing import Any, Dict, List

ST = "src/governed_stack/stack.py"
CO = "src/governed_stack/collapse.py"
TP = "src/governed_stack/gov_topology.py"
TESTS = ("tests/test_meta_collapse.py", "tests/test_meta_gov_topology.py", "tests/test_meta_stack_layers.py")


def _c(id: str, title: str, file: str, old: str, new: str) -> Dict[str, Any]:
    return dict(id=id, title=title, file=file, patches=((old, new),), tests=TESTS)


CASES: List[Dict[str, Any]] = [
    # ---- stack wiring ----------------------------------------------------
    _c("meta-stack-floor-ignored", "stack ignores the meta layer floor", ST,
       "                    notes.append(f\"{tag}: stack tightens {decision} -> {tightened}\")\n                decision = tightened",
       "                    notes.append(f\"{tag}: stack tightens {decision} -> {tightened}\")\n                pass  # MUTATION"),
    _c("meta-stack-exception-allows", "a raising meta layer gives ALLOW", ST,
       'level, floor, score, rc = "ERROR", "BLOCK", 0.0, ["invalid_input"]',
       'level, floor, score, rc = "ERROR", "ALLOW", 0.0, ["invalid_input"]'),
    _c("meta-stack-level-floor-dropped", "stack trusts the reported floor over the level", ST,
       'self._META_LEVEL_FLOOR.get(level, "BLOCK"))', '"ALLOW")  # MUTATION'),
    _c("meta-stack-unknown-floor-accepted", "stack accepts floor ALLOW / misspelled floors", ST,
       'if reported is not None and _denial(reported) != reported:',
       'if False:  # MUTATION'),
    _c("meta-stack-score-unchecked", "stack accepts NaN / out-of-range scores", ST,
       "if type(score) is not float or not 0.0 <= score <= 1.0:", "if False:  # MUTATION"),
    _c("meta-stack-invalid-input-not-block", "invalid_input reason does not force BLOCK", ST,
       '                if "invalid_input" in rc:\n                    floor, score = "BLOCK", 0.0',
       '                if False:  # MUTATION\n                    floor, score = "BLOCK", 0.0'),
    _c("meta-stack-unchanged-not-logged", "meta record not logged when the decision is unchanged", ST,
       "(decision != ops_decision or meta is not None)", "decision != ops_decision"),
    _c("meta-stack-rule-hash-failure-passes", "rule-hash failure does not BLOCK", ST,
       '                reasons.append("meta_rule_hash_unavailable")\n            decision = self._tighten(decision, "BLOCK")',
       '                reasons.append("meta_rule_hash_unavailable")\n            pass  # MUTATION'),
    # ---- collapse analytics ---------------------------------------------
    _c("collapse-nan-passes", "NaN / inf accepted as numbers", CO,
       "        ok = math.isfinite(x)", "        ok = True  # MUTATION"),
    _c("collapse-inexact-types-pass", "bool / float subclasses / ints-as-bool accepted", CO,
       "    if type(x) not in (int, float):", "    if not isinstance(x, (int, float)):"),
    _c("collapse-invalid-gives-ok", "malformed input returns OK", CO,
       "    return _result(COLLAPSE, [sig], [], cfg_hash)", "    return _result(OK, [sig], [], cfg_hash)"),
    _c("collapse-drift-z-inverted", "drift significance test inverted", CO,
       "    if z >= c.drift_z_min:", "    if z <= c.drift_z_min:"),
    _c("collapse-drift-delta-inverted", "drift COLLAPSE threshold inverted", CO,
       "        if delta >= c.drift_delta_collapse:", "        if delta <= c.drift_delta_collapse:"),
    _c("collapse-rubber-stamp-inverted", "fast reviews counted as slow", CO,
       "(r.resolved_at - r.created_at) < c.min_review_dwell_s", "(r.resolved_at - r.created_at) > c.min_review_dwell_s"),
    _c("collapse-backlog-off-by-one", "backlog at the limit not flagged", CO,
       "    if pending >= c.backlog_collapse:", "    if pending > c.backlog_collapse:"),
    _c("collapse-margin-ratio-inverted", "margin COLLAPSE threshold inverted", CO,
       "            if ratio <= c.margin_drop_collapse:", "            if ratio >= c.margin_drop_collapse:"),
    _c("collapse-negative-dwell-accepted", "review resolved before creation accepted", CO,
       "            if ra < ca:", "            if False:  # MUTATION"),
    _c("collapse-concentration-never-fires", "review concentration never fires", CO,
       "    if share >= c.review_concentration_warn:", "    if share > 1.0:  # MUTATION"),
    _c("collapse-config-not-revalidated", "a poked frozen config is trusted", CO,
       "        cfg.validate()  # frozen", "        pass  # MUTATION frozen"),
    _c("collapse-counts-own-floor", "loader counts the monitor's own floor (drift self-clears)", CO,
       'eff = m.get("pre_meta_decision", m.get("to", dec))', 'eff = m.get("to", dec)'),
    _c("collapse-invalid-score-healthy", "health_score 1.0 on invalid input", CO,
       "            return 0.0\n        score = 1.0", "            return 1.0\n        score = 1.0"),
    # ---- governance topology ---------------------------------------------
    _c("topology-cycle-undetected", "SCC cycles never reported", TP,
       "                if len(comp) > 1 or v in g.get(v, ()):", "                if False:  # MUTATION"),
    _c("topology-self-loop-undetected", "self-delegation not a cycle", TP,
       "                if len(comp) > 1 or v in g.get(v, ()):", "                if len(comp) > 1:"),
    _c("topology-delegation-not-followed", "forbidden reachability checks direct capabilities only", TP,
       "                    parent[c] = b\n                    q.append(c)", "                    parent[c] = b\n                    pass  # MUTATION"),
    _c("topology-allowlist-overbroad", "any allowlist entry exempts every forbidden action", TP,
       "if act in fset and act not in ok and act not in reported:", "if act in fset and not ok and act not in reported:"),
    _c("topology-labels-unchecked", "case / lookalike labels accepted", TP,
       "    if type(x) is not str or not rx.match(x):", "    if type(x) is not str:"),
    _c("topology-malformed-ok", "malformed graph returns OK", TP,
       'return TopologyResult(BLOCK, BLOCK, (f,), {}, "malformed")', 'return TopologyResult(OK, None, (f,), {}, "malformed")'),
    _c("topology-findings-no-floor", "findings reported but no BLOCK floor", TP,
       "return TopologyResult(level, BLOCK if findings else None,", "return TopologyResult(level, None,"),
]

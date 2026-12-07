"""Governance topology diagnostics (src/governed_stack/gov_topology.py)."""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for p in reversed((ROOT / "src", ROOT, ROOT / "hais", ROOT / "imprint" / "src", ROOT / "haven2" / "src")):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from governed_stack.gov_topology import (  # noqa: E402
    BLOCK, OK, TopologyMonitor, diagnose, strongly_connected_cycles,
)


def names(r):
    return [f["name"] for f in r.findings]


class TestCycles(unittest.TestCase):
    def test_acyclic_is_ok(self):
        r = diagnose({"a": ["b", "c"], "b": ["c"], "c": []}, {"r1": ["r2"], "r2": []})
        self.assertEqual((r.level, r.floor, r.findings), (OK, None, ()))
        self.assertEqual(r.topology_score, 1.0)
        self.assertEqual(r.reason_codes, [])

    def test_two_cycle(self):
        r = diagnose({"a": ["b"], "b": ["a"]})
        self.assertEqual((r.level, r.floor), (BLOCK, BLOCK))
        self.assertEqual(r.findings[0], {"name": "delegation_cycle", "nodes": ["a", "b"]})

    def test_self_loop(self):
        self.assertEqual(diagnose({"a": ["a"]}).findings[0]["nodes"], ["a"])

    def test_long_cycle_through_undeclared_key(self):
        # c is only a target, yet c's edges are declared later: cycle a->b->c->a
        r = diagnose({"a": ["b"], "b": ["c"], "c": ["a"], "x": ["a"]})
        self.assertEqual(r.findings[0]["nodes"], ["a", "b", "c"])

    def test_undirected_cycle_is_not_a_directed_cycle(self):
        # diamond: cyclomatic number 1, but no directed cycle
        r = diagnose({"a": ["b", "c"], "b": ["d"], "c": ["d"]})
        self.assertEqual(r.level, OK)
        self.assertEqual(r.stats["delegation"]["cyclomatic"], 1)

    def test_missed_by_naive_dfs(self):
        # The case the old single-DFS invariant cycle finder missed.
        r = diagnose({"a": ["b", "c"], "b": ["a"], "c": ["b"]})
        self.assertEqual(r.findings[0]["nodes"], ["a", "b", "c"])

    def test_rule_cycle(self):
        r = diagnose(rule_deps={"r1": ["r2"], "r2": ["r3"], "r3": ["r1"]})
        self.assertEqual(names(r), ["rule_cycle"])
        self.assertEqual(r.reason_codes, ["rule_cycle"])

    def test_two_separate_cycles_both_reported(self):
        r = diagnose({"a": ["b"], "b": ["a"], "c": ["d"], "d": ["c"]})
        self.assertEqual([f["nodes"] for f in r.findings], [["a", "b"], ["c", "d"]])
        self.assertAlmostEqual(r.topology_score, 1 / 3, places=6)

    def test_deep_chain_no_recursion_error(self):
        n = 5000
        g = {f"n{i}": [f"n{i + 1}"] for i in range(n)}
        self.assertEqual(diagnose(g).level, OK)
        g[f"n{n}"] = ["n0"]
        r = diagnose(g)
        self.assertEqual(len(r.findings[0]["nodes"]), n + 1)

    def test_scc_helper_sorted(self):
        self.assertEqual(strongly_connected_cycles({"z": ("y",), "y": ("z",), "b": ("b",)}), [["b"], ["y", "z"]])


class TestForbiddenReachability(unittest.TestCase):
    def test_direct_capability(self):
        r = diagnose(capabilities={"bot": ["delete_db"]}, forbidden_actions=["delete_db"])
        self.assertEqual(r.findings[0], {"name": "forbidden_reachable", "agent": "bot", "action": "delete_db",
                                         "path": ["bot", "delete_db"]})

    def test_through_delegation_shortest_path(self):
        r = diagnose({"a": ["b", "x"], "b": ["c"], "x": ["c"], "c": []},
                     capabilities={"c": ["wire_funds"]}, forbidden_actions=["wire_funds"], allowed={"c": ["wire_funds"]})
        f = [f for f in r.findings if f["agent"] == "a"][0]
        self.assertEqual(f["path"], ["a", "b", "c", "wire_funds"])
        agents = sorted(f["agent"] for f in r.findings)
        self.assertEqual(agents, ["a", "b", "x"])  # c itself is allowed

    def test_allowed_agent_is_clean(self):
        r = diagnose(capabilities={"ops": ["delete_db"]}, forbidden_actions=["delete_db"], allowed={"ops": ["delete_db"]})
        self.assertEqual(r.level, OK)

    def test_allowlist_for_other_action_does_not_cover(self):
        r = diagnose(capabilities={"ops": ["delete_db"]}, forbidden_actions=["delete_db"], allowed={"ops": ["wire_funds"]})
        self.assertEqual(r.level, BLOCK)

    def test_unreachable_forbidden_is_clean(self):
        r = diagnose({"a": ["b"]}, capabilities={"c": ["delete_db"], "a": ["read"]}, forbidden_actions=["delete_db"],
                     allowed={"c": ["delete_db"]})
        self.assertEqual(r.level, OK)

    def test_no_forbidden_actions(self):
        self.assertEqual(diagnose(capabilities={"a": ["delete_db"]}).level, OK)

    def test_reachability_through_a_cycle_terminates(self):
        r = diagnose({"a": ["b"], "b": ["a"]}, capabilities={"b": ["x"]}, forbidden_actions=["x"])
        self.assertEqual(sorted(names(r)), ["delegation_cycle", "forbidden_reachable", "forbidden_reachable"])


class TestMalformed(unittest.TestCase):
    def assert_malformed(self, r):
        self.assertEqual((r.level, r.floor), (BLOCK, BLOCK))
        self.assertEqual(r.findings[0]["name"], "malformed_graph")
        self.assertEqual(r.topology_score, 0.0)
        self.assertEqual(r.reason_codes, ["invalid_input"])

    def test_malformed_inputs(self):
        cases = [
            dict(delegation=["a", "b"]), dict(delegation="a->b"), dict(delegation={"a": "b"}),
            dict(delegation={"a": None}), dict(delegation={1: ["b"]}), dict(delegation={"a": [1]}),
            dict(delegation={"": ["b"]}), dict(delegation={"a b": ["c"]}), dict(delegation={"a": [" b"]}),
            dict(rule_deps={"r": [None]}), dict(capabilities={"a": ["Delete_DB"]}),
            dict(capabilities={"a": ["delete db"]}), dict(capabilities={"a": ["dеlete_db"]}),  # Cyrillic e
            dict(forbidden_actions="delete_db"), dict(forbidden_actions=["DELETE_DB"]),
            dict(forbidden_actions=[None]), dict(allowed={"a": "delete_db"}), dict(delegation={"a": {"b": 1}}),
        ]
        for kw in cases:
            with self.subTest(kw=repr(kw)):
                self.assert_malformed(diagnose(**kw))

    def test_too_large(self):
        g = {f"n{i}": [] for i in range(10_001)}
        self.assert_malformed(diagnose(g))

    def test_label_with_str_subclass(self):
        class S(str):
            pass
        self.assert_malformed(diagnose({S("a"): ["b"]}))


class TestResult(unittest.TestCase):
    def test_hash_and_audit_deterministic(self):
        a = diagnose({"a": ["c", "b"]}).to_audit()
        b = diagnose({"a": {"b", "c"}}).to_audit()  # same graph, other container/order
        self.assertEqual(a, b)
        json.dumps(a, allow_nan=False)
        self.assertNotEqual(a["config_hash"], diagnose({"a": ["b"]}).to_audit()["config_hash"])

    def test_monitor_freezes_config(self):
        g = {"a": ["b"]}
        m = TopologyMonitor(delegation=g)
        g["b"] = ["a"]  # mutate after construction
        self.assertEqual(m.check().level, OK)

    def test_monitor_keeps_malformed_malformed(self):
        for kw in (dict(delegation={"a": [1]}), dict(delegation={2: ["a"]}), dict(delegation="x"),
                   dict(forbidden_actions=[object()]), dict(capabilities={"a": "x"})):
            with self.subTest(kw=repr(kw)):
                self.assertEqual(TopologyMonitor(**kw).check().level, BLOCK)

    def test_monitor_cycle(self):
        self.assertEqual(TopologyMonitor(rule_deps={"r": ["r"]}).check().floor, BLOCK)


class TestMutationCases(unittest.TestCase):
    def test_every_meta_mutation_case_applies_exactly_once(self):
        sys.path.insert(0, str(ROOT / "scripts"))
        import mutation_check as mc
        from mutation_cases_meta_layers import CASES

        ids = [c["id"] for c in CASES]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertGreaterEqual(len(ids), 25)
        self.assertLessEqual(set(ids), {c.id for c in mc.load_cases()})
        for c in map(lambda d: mc.Case(**d), CASES):
            text = (ROOT / c.file).read_text(encoding="utf-8")
            self.assertNotEqual(mc.apply(text, c.patches, c.id), text, c.id)


if __name__ == "__main__":
    unittest.main()

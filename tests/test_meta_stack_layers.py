"""GovernedStack wiring of the meta layers (collapse analytics, governance topology).

Opt-in, tighten-only, fail-closed, and one deterministic combined record per
decision in the signed audit chain.
"""
from __future__ import annotations

import asyncio
import itertools
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
for p in reversed((ROOT / "src", ROOT, ROOT / "hais", ROOT / "imprint" / "src", ROOT / "haven2" / "src")):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from certified_governance_unified import CryptoEngine  # noqa: E402

from governed_stack import GovernedStack  # noqa: E402
from governed_stack.collapse import CollapseMonitor  # noqa: E402
from governed_stack.gov_topology import TopologyMonitor  # noqa: E402

RANK = {"ALLOW": 0, "REVIEW": 1, "BLOCK": 2}
RECORD_KEYS = {"decision", "health_score", "topology_score", "rule_hash", "chain_head", "reasons"}
_n = itertools.count()


class Fake:
    """A meta layer returning whatever the test wants."""

    def __init__(self, level="OK", floor=None, score=1.0, codes=(), audit=None, raises=None, attr="health_score"):
        self.level, self.floor_, self.score, self.codes = level, floor, score, list(codes)
        self.audit, self.raises, self.attr = audit, raises, attr
        self.calls = 0

    def check(self, ctx=None):
        self.calls += 1
        if self.raises:
            raise self.raises
        res = SimpleNamespace(floor=self.floor_, reason_codes=self.codes,
                              to_audit=lambda: self.audit if self.audit is not None else
                              {"layer": "fake", "level": self.level, "floor": self.floor_})
        setattr(res, self.attr, self.score)
        return res


def topo(**kw):
    return Fake(attr="topology_score", **kw)


class Base(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.crypto = CryptoEngine(private_key_path=None)

    def make(self, **kw):
        d = tempfile.mkdtemp()
        s = GovernedStack(config={"db_path": os.path.join(d, "a.db"), "signing_key_path": os.path.join(d, "k.pem"),
                                  "log_level": 40}, crypto=self.crypto, **kw)
        self.addCleanup(s.engine.storage.close)
        return s

    def force_ops(self, stack, decision):
        real = stack.engine.execute_governed_action

        async def wrapped(intent, token, **k):
            ops = await real(intent, token, **k)
            ops.setdefault("result", {})["decision"] = decision
            return ops

        stack.engine.execute_governed_action = wrapped

    async def govern(self, stack, **intent):
        i = {"action": "read_file", "payload": {"path": f"notes-{next(_n)}.txt"}, **intent}
        return await stack.govern(i, stack.issue_token("alice", "user"))

    def rows(self, stack):
        return [dict(r) for r in stack.engine.storage.conn.execute("SELECT * FROM audit_log ORDER BY rowid")]

    def link_row(self, stack, env):
        fid = env["audit"]["final_entry_id"]
        return [r for r in self.rows(stack) if r["id"] == fid][0]


class TestOptIn(Base):
    async def test_absent_monitors_change_nothing(self):
        s = self.make()
        env = await self.govern(s)
        self.assertEqual(env["decision"], "ALLOW")
        self.assertNotIn("meta_layers", env["audit"])
        self.assertNotIn("meta_record", env["audit"])
        self.assertNotIn("final_entry_id", env["audit"])
        self.assertEqual([r["result"] for r in self.rows(s)], ["success"])
        self.assertTrue(s.engine.storage.verify_chain()["valid"])

    def test_defaults_are_none(self):
        s = self.make()
        self.assertIsNone(s.collapse_monitor)
        self.assertIsNone(s.topology_monitor)


class TestRecord(Base):
    async def test_ok_layers_log_record_without_changing_decision(self):
        s = self.make(collapse_monitor=Fake(), topology_monitor=topo())
        env = await self.govern(s)
        self.assertEqual(env["decision"], "ALLOW")
        row = self.link_row(s, env)
        self.assertEqual(row["result"], "stack_meta_checked")
        self.assertEqual(row["decision"], "ALLOW")
        meta = json.loads(row["metadata"])
        rec = meta["meta_record"]
        self.assertEqual(set(rec), RECORD_KEYS)
        self.assertEqual(rec, env["audit"]["meta_record"])
        self.assertEqual(rec["decision"], "ALLOW")
        self.assertEqual((rec["health_score"], rec["topology_score"]), (1.0, 1.0))
        self.assertEqual(rec["reasons"], [])
        self.assertEqual(rec["rule_hash"], s._rule_hash())
        self.assertRegex(rec["rule_hash"], r"^[0-9a-f]{64}$")
        # chain_head is the head this row was appended after: its prev_hash, not itself.
        self.assertEqual(rec["chain_head"], row["prev_hash"])
        self.assertNotEqual(rec["chain_head"], row["entry_hash"])
        self.assertEqual(meta["pre_meta_decision"], "ALLOW")
        self.assertIn("collapse", meta["meta_layers"])
        self.assertTrue(s.engine.storage.verify_chain()["valid"])
        # The record is inside the signed intent too, not just metadata.
        import base64
        intent = json.loads(base64.b64decode(json.loads(row["intent_envelope"])["data"]))
        self.assertEqual(intent["meta_record"], rec)

    async def test_record_json_is_deterministic_and_sorted(self):
        s = self.make(collapse_monitor=Fake(level="WARN", floor="REVIEW", score=0.75, codes=["approval_drift"]),
                      topology_monitor=topo())
        env = await self.govern(s)
        rec = env["audit"]["meta_record"]
        text = GovernedStack.meta_record_json(rec)
        self.assertEqual(list(json.loads(text)), sorted(RECORD_KEYS))
        self.assertEqual(text, GovernedStack.meta_record_json(dict(reversed(list(rec.items())))))
        self.assertEqual(text, json.dumps(rec, sort_keys=True, separators=(",", ":")))
        stored = json.loads(self.link_row(s, env)["metadata"])["meta_record"]
        self.assertEqual(GovernedStack.meta_record_json(stored), text)
        self.assertEqual(rec["reasons"], ["approval_drift"])
        self.assertEqual(rec["decision"], "REVIEW")

    async def test_absent_layer_score_is_null(self):
        s = self.make(collapse_monitor=Fake())
        rec = (await self.govern(s))["audit"]["meta_record"]
        self.assertIsNone(rec["topology_score"])
        s = self.make(topology_monitor=topo())
        rec = (await self.govern(s))["audit"]["meta_record"]
        self.assertIsNone(rec["health_score"])

    async def test_chain_head_tracks_each_append(self):
        s = self.make(collapse_monitor=Fake())
        for _ in range(3):
            env = await self.govern(s)
            row = self.link_row(s, env)
            self.assertEqual(env["audit"]["meta_record"]["chain_head"], row["prev_hash"])
            self.assertNotIn("meta_record_chain_head_mismatch", env.get("notes") or [])

    async def test_rule_hash_changes_with_thresholds(self):
        s = self.make(collapse_monitor=Fake())
        h1 = (await self.govern(s))["audit"]["meta_record"]["rule_hash"]
        s.engine.config["risk_review_threshold"] = 0.4
        h2 = (await self.govern(s))["audit"]["meta_record"]["rule_hash"]
        self.assertNotEqual(h1, h2)

    async def test_rule_hash_failure_is_block(self):
        s = self.make(collapse_monitor=Fake())

        def boom():
            raise RuntimeError("x")

        s._rule_hash = boom
        env = await self.govern(s)
        self.assertEqual(env["decision"], "BLOCK")
        self.assertIsNone(env["audit"]["meta_record"]["rule_hash"])
        self.assertIn("invalid_input", env["audit"]["meta_record"]["reasons"])

    async def test_link_write_failure_record_shows_block(self):
        s = self.make(collapse_monitor=Fake())
        real = s.engine.storage.log_decision

        def flaky(**kw):
            if kw.get("result") in ("stack_meta_checked", "stack_tightened"):
                raise RuntimeError("disk full")
            return real(**kw)

        s.engine.storage.log_decision = flaky
        env = await self.govern(s)
        self.assertEqual(env["decision"], "BLOCK")
        self.assertEqual(env["audit"]["meta_record"]["decision"], "BLOCK")


class TestFloors(Base):
    async def test_warn_gives_review_collapse_gives_block(self):
        for layer, kw, want in [
            ("collapse_monitor", dict(level="WARN", floor="REVIEW", score=0.75), "REVIEW"),
            ("collapse_monitor", dict(level="COLLAPSE", floor="BLOCK", score=0.25), "BLOCK"),
            ("topology_monitor", dict(level="BLOCK", floor="BLOCK", score=0.5), "BLOCK"),
        ]:
            with self.subTest(layer=layer, level=kw["level"]):
                mon = topo(**kw) if layer == "topology_monitor" else Fake(**kw)
                s = self.make(**{layer: mon})
                env = await self.govern(s)
                self.assertEqual(env["decision"], want, env["reasons"])
                row = self.link_row(s, env)
                self.assertEqual((row["result"], row["decision"]), ("stack_tightened", want))
                self.assertEqual(json.loads(row["metadata"])["pre_meta_decision"], "ALLOW")
                self.assertEqual(env["audit"]["meta_record"]["decision"], want)

    async def test_level_floor_enforced_even_if_layer_reports_none(self):
        for level, want in (("WARN", "REVIEW"), ("COLLAPSE", "BLOCK"), ("BLOCK", "BLOCK"), ("weird", "BLOCK"), ("", "BLOCK")):
            with self.subTest(level=level):
                s = self.make(collapse_monitor=Fake(level=level, floor=None, score=1.0))
                self.assertEqual((await self.govern(s))["decision"], want)

    async def test_high_score_never_loosens(self):
        s = self.make(collapse_monitor=Fake(level="WARN", floor="REVIEW", score=1.0),
                      topology_monitor=topo(level="OK", floor=None, score=1.0))
        self.assertEqual((await self.govern(s))["decision"], "REVIEW")

    async def test_never_loosens_ops_decision(self):
        for ops, layer_level in itertools.product(("REVIEW", "BLOCK"), ("OK", "WARN")):
            with self.subTest(ops=ops, layer=layer_level):
                s = self.make(collapse_monitor=Fake(level=layer_level, floor=None if layer_level == "OK" else "REVIEW"),
                              topology_monitor=topo())
                self.force_ops(s, ops)
                env = await self.govern(s)
                self.assertEqual(env["decision"], ops)
                self.assertEqual(env["audit"]["meta_record"]["decision"], ops)

    async def test_both_layers_take_the_max(self):
        s = self.make(collapse_monitor=Fake(level="WARN", floor="REVIEW", codes=["review_backlog"], score=0.75),
                      topology_monitor=topo(level="BLOCK", floor="BLOCK", codes=["rule_cycle"], score=0.5))
        env = await self.govern(s)
        self.assertEqual(env["decision"], "BLOCK")
        self.assertEqual(env["audit"]["meta_record"]["reasons"], ["review_backlog", "rule_cycle"])
        self.assertIn("meta_collapse:WARN", env["reasons"])
        self.assertIn("meta_topology:BLOCK", env["reasons"])


class TestFailClosed(Base):
    async def check_block(self, **kw):
        s = self.make(**kw)
        env = await self.govern(s)
        self.assertEqual(env["decision"], "BLOCK", env["reasons"])
        rec = env["audit"]["meta_record"]
        self.assertIn("invalid_input", rec["reasons"])
        return rec

    async def test_exception_is_block_with_score_zero(self):
        rec = await self.check_block(collapse_monitor=Fake(raises=RuntimeError("boom")))
        self.assertEqual(rec["health_score"], 0.0)
        rec = await self.check_block(topology_monitor=topo(raises=KeyError("k")))
        self.assertEqual(rec["topology_score"], 0.0)

    async def test_malformed_results_are_block(self):
        class F(float):
            pass

        bad = [
            dict(floor="ALLOW"), dict(floor="review"), dict(floor="Review"), dict(floor=1),
            dict(score=float("nan")), dict(score=1.5), dict(score=-0.1), dict(score=1), dict(score=True),
            dict(score=F(0.5)), dict(codes=["made_up"]), dict(codes=[None]),
            dict(audit={"level": "OK", "x": float("nan")}), dict(audit={"no_level": 1}),
            dict(codes=["invalid_input"]),
        ]
        for kw in bad:
            with self.subTest(kw=repr(kw)):
                rec = await self.check_block(collapse_monitor=Fake(**kw))
                self.assertEqual(rec["health_score"], 0.0)

    async def test_monitor_without_check(self):
        await self.check_block(collapse_monitor=object())


class TestRealMonitors(Base):
    async def test_real_ok(self):
        s = self.make(collapse_monitor=CollapseMonitor(), topology_monitor=TopologyMonitor(delegation={"a": ["b"]}))
        env = await self.govern(s)
        self.assertEqual(env["decision"], "ALLOW")
        rec = env["audit"]["meta_record"]
        self.assertEqual((rec["health_score"], rec["topology_score"]), (1.0, 1.0))
        self.assertEqual(rec["reasons"], ["insufficient_data"])
        self.assertTrue(s.engine.storage.verify_chain()["valid"])

    async def test_real_topology_cycle_blocks(self):
        s = self.make(topology_monitor=TopologyMonitor(delegation={"a": ["b"], "b": ["a"]},
                                                       capabilities={"b": ["delete_db"]}, forbidden_actions=["delete_db"]))
        env = await self.govern(s)
        self.assertEqual(env["decision"], "BLOCK")
        rec = env["audit"]["meta_record"]
        self.assertEqual(rec["reasons"], ["delegation_cycle", "forbidden_reachable"])
        self.assertEqual(rec["topology_score"], 0.25)

    async def test_real_collapse_backlog_from_audit_blocks(self):
        s = self.make(collapse_monitor=CollapseMonitor())
        for i in range(200):
            s.engine.storage.log_decision(intent={"i": i}, decision="REVIEW", result="review", verification_score=1.0,
                                          risk_signal=0.6, anomaly_signal=0.0, policy_reasons=[])
        env = await self.govern(s)
        self.assertEqual(env["decision"], "BLOCK")
        rec = env["audit"]["meta_record"]
        self.assertIn("review_backlog", rec["reasons"])
        self.assertEqual(rec["health_score"], 0.25)
        self.assertEqual(env["audit"]["meta_layers"]["collapse"]["level"], "COLLAPSE")

    async def test_real_collapse_drift_reviews_and_does_not_count_its_own_floor(self):
        from governed_stack.collapse import CollapseConfig

        s = self.make(collapse_monitor=CollapseMonitor(CollapseConfig(window=20, baseline=50)))
        st = s.engine.storage
        for i in range(50):  # baseline: 15% ALLOW
            st.log_decision(intent={"i": i}, decision="ALLOW" if i % 20 < 3 else "BLOCK", result="x",
                            verification_score=1.0, risk_signal=0.1, anomaly_signal=0.0, policy_reasons=[],
                            enqueue_review=False)
        envs = [await self.govern(s) for _ in range(25)]
        decisions = [e["decision"] for e in envs]
        self.assertNotIn("ALLOW", decisions[-5:])
        last = envs[-1]["audit"]["meta_layers"]["collapse"]["signals"][0]
        self.assertEqual((last["name"], last["level"], decisions[-1]), ("approval_drift", "COLLAPSE", "BLOCK"))
        # Once drift fires the new decisions are floored, but the monitor reads
        # the pre-floor decision, so the recent ALLOW rate keeps reflecting the
        # ops layer (not ~0, which is what counting its own floor would show).
        self.assertGreaterEqual(last["allow_rate_recent"], 0.8)
        self.assertTrue(st.verify_chain()["valid"])


if __name__ == "__main__":
    unittest.main()

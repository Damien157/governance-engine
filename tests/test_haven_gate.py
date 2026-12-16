"""GovernedStack + haven_core: tighten-only gate, signed audit rows, lifecycle."""
from __future__ import annotations

import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for p in reversed((ROOT / "src", ROOT, ROOT / "hais", ROOT / "imprint" / "src",
                   ROOT / "haven2" / "src", ROOT / "packages" / "haven-core" / "src")):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from certified_governance_unified import CryptoEngine  # noqa: E402
from haven_core import (  # noqa: E402
    HUMAN, Assessment, Governor, IdentityAuthority, TrustStore,
)
from haven_core.example_rules import example_ruleset  # noqa: E402

from governed_stack import GovernedStack  # noqa: E402
from governed_stack.haven_gate import HavenGate  # noqa: E402
from tests.haven_gate_anchor_support import attach_test_anchor as attach_anchor  # noqa: E402

GOOD = Assessment(risk=0.01, legality=1.0, safety=1.0, confidence=1.0)
READ = {"action": "read_file", "payload": {"path": "notes.txt"}}
HOT = {"action": "read_file", "payload": {"path": "x"}, "stress": 1.0, "drift": 1.0, "difficulty": 1.0}


class Clock:
    t = 0.0

    def __call__(self):
        return self.t


class TestHavenGate(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.crypto = CryptoEngine(private_key_path=None)

    def setUp(self):
        fd, self.db = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        self.addCleanup(self._cleanup)
        self.ids = IdentityAuthority(b"k" * 32)
        self.trust = TrustStore()
        self.trust.set("agent-1", 1.0)
        self.clock = Clock()
        self.gov = Governor(example_ruleset(), self.ids, lambda p, i: GOOD,
                            trust=self.trust, clock=self.clock)
        attach_anchor(self.gov, self.db, self.crypto)
        self.stack = self._stack(self.gov)
        self.cred = self.ids.issue("agent-1", "team-a")
        self.human = self.ids.issue("alice", "alice", HUMAN)
        self.token = self.stack.issue_token("alice", "user")

    def _stack(self, gov):
        return GovernedStack(config={"db_path": self.db, "signing_key_path": self.db + ".pem",
                                     "log_level": 40}, crypto=self.crypto, haven_governor=gov)

    def _cleanup(self):
        try:
            self.stack.engine.storage.close()
        except Exception:
            pass
        for p in (self.db, self.db + ".pem"):
            if os.path.exists(p):
                os.remove(p)

    def h(self, pid, domain="logistics", cred=None):
        return {"credential": self.cred if cred is None else cred, "domain": domain, "proposal_id": pid}

    def rows(self, result):
        con = sqlite3.connect(self.db)
        try:
            return [(d, json.loads(m) if m else {}) for d, m in con.execute(
                "SELECT decision, metadata FROM audit_log WHERE result = ? ORDER BY rowid", (result,))]
        finally:
            con.close()

    # ---- decisions ----------------------------------------------------------

    async def test_without_haven_nothing_changes(self):
        s = GovernedStack(config={"db_path": self.db, "signing_key_path": self.db + ".pem",
                                  "log_level": 40}, crypto=self.crypto)
        e = await s.govern(READ, s.issue_token("alice", "user"))
        self.assertEqual(e["decision"], "ALLOW")
        self.assertNotIn("haven", e)
        s.engine.storage.close()

    async def test_allow_and_allow_is_allow_with_signed_row(self):
        e = await self.stack.govern(READ, self.token, haven=self.h("p1"))
        self.assertEqual(e["decision"], "ALLOW")
        hv = e["haven"]
        self.assertEqual((hv["decision"], hv["lifecycle_state"]), ("ALLOW", "APPROVED"))
        self.assertEqual(hv["ruleset_hash"], example_ruleset().hash)
        self.assertEqual(hv["refs_status"], "placeholder")
        [(dec, meta)] = self.rows("haven_gate")
        self.assertEqual(dec, "ALLOW")
        self.assertEqual(meta["haven_for"], e["entry_id"])
        self.assertEqual(meta["ruleset_hash"], example_ruleset().hash)
        self.assertEqual(meta["ruleset_version"], "example-1")
        self.assertEqual(len(meta["content_hash"]), 64)
        self.assertNotIn("payload", json.dumps(meta))          # content is hashed, not stored
        self.assertTrue(self.stack.engine.storage.verify_chain()["valid"])

    async def test_haven_review_tightens_stack_allow(self):
        self.trust.set("agent-1", 0.1)
        e = await self.stack.govern(READ, self.token, haven=self.h("p2"))
        self.assertEqual(e["decision"], "REVIEW")
        self.assertIn("haven:trust.min", e["reasons"])

    async def test_haven_block_tightens_stack_allow(self):
        e = await self.stack.govern({"action": "disable_tracking", "payload": {}}, self.token,
                                    haven=self.h("p3"))
        self.assertEqual(e["decision"], "BLOCK")
        self.assertIn("haven:action.never", e["reasons"])
        self.assertEqual(self.rows("haven_gate")[0][0], "BLOCK")

    async def test_missing_haven_inputs_block(self):
        for hopts in (None, {}, {"domain": "logistics"}, {"credential": "forged.x", "domain": "logistics"}):
            e = await self.stack.govern(READ, self.token, haven=hopts)
            self.assertEqual(e["decision"], "BLOCK", hopts)
            self.assertTrue({"haven:identity.invalid", "haven:input.invalid"} & set(e["reasons"]))

    async def test_haven_cannot_loosen_stack_block(self):
        e = await self.stack.govern(HOT, self.token, haven=self.h("p4"))
        self.assertEqual(e["decision"], "BLOCK")
        self.assertEqual(e["haven"]["decision"], "ALLOW")
        self.assertEqual(e["haven"]["lifecycle_state"], "REVOKED")
        r = self.stack.haven.begin_execution("p4", self.cred, HavenGate.content_for(HOT))
        self.assertFalse(r["ok"])
        [(dec, meta)] = self.rows("haven_gate")
        self.assertEqual((dec, meta["stack_decision"], meta["final_decision"]), ("BLOCK", "BLOCK", "BLOCK"))

    async def test_stack_auth_failure_revokes_haven_proposal(self):
        e = await self.stack.govern(READ, "bad-token", haven=self.h("p5"))
        self.assertEqual(e["decision"], "BLOCK")
        self.assertEqual(self.gov.state("p5"), "REVOKED")

    async def test_duplicate_proposal_id_blocks(self):
        await self.stack.govern(READ, self.token, haven=self.h("p6"))
        e = await self.stack.govern(READ, self.token, haven=self.h("p6"))
        self.assertEqual(e["decision"], "BLOCK")
        self.assertIn("haven:lifecycle.duplicate", e["reasons"])

    async def test_generated_proposal_id_when_none_given(self):
        e = await self.stack.govern(READ, self.token, haven={"credential": self.cred, "domain": "logistics"})
        self.assertEqual(e["decision"], "ALLOW")
        self.assertTrue(e["haven"]["proposal_id"].startswith("stack-"))

    # ---- fail closed ----------------------------------------------------------

    async def test_audit_write_failure_blocks_and_revokes(self):
        storage = self.stack.engine.storage
        real = storage.log_decision

        def flaky(*a, **k):
            if k.get("result") == "haven_gate":
                raise OSError("disk full")
            return real(*a, **k)

        storage.log_decision = flaky
        e = await self.stack.govern(READ, self.token, haven=self.h("p7"))
        self.assertEqual(e["decision"], "BLOCK")
        self.assertIn("haven_audit_write_failed", e["reasons"])
        self.assertEqual(self.gov.state("p7"), "REVOKED")
        self.assertEqual(e["haven"]["audit_error"], "OSError")

    async def test_gate_exception_blocks(self):
        def boom(*a, **k):
            raise RuntimeError("injected")
        self.stack.haven.governor = type("G", (), {"evaluate": boom, "state": lambda s, p: None,
                                                    "revoke": lambda s, p, r: None})()
        e = await self.stack.govern(READ, self.token, haven=self.h("p8"))
        self.assertEqual(e["decision"], "BLOCK")
        self.assertIn("haven_gate_error", e["reasons"])

    def test_wrong_governor_type_rejected(self):
        with self.assertRaises(ValueError):
            self._stack(object())

    # ---- lifecycle --------------------------------------------------------------

    async def test_review_then_human_approval_then_execution_all_logged(self):
        self.trust.set("agent-1", 0.1)
        await self.stack.govern(READ, self.token, haven=self.h("p9"))
        self.assertEqual(self.stack.haven.approve("p9", self.cred)["reason"], "approval.self")
        self.assertTrue(self.stack.haven.approve("p9", self.human)["ok"])
        content = HavenGate.content_for(READ)
        self.assertTrue(self.stack.haven.begin_execution("p9", self.cred, content)["ok"])
        self.assertTrue(self.stack.haven.checkpoint("p9")["ok"])
        self.assertTrue(self.stack.haven.revoke("p9", "incident")["ok"])
        self.assertFalse(self.stack.haven.checkpoint("p9")["ok"])
        ops = [(m["haven_lifecycle"], m["ok"]) for _, m in self.rows("haven_lifecycle")]
        self.assertEqual(ops, [("approve", False), ("approve", True),
                               ("begin_execution", True), ("revoke", True)])
        self.assertTrue(self.stack.engine.storage.verify_chain()["valid"])

    async def test_content_swap_refused_at_execution(self):
        await self.stack.govern(READ, self.token, haven=self.h("p10"))
        swapped = HavenGate.content_for({"action": "read_file", "payload": {"path": "/etc/shadow"}})
        r = self.stack.haven.begin_execution("p10", self.cred, swapped)
        self.assertEqual((r["ok"], r["reason"]), (False, "execution.refused"))

    async def test_unlogged_approval_does_not_stand(self):
        self.trust.set("agent-1", 0.1)
        await self.stack.govern(READ, self.token, haven=self.h("p11"))
        storage = self.stack.engine.storage
        real = storage.log_decision

        def flaky(*a, **k):
            if k.get("result") == "haven_lifecycle":
                raise OSError("disk full")
            return real(*a, **k)

        storage.log_decision = flaky
        r = self.stack.haven.approve("p11", self.human)
        self.assertEqual((r["ok"], r["reason"]), (False, "haven_audit_write_failed"))
        self.assertEqual(self.gov.state("p11"), "REVOKED")


    def test_rule_rotation_is_tighten_only_and_logged(self):
        """Review fix (finding 7): no silent loosening of the pinned rule set."""
        import dataclasses
        base = example_ruleset("loose")
        loose = type(base)("loose", tuple(dataclasses.replace(d, max_risk=1.0) for d in base.domains),
                           trace=base.trace)
        with self.assertRaises(AttributeError):
            self.gov.rules = loose
        r = self.stack.haven.rotate_rules(loose)
        self.assertFalse(r["ok"])
        self.assertEqual(self.gov.rules.hash, example_ruleset().hash)
        tight = type(base)("tight", tuple(dataclasses.replace(d, max_risk=0.01) for d in base.domains),
                           trace=base.trace)
        r = self.stack.haven.rotate_rules(tight)
        self.assertTrue(r["ok"])
        self.assertEqual(self.gov.rules.hash, tight.hash)
        rows = [m for _, m in self.rows("haven_lifecycle") if m.get("haven_lifecycle") == "rotate_rules"]
        self.assertEqual([m["ok"] for m in rows], [False, True])
        self.assertEqual(rows[1]["previous_ruleset_hash"], example_ruleset().hash)
        self.assertEqual(rows[1]["ruleset_hash"], tight.hash)


if __name__ == "__main__":
    unittest.main()

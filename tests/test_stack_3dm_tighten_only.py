"""3DM stage is tighten-only: Pinky's two invariants (test design: Pinky).

1. A voucher can never reopen a BLOCK on the 3DM path: the solver feedback
   runs after the ops layer, so an honored approval voucher (ops ALLOW) is
   still BLOCKed by a failed 3DM run, and an ops BLOCK stays BLOCK with a
   voucher presented.
2. REVIEW and BLOCK are never loosened by any later stage: with the ops
   decision forced to REVIEW/BLOCK and every later stage healthy (Haven2
   latch open, a healthy 3DM result, an anchor guard that says ALLOW) the
   final decision is unchanged, the 3DM solver does not run, and no
   tightening row is recorded. ``_tighten`` is checked exhaustively.

The control-step equivalents already exist in tests/test_stack_qp_status_feedback.py
(test_voucher_allow_cannot_reopen_qp_block, test_review_and_block_never_loosened);
these are the 3DM counterparts, which were missing.
"""

from __future__ import annotations

import dataclasses
import itertools
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for p in reversed((ROOT / "src", ROOT, ROOT / "hais", ROOT / "imprint" / "src", ROOT / "haven2" / "src")):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from certified_governance_unified import CryptoEngine  # noqa: E402

from governed_stack import GovernedStack  # noqa: E402

_INTENT = {
    "action": "3dm",
    "payload": {"difficulty": 0.1},
    "telemetry": {"stress": 0.0, "anomaly": 0.0, "drift": 0.0},
    "v_t": 0.0,
    "seed": 0,
}

_GOOD = {
    "instance": "demo", "abs_S": 10, "abs_L": 2, "matching_key": "((0,0,0),)",
    "hit_imprint_reversed": 0.4, "in_L": True,
}

_RANK = {"ALLOW": 0, "REVIEW": 1, "BLOCK": 2}


class _AllowGuard:
    """Anchor write guard that always says ALLOW (a healthy later stage)."""

    def check(self):
        return "ALLOW", "ok"


class TestStack3dmTightenOnly(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.crypto = CryptoEngine(private_key_path=None)

    def make_stack(self, result=None, raise_exc=None) -> GovernedStack:
        d = tempfile.mkdtemp()
        stack = GovernedStack(
            config={"db_path": os.path.join(d, "a.db"), "signing_key_path": os.path.join(d, "k.pem"), "log_level": 40},
            crypto=self.crypto,
        )
        real_step = stack.haven2.step
        stack.haven2.step = lambda **kw: dataclasses.replace(real_step(**kw), open=True)
        self.solver_calls = 0

        def run_3dm(intent):
            self.solver_calls += 1
            if raise_exc is not None:
                raise raise_exc
            return dict(result if result is not None else _GOOD)

        stack._run_3dm_demo = run_3dm
        storage = getattr(stack.engine, "storage", None)
        if storage is not None and hasattr(storage, "close"):
            self.addCleanup(storage.close)
        return stack

    def force_ops_decision(self, stack, decision):
        """Ops layer returns ``decision`` (e.g. ALLOW = voucher honored)."""
        real = stack.engine.execute_governed_action
        seen: dict = {}

        async def wrapped(intent, token, **kw):
            seen.update(kw)
            ops = await real(intent, token, **{k: v for k, v in kw.items() if k != "approval_voucher"})
            ops.setdefault("result", {})["decision"] = decision
            return ops

        stack.engine.execute_governed_action = wrapped
        return seen

    async def govern(self, stack, **opts):
        return await stack.govern(dict(_INTENT), stack.issue_token("alice", "user"), **opts)

    # ---- 1. a voucher can never reopen a BLOCK ----------------------------

    async def test_voucher_can_never_reopen_3dm_block(self):
        failures = [
            dict(raise_exc=RuntimeError("solver crashed")),
            dict(result={**_GOOD, "abs_S": -1}),
            dict(result={k: v for k, v in _GOOD.items() if k != "in_L"}),
        ]
        for kw in failures:
            with self.subTest(**{k: repr(v) for k, v in kw.items()}):
                stack = self.make_stack(**kw)
                seen = self.force_ops_decision(stack, "ALLOW")  # as if the voucher was honored
                env = await self.govern(stack, approval_voucher="voucher-xyz")
                self.assertEqual(seen.get("approval_voucher"), "voucher-xyz")
                self.assertEqual(self.solver_calls, 1)
                self.assertEqual(env["decision"], "BLOCK", env["reasons"])
                self.assertTrue(any(str(r).startswith("3dm_") for r in env["reasons"]))
                self.assertEqual(env["audit"]["qp_tightened"]["from"], "ALLOW")
                self.assertEqual(env["audit"]["qp_tightened"]["to"], "BLOCK")

        # An ops-layer BLOCK stays BLOCK with a voucher presented, and the
        # 3DM solver never runs on it.
        stack = self.make_stack()
        self.force_ops_decision(stack, "BLOCK")
        env = await self.govern(stack, approval_voucher="voucher-xyz")
        self.assertEqual(env["decision"], "BLOCK")
        self.assertEqual(self.solver_calls, 0)

    # ---- 2. REVIEW / BLOCK never loosened by any later stage --------------

    async def test_review_and_block_never_loosened_by_any_later_stage(self):
        for dec, voucher in itertools.product(("REVIEW", "BLOCK"), (None, "voucher-xyz")):
            with self.subTest(decision=dec, voucher=voucher):
                stack = self.make_stack(result=_GOOD)   # healthy 3DM result
                stack.anchor_write_guard = _AllowGuard()  # healthy anchor stage
                self.force_ops_decision(stack, dec)
                opts = {"approval_voucher": voucher} if voucher else {}
                env = await self.govern(stack, **opts)
                self.assertEqual(env["decision"], dec, env["reasons"])
                self.assertEqual(self.solver_calls, 0, "3DM solver ran on a non-ALLOW decision")
                self.assertNotIn("qp_tightened", env.get("audit") or {})

    def test_tighten_never_loosens_exhaustive(self):
        labels = ("ALLOW", "REVIEW", "BLOCK", "weird", "", None)
        for cur, floor in itertools.product(labels, ("ALLOW", "REVIEW", "BLOCK")):
            out = GovernedStack._tighten(cur, floor)
            self.assertIn(out, _RANK)
            cur_rank = _RANK.get((cur or "BLOCK").upper(), 2)
            self.assertGreaterEqual(_RANK[out], max(cur_rank, _RANK[floor]), (cur, floor, out))


if __name__ == "__main__":
    unittest.main()

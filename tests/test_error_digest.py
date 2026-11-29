"""Keyed error digest (fix/keyed-error-digest): one helper, every path.

Damien's review of #36: ``sha256(str(exc))`` plus ``error_len`` is reversible
for short or predictable text (a 6-digit code, a token with a known prefix).
Every path now stores ``{error_class, error_size_bucket, error_hmac}`` with the
HMAC keyed by a sidecar-held key, or class + bucket only without a key.
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import secrets
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for p in reversed((ROOT / "src", ROOT, ROOT / "hais", ROOT / "imprint" / "src", ROOT / "haven2" / "src")):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from certified_governance_unified import CryptoEngine  # noqa: E402

from governed_stack import GovernedStack  # noqa: E402
from governed_stack import error_digest as ed  # noqa: E402
from tests._leak_probe import CRAFTED, RootLogCapture, assert_no_fragments, db_text  # noqa: E402

KEY_HEX = "5a" * 32  # test-only key
KEY = bytes.fromhex(KEY_HEX)

CONTROL = {
    "action": "control",
    "payload": {"difficulty": 0.1},
    "telemetry": {"stress": 0.0, "anomaly": 0.0, "drift": 0.0},
    "v_t": 0.0,
    "u_nom": 5.0,
}
DM = {
    "action": "3dm",
    "payload": {"difficulty": 0.1},
    "telemetry": {"stress": 0.0, "anomaly": 0.0, "drift": 0.0},
    "v_t": 0.0,
    "seed": 0,
}


class RaisingStr(Exception):
    def __str__(self):
        raise RuntimeError(CRAFTED)


class BytesStr(Exception):
    def __str__(self):
        return CRAFTED.encode()  # type: ignore[return-value]


class Opaque:
    def __str__(self):
        return CRAFTED

    __repr__ = __str__


# --------------------------------------------------------------------------- #
# The helper itself
# --------------------------------------------------------------------------- #
class TestHelper(unittest.TestCase):
    def test_shape_and_buckets(self):
        for n, bucket in ((0, "<32"), (31, "<32"), (32, "<256"), (255, "<256"), (256, ">=256"), (5000, ">=256")):
            d = ed.error_digest(RuntimeError("x" * n), key=KEY)
            self.assertEqual(set(d), {"error_class", "error_size_bucket", "error_hmac"})
            self.assertEqual(d["error_size_bucket"], bucket)
            self.assertNotIn("error_len", d)
            self.assertNotIn("error_sha256", d)

    def test_short_six_digit_secret_cannot_be_brute_forced_from_the_log(self):
        # What a log reader without the key can do: hash every candidate of
        # the right shape and look for a match. Nothing matches.
        code = f"{secrets.randbelow(10**6):06d}"
        msg = f"otp {code}"
        d = ed.error_digest(ValueError(msg), key=KEY)
        stored = d["error_hmac"]
        self.assertNotEqual(stored, hashlib.sha256(msg.encode()).hexdigest())
        self.assertNotIn("error_len", d)
        # full candidate space, unkeyed sha256 (the #36 scheme)
        hits = [c for c in range(10**6) if hashlib.sha256(f"otp {c:06d}".encode()).hexdigest() == stored]
        self.assertEqual(hits, [])
        # the key holder can still correlate
        self.assertEqual(ed.error_digest(ValueError(msg), key=KEY)["error_hmac"], stored)

    def test_known_prefix_token_not_matchable_without_key(self):
        tok = "ghp_" + secrets.token_hex(2)
        d = ed.error_digest(RuntimeError(f"auth failed for {tok}"), key=KEY)
        hits = [h for h in range(16**4)
                if hashlib.sha256(f"auth failed for ghp_{h:04x}".encode()).hexdigest() == d["error_hmac"]]
        self.assertEqual(hits, [])

    def test_no_key_stores_no_hash_at_all(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            d = ed.error_digest(RuntimeError(CRAFTED))
        self.assertEqual(set(d), {"error_class", "error_size_bucket"})
        self.assertNotIn(hashlib.sha256(CRAFTED.encode()).hexdigest(), json.dumps(d))

    def test_short_or_bad_key_fails_safe_to_no_hash(self):
        cap = RootLogCapture().start()
        self.addCleanup(cap.stop)
        for bad in ("abcd", "5a" * 31, "not-hex-and-short"):
            with mock.patch.dict(os.environ, {ed.ENV_KEY: bad}, clear=True):
                d = ed.error_digest(RuntimeError("x"))
            self.assertNotIn("error_hmac", d)
        logs = cap.text()
        for bad in ("abcd", "5a" * 31, "not-hex-and-short"):
            self.assertNotIn(bad, logs)

    def test_env_key_and_key_file(self):
        with mock.patch.dict(os.environ, {ed.ENV_KEY: KEY_HEX}, clear=True):
            a = ed.error_digest(RuntimeError("boom"))
        self.assertEqual(a, ed.error_digest(RuntimeError("boom"), key=KEY))
        with tempfile.NamedTemporaryFile("wb", delete=False) as fh:
            fh.write(os.urandom(32))
            path = fh.name
        self.addCleanup(os.remove, path)
        with mock.patch.dict(os.environ, {ed.ENV_KEY_FILE: path}, clear=True):
            b = ed.error_digest(RuntimeError("boom"))
        self.assertIn("error_hmac", b)
        self.assertNotEqual(a["error_hmac"], b["error_hmac"])  # different key, different digest

    def test_key_never_appears_in_output_or_logs(self):
        cap = RootLogCapture().start()
        self.addCleanup(cap.stop)
        with mock.patch.dict(os.environ, {ed.ENV_KEY: KEY_HEX}, clear=True):
            outs = [ed.error_digest(RuntimeError(m)) for m in ("", "x", KEY_HEX, CRAFTED)]
        blob = json.dumps(outs) + cap.text()
        self.assertNotIn(KEY_HEX, blob)
        self.assertNotIn(KEY_HEX.upper(), blob)
        self.assertNotIn(KEY.decode("latin-1"), blob)

    def test_never_raises_on_hostile_exceptions(self):
        weird_cls = type("bad name! " + CRAFTED, (Exception,), {})
        for exc in (RaisingStr(), BytesStr(), RuntimeError(CRAFTED.encode()), RuntimeError(Opaque()),
                    weird_cls("x")):
            d = ed.error_digest(exc, key=KEY)
            self.assertIn(d["error_size_bucket"], ed.SIZE_BUCKETS)
            assert_no_fragments(self, json.dumps(d), f"digest of {type(exc).__name__[:12]}")
        self.assertEqual(ed.error_digest(weird_cls("x"), key=KEY)["error_class"], "<unnamed>")
        self.assertIn("error_size_bucket", ed.digest_text("X", b"bytes", key=KEY))  # type: ignore[arg-type]

    def test_chained_cause_is_not_read(self):
        try:
            try:
                raise ValueError(CRAFTED)
            except ValueError as cause:
                raise RuntimeError("generic") from cause
        except RuntimeError as e:
            d = ed.error_digest(e, key=KEY)
        self.assertEqual(d, ed.error_digest(RuntimeError("generic"), key=KEY))


# --------------------------------------------------------------------------- #
# Every converted path end to end
# --------------------------------------------------------------------------- #
class TestPaths(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.crypto = CryptoEngine(private_key_path=None)

    def setUp(self):
        patcher = mock.patch.dict(os.environ, {ed.ENV_KEY: KEY_HEX})
        patcher.start()
        self.addCleanup(patcher.stop)

    def make_stack(self):
        d = tempfile.mkdtemp()
        s = GovernedStack(
            config={"db_path": os.path.join(d, "a.db"), "signing_key_path": os.path.join(d, "k.pem"), "log_level": 40},
            crypto=self.crypto,
        )
        real_step = s.haven2.step
        s.haven2.step = lambda **kw: dataclasses.replace(real_step(**kw), open=True)
        self.addCleanup(s.engine.storage.close)
        self.dir = d
        return s

    def files_text(self):
        out = []
        for name in os.listdir(self.dir):
            fp = os.path.join(self.dir, name)
            if os.path.isfile(fp) and not name.endswith((".pem", ".db", ".db-wal", ".db-shm")):
                with open(fp, "rb") as fh:
                    out.append(fh.read().decode("utf-8", "replace"))
        return "\n".join(out)

    async def run_govern(self, s, intent, exc_factory=None):
        cap = RootLogCapture().start()
        self.addCleanup(cap.stop)
        raised = None
        try:
            env = await s.govern(dict(intent), s.issue_token("alice", "user"))
        except Exception as e:  # govern_error path re-raises
            env, raised = {}, e
        cap.stop()
        stored = json.dumps(env, default=str) + db_text(s.engine.storage.conn) + self.files_text()
        logs = cap.text()
        for blob, where in ((stored, "rows/envelope/files"), (logs, "logs (root, DEBUG)")):
            assert_no_fragments(self, blob, where)
            self.assertNotIn(KEY_HEX, blob)
            self.assertNotIn("error_sha256", blob)
            self.assertNotIn("error_len", blob)
        self.assertNotIn("Traceback (most recent call last)", logs)
        return env, logs, raised

    async def test_engine_first_write_failure(self):
        s = self.make_stack()

        def fail(*a, **kw):
            raise RuntimeError(CRAFTED)

        s.engine.storage.log_decision = fail
        env, logs, _ = await self.run_govern(s, CONTROL)
        self.assertEqual(env["decision"], "BLOCK")
        self.assertIn("Audit log write failed, failing closed: RuntimeError:", logs)

    async def test_engine_top_level_error_is_class_only_ops_error(self):
        s = self.make_stack()

        def boom(*a, **kw):
            raise RuntimeError(CRAFTED)

        s.engine._calculate_anomaly_signal = boom
        env, logs, _ = await self.run_govern(s, CONTROL)
        self.assertEqual(env["decision"], "BLOCK")
        self.assertIn("ops_error:RuntimeError", env["reasons"])
        self.assertEqual(env["audit"]["ops"]["error"], "RuntimeError")
        self.assertEqual(set(env["audit"]["ops"]["error_digest"]), ed.DIGEST_KEYS)
        self.assertEqual(env.get("error_code"), "GOV_INTERNAL")
        self.assertIn("Action execution failed: RuntimeError:", logs)

    async def test_hostile_top_level_exceptions_still_block(self):
        for name, factory in (("str_raises", RaisingStr), ("str_bytes", BytesStr),
                              ("bytes_arg", lambda: RuntimeError(CRAFTED.encode())),
                              ("object_arg", lambda: RuntimeError(Opaque()))):
            with self.subTest(exc=name):
                s = self.make_stack()

                def boom(*a, _f=factory, **kw):
                    raise _f()

                s.engine._calculate_anomaly_signal = boom
                env, _logs, raised = await self.run_govern(s, CONTROL)
                self.assertIsNone(raised)
                self.assertEqual(env["decision"], "BLOCK")

    async def test_bad_token_still_maps_to_auth_failed(self):
        s = self.make_stack()
        cap = RootLogCapture().start()
        self.addCleanup(cap.stop)
        env = await s.govern(dict(CONTROL), "not-a-jwt")
        cap.stop()
        self.assertEqual(env["decision"], "BLOCK")
        self.assertIn("ops_error:GovernanceAuthError", env["reasons"])
        self.assertEqual(env.get("error_code"), "GOV_AUTH_FAILED")

    async def test_unrecognised_ops_error_text_is_not_echoed(self):
        s = self.make_stack()

        async def fake(*a, **kw):
            return {"status": "error", "error": CRAFTED}

        s.engine.execute_governed_action = fake
        env, _logs, _ = await self.run_govern(s, CONTROL)
        self.assertIn("ops_error:unrecognised", env["reasons"])

    async def test_chain_verification_unavailable(self):
        s = self.make_stack()

        def boom(*a, **kw):
            raise RuntimeError(CRAFTED)

        s.engine.storage.verify_chain = boom
        env, logs, _ = await self.run_govern(s, CONTROL)
        self.assertIn("Chain verification unavailable: RuntimeError:", logs)

    async def test_anchor_update_failure(self):
        s = self.make_stack()
        if not getattr(s.engine.storage, "anchor_path", None):
            self.skipTest("no anchor for this storage")

        def boom(*a, **kw):
            raise OSError(CRAFTED)

        s.engine.storage._write_anchor = boom
        env, logs, _ = await self.run_govern(s, CONTROL)
        self.assertIn("audit anchor update failed: OSError:", logs)

    async def test_qp_solver_error_notes(self):
        s = self.make_stack()

        def boom(intent):
            raise RuntimeError(CRAFTED)

        s._run_qp_step = boom
        env, _logs, _ = await self.run_govern(s, CONTROL)
        self.assertEqual(env["decision"], "BLOCK")
        self.assertIn("qp_solver_error", env["reasons"])
        self.assertEqual(set(env["solver"]["error"]), ed.DIGEST_KEYS)
        tag = ed.short_tag(env["solver"]["error"])
        self.assertIn(f"qp_solver_error:{tag}", env["notes"])

    async def test_3dm_solver_error_notes(self):
        s = self.make_stack()

        def boom(intent):
            raise ValueError(CRAFTED)

        s._run_3dm_demo = boom
        env, _logs, _ = await self.run_govern(s, DM)
        self.assertEqual(env["decision"], "BLOCK")
        self.assertIn("3dm_solver_error", env["reasons"])
        self.assertEqual(set(env["solver"]["error"]), ed.DIGEST_KEYS)

    async def test_govern_error_log(self):
        s = self.make_stack()

        async def boom(*a, **kw):
            raise RuntimeError(CRAFTED)

        s._govern_inner = boom
        _env, logs, raised = await self.run_govern(s, CONTROL)
        self.assertIsInstance(raised, RuntimeError)  # caller still sees its own exception
        self.assertIn('"govern_error"', logs)
        self.assertIn('"error_hmac"', logs)


if __name__ == "__main__":
    unittest.main(verbosity=2)

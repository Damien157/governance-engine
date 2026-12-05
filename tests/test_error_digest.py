"""Keyed error digest (fix/keyed-error-digest): one helper, every path.

Damien's review of #36: ``sha256(str(exc))`` plus ``error_len`` is reversible
for short or predictable text (a 6-digit code, a token with a known prefix).
Every path now stores ``{error_class, error_size_bucket, error_hmac, key_id}`` with the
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
            self.assertEqual(set(d), {"error_class", "error_size_bucket", "error_hmac", "key_id"})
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
        self.assertEqual(set(d), ed.NO_KEY_FIELDS)
        self.assertIsNone(d["error_hmac"])
        self.assertEqual(d["error_hmac_reason"], "no_key")
        self.assertNotIn(hashlib.sha256(CRAFTED.encode()).hexdigest(), json.dumps(d))

    def test_short_or_bad_key_fails_safe_to_no_hash(self):
        cap = RootLogCapture().start()
        self.addCleanup(cap.stop)
        for bad in ("abcd", "5a" * 31, "not-hex-and-short"):
            with mock.patch.dict(os.environ, {ed.ENV_KEY: bad}, clear=True):
                d = ed.error_digest(RuntimeError("x"))
            self.assertIsNone(d["error_hmac"])
            self.assertEqual(d["error_hmac_reason"], "bad_key")
            self.assertNotIn("key_id", d)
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
        self.assertIsNotNone(b["error_hmac"])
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
        self.assertEqual(ed.error_digest(weird_cls("x"), key=KEY)["error_class"], "<invalid>")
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
# Hardening (fix/error-digest-hardening, Damien's review of #51)
# --------------------------------------------------------------------------- #
CLASS_NAME_SECRET = ("SECRET-" + CRAFTED) * 10  # run-time class name carrying a secret
SK_LIVE = "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc"  # 8 + 24 alnum: a clean-looking token as a class name
assert len(SK_LIVE) == 32


class TestHardening(unittest.TestCase):
    # 1. key bytes vs str: converted once, HMAC produced for each, never a silent fallback
    def test_str_and_bytes_keys_both_produce_an_hmac(self):
        self.assertEqual(ed.current_key({ed.ENV_KEY: KEY_HEX}), KEY)
        self.assertEqual(ed.current_key({ed.ENV_KEY: KEY}), KEY)  # raw bytes accepted
        self.assertIsInstance(ed.current_key({ed.ENV_KEY: KEY_HEX}), bytes)
        digests = [
            ed.error_digest(RuntimeError("boom"), environ={ed.ENV_KEY: KEY_HEX}),
            ed.error_digest(RuntimeError("boom"), environ={ed.ENV_KEY: KEY}),
            ed.error_digest(RuntimeError("boom"), key=KEY_HEX),
            ed.error_digest(RuntimeError("boom"), key=KEY),
            ed.error_digest(RuntimeError("boom"), key=bytearray(KEY)),
        ]
        for d in digests:
            self.assertEqual(set(d), ed.DIGEST_KEYS)
            self.assertIsNotNone(d["error_hmac"])
            self.assertNotIn("digest_failed", d)
            self.assertEqual(d["error_class"], "RuntimeError")
        self.assertEqual(len({d["error_hmac"] for d in digests}), 1)  # same key either way

    def test_other_key_types_are_a_visible_misconfiguration(self):
        for bad in (12345, 3.5, object(), ["5a"] * 32, "zz" * 32, "5a" * 31, "5" * 63):
            d = ed.error_digest(RuntimeError("boom"), key=bad)
            self.assertIsNone(d["error_hmac"], repr(type(bad)))
            self.assertEqual(d["error_hmac_reason"], "bad_key")
            self.assertNotIn("digest_failed", d)
        for env in ({ed.ENV_KEY: 12345}, {ed.ENV_KEY: "not hex " * 10}):
            self.assertEqual(ed.key_status(env), (None, "bad_key"))

    # 2. visible fallback on internal failure
    def test_internal_failure_is_visible_not_disguised(self):
        with mock.patch.object(ed.hmac, "new", side_effect=RuntimeError("forced")):
            d = ed.error_digest(RuntimeError("boom"), key=KEY)
        self.assertEqual(d, {"error_class": "<unknown>", "error_size_bucket": "<unknown>", "digest_failed": True})
        with mock.patch.object(ed, "size_bucket", side_effect=RuntimeError("forced")):
            d2 = ed.digest_text("X", "y", key=KEY)
        self.assertEqual(d2, ed.FAILED_DIGEST)
        self.assertNotIn("<unnamed>", json.dumps([d, d2]))

    # 3. missing key: null + reason; required mode fails at start-up
    def test_missing_key_writes_null_with_reason(self):
        d = ed.error_digest(RuntimeError("boom"), environ={})
        self.assertEqual(d["error_hmac"], None)
        self.assertEqual(d["error_hmac_reason"], "no_key")
        d = ed.error_digest(RuntimeError("boom"), environ={ed.ENV_KEY_FILE: "/definitely/not/here"})
        self.assertEqual(d["error_hmac_reason"], "bad_key")

    def test_required_mode_fails_at_startup(self):
        ed.require_key_at_startup({})  # not required: fine
        ed.require_key_at_startup({ed.ENV_REQUIRED: "1", ed.ENV_KEY: KEY_HEX})  # required + good: fine
        with self.assertRaisesRegex(ed.ErrorDigestKeyError, "missing"):
            ed.require_key_at_startup({ed.ENV_REQUIRED: "1"})
        bad = "abcdef0123"
        with self.assertRaisesRegex(ed.ErrorDigestKeyError, "unusable") as cm:
            ed.require_key_at_startup({ed.ENV_REQUIRED: "true", ed.ENV_KEY: bad})
        self.assertNotIn(bad, str(cm.exception))
        self.assertIn(ed.ENV_KEY, str(cm.exception))

    def test_required_mode_blocks_stack_and_relay_startup(self):
        from governed_stack.mail_relay import MailRelay

        d = tempfile.mkdtemp()
        cfg = {"db_path": os.path.join(d, "a.db"), "signing_key_path": os.path.join(d, "k.pem"), "log_level": 40}
        crypto = CryptoEngine(private_key_path=None)
        with mock.patch.dict(os.environ, {ed.ENV_REQUIRED: "1"}, clear=False):
            os.environ.pop(ed.ENV_KEY, None)
            os.environ.pop(ed.ENV_KEY_FILE, None)
            with self.assertRaises(ed.ErrorDigestKeyError):
                GovernedStack(config=cfg, crypto=crypto)
            with self.assertRaises(ed.ErrorDigestKeyError):
                MailRelay(config=None, provider=None, storage=None)  # type: ignore[arg-type]
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(ed.ENV_REQUIRED, None)
            os.environ.pop(ed.ENV_KEY, None)
            os.environ.pop(ed.ENV_KEY_FILE, None)
            with self.assertRaises(ed.ErrorDigestKeyError):
                GovernedStack(config={**cfg, "error_digest_required": True}, crypto=crypto)
        # The key-holding stack is the sidecar; in agent role it trips #45's tripwire.
        with mock.patch.dict(os.environ, {ed.ENV_REQUIRED: "1", ed.ENV_KEY: KEY_HEX}, clear=False), \
                mock.patch("governed_stack.credential_guard._STARTUP_ROLE", "sidecar"):
            s = GovernedStack(config=cfg, crypto=crypto)
            s.engine.storage.close()

    # 4. class names
    def test_safe_class_caps_length_and_characters(self):
        self.assertEqual(ed.safe_class("RuntimeError"), "RuntimeError")
        self.assertEqual(ed.safe_class("ProviderError.rejected"), "ProviderError.rejected")
        self.assertEqual(ed.safe_class("A" * 64), "<invalid>")  # not an allowlisted class (since allowlist)
        for bad in ("A" * 65, "", "Foo:Bar", "Foo Bar", "x\ny", "<unnamed>", "Ünïcode", None, 7,
                    CLASS_NAME_SECRET):
            self.assertEqual(ed.safe_class(bad), "<invalid>", repr(bad)[:40])
        weird = type(CLASS_NAME_SECRET, (Exception,), {})
        d = ed.error_digest(weird(CRAFTED), key=KEY)
        self.assertEqual(d["error_class"], "<invalid>")
        blob = json.dumps(d)
        assert_no_fragments(self, blob, "digest of run-time class")
        self.assertNotIn("SECRET", blob)

    # 5. key_id
    def test_key_id_stable_and_changes_on_rotation(self):
        import hmac as _hmac

        k2 = bytes.fromhex("a5" * 32)
        a = ed.error_digest(RuntimeError("boom"), key=KEY)
        b = ed.error_digest(RuntimeError("other"), key=KEY)
        c = ed.error_digest(RuntimeError("boom"), key=k2)
        self.assertEqual(a["key_id"], b["key_id"])  # same key, stable id
        self.assertNotEqual(a["key_id"], c["key_id"])  # rotation changes it
        self.assertNotEqual(a["error_hmac"], c["error_hmac"])
        self.assertEqual(a["key_id"], _hmac.new(KEY, b"governance-error-digest-key-id", hashlib.sha256).hexdigest()[:8])
        self.assertNotEqual(a["key_id"], hashlib.sha256(KEY).hexdigest()[:8])  # not a raw hash of the key
        self.assertEqual(len(a["key_id"]), 8)
        self.assertNotIn("key_id", ed.error_digest(RuntimeError("boom"), environ={}))


class TestClassAllowlist(unittest.TestCase):
    """fix/error-digest-class-allowlist (Damien's review of #52)."""

    def test_fullmatch_rejects_trailing_newline_and_cr(self):
        for bad in ("Foo\n", "ValueError\n", "ValueError\r", "ValueError\r\n", "\nValueError"):
            self.assertEqual(ed.safe_class(bad), "<invalid>", repr(bad))
        weird = type("ValueError\n", (ValueError,), {})
        self.assertEqual(ed.class_label(weird), "<invalid>")
        self.assertEqual(ed.error_digest(weird("x"), key=KEY)["error_class"], "<invalid>")

    def test_secret_shaped_runtime_class_is_invalid(self):
        weird = type(SK_LIVE, (Exception,), {})
        self.assertEqual(ed.safe_class(SK_LIVE), "<invalid>")
        self.assertEqual(ed.class_label(weird), "<invalid>")
        cap = RootLogCapture().start()
        self.addCleanup(cap.stop)
        d = ed.error_digest(weird("boom"), key=KEY)
        cap.stop()
        self.assertEqual(d["error_class"], "<invalid>")
        self.assertNotIn(SK_LIVE[:12], json.dumps(d) + cap.text())

    def test_length_cap_40(self):
        self.assertEqual(ed.CLASS_MAX, 40)
        name41 = "E" * 41
        self.assertEqual(ed.safe_class(name41), "<invalid>")
        self.assertEqual(ed.class_label(type(name41, (Exception,), {})), "<invalid>")
        # a known dotted form over 40 chars is also dropped
        self.assertEqual(ed.safe_class("governed_stack.contracts.IntentValidationError"), "<invalid>")
        self.assertEqual(ed.safe_class("governed_stack.mail.SendBlocked"), "governed_stack.mail.SendBlocked")

    def test_runtime_valueerror_never_passes_as_the_real_one(self):
        for base in (Exception, ValueError, BaseException):
            fake = type("ValueError", (base,), {})
            self.assertEqual(ed.class_label(fake), "<invalid>", base.__name__)
            d = ed.error_digest(fake("x"), key=KEY)
            self.assertEqual(d["error_class"], "<invalid>")
        self.assertEqual(ed.error_digest(ValueError("x"), key=KEY)["error_class"], "ValueError")
        spoofed = type("GovernanceAuthError", (ValueError,), {"__module__": "certified_governance_unified"})
        self.assertEqual(ed.class_label(spoofed), "<invalid>")

    def test_real_types_keep_their_labels(self):
        import certified_governance_unified as cgu

        from governed_stack.contracts import IntentValidationError
        from governed_stack.mail_relay_providers import KIND_REJECTED, ProviderError

        for exc, label in ((ValueError("x"), "ValueError"), (KeyError("x"), "KeyError"),
                           (PermissionError("x"), "PermissionError"), (KeyboardInterrupt(), "KeyboardInterrupt"),
                           (cgu.GovernanceAuthError("x"), "GovernanceAuthError"),
                           (IntentValidationError("x", errors=[]), "IntentValidationError"),
                           (ProviderError(KIND_REJECTED, status=400), "ProviderError")):
            self.assertEqual(ed.error_digest(exc, key=KEY)["error_class"], label)
        self.assertEqual(ProviderError(KIND_REJECTED, status=400, detail="x").digest["error_class"],
                         "ProviderError.rejected")
        self.assertEqual(ed.safe_class("ProviderError.not_a_kind"), "<invalid>")
        self.assertEqual(ed.safe_class("ProviderError.rejected"), "ProviderError.rejected")

    def test_allowlists_match_the_code(self):
        import importlib

        from governed_stack import mail_relay_providers as mrp

        kinds = {v for k, v in vars(mrp).items() if k.startswith("KIND_") and isinstance(v, str)}
        self.assertEqual(kinds, set(ed.PROVIDER_KINDS))
        for mod, name in ed.REPO_EXCEPTIONS:
            cls = getattr(importlib.import_module(mod), name)
            self.assertTrue(issubclass(cls, BaseException), (mod, name))
            self.assertEqual(ed.class_label(cls), name)
            self.assertLessEqual(len(name), ed.CLASS_MAX)

    def test_min_key_bytes_pinned(self):
        self.assertGreaterEqual(ed.MIN_KEY_BYTES, 32)
        k31 = os.urandom(31)
        self.assertIsNone(ed.coerce_key(k31))
        self.assertIsNone(ed.coerce_key(k31.hex()))
        for env in ({ed.ENV_KEY: k31.hex()}, {ed.ENV_KEY: k31}):
            self.assertEqual(ed.key_status(env), (None, "bad_key"))
        d = ed.error_digest(RuntimeError("x"), key=k31)
        self.assertEqual((d["error_hmac"], d["error_hmac_reason"]), (None, "bad_key"))
        self.assertIsNotNone(ed.coerce_key(os.urandom(32)))


class TestSqliteAllowlist(unittest.TestCase):
    """sqlite3.OperationalError / IntegrityError by identity only (Damien, after #53)."""

    def test_real_sqlite_classes_are_labelled(self):
        import sqlite3

        self.assertEqual(ed.class_label(sqlite3.OperationalError), "sqlite3.OperationalError")
        self.assertEqual(ed.class_label(sqlite3.IntegrityError), "sqlite3.IntegrityError")
        for label in ("sqlite3.OperationalError", "sqlite3.IntegrityError"):
            self.assertLessEqual(len(label), ed.CLASS_MAX)
            self.assertEqual(ed.safe_class(label), label)
        c = sqlite3.connect(":memory:")
        try:
            c.execute("SELECT * FROM no_such_table")
        except sqlite3.OperationalError as e:
            self.assertEqual(ed.error_digest(e, key=KEY)["error_class"], "sqlite3.OperationalError")

    def test_fakes_and_other_sqlite_classes_stay_invalid(self):
        import sqlite3

        fakes = [
            type("OperationalError", (sqlite3.OperationalError,), {}),  # run-time subclass
            type("OperationalError", (Exception,), {"__module__": "sqlite3"}),  # spoofed module
            type("IntegrityError", (sqlite3.IntegrityError,), {"__module__": "sqlite3"}),
            sqlite3.DatabaseError, sqlite3.Error, sqlite3.ProgrammingError,  # nothing else from sqlite3
        ]
        for cls in fakes:
            self.assertEqual(ed.class_label(cls), "<invalid>", cls)
        self.assertEqual(ed.error_digest(fakes[0]("x"), key=KEY)["error_class"], "<invalid>")
        for name in ("OperationalError", "sqlite3.DatabaseError", "sqlite3.Error", "sqlite3.OperationalError\n"):
            self.assertEqual(ed.safe_class(name), "<invalid>", repr(name))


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
        # This test plays the stack/sidecar process that holds the digest key;
        # an agent-role process holding it trips the #45 credential tripwire.
        role = mock.patch("governed_stack.credential_guard._STARTUP_ROLE", "sidecar")
        role.start()
        self.addCleanup(role.stop)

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

    async def test_runtime_class_name_never_stored_or_logged(self):
        for secret_name, needle in ((CLASS_NAME_SECRET, "SECRET"), (SK_LIVE, SK_LIVE)):
            await self._runtime_class_case(type(secret_name, (Exception,), {}), needle)

    async def _runtime_class_case(self, weird, needle):
        for where in ("qp", "final_write"):
            with self.subTest(path=where, cls=needle[:8]):
                s = self.make_stack()
                if where == "qp":
                    def boom(intent):
                        raise weird(CRAFTED)

                    s._run_qp_step = boom
                else:
                    real_qp = s._run_qp_step

                    def degraded(intent):
                        out = real_qp(intent)
                        out.update(status="cbf_only_after:unknown", feasible=True, fail_closed=False)
                        return out

                    s._run_qp_step = degraded
                    real = s.engine.storage.log_decision
                    calls = {"n": 0}

                    def flaky(*a, **kw):
                        calls["n"] += 1
                        if calls["n"] >= 2:
                            raise weird(CRAFTED)
                        return real(*a, **kw)

                    s.engine.storage.log_decision = flaky
                env, logs, _ = await self.run_govern(s, CONTROL)
                self.assertEqual(env["decision"], "BLOCK")
                stored = json.dumps(env, default=str) + db_text(s.engine.storage.conn) + self.files_text()
                self.assertNotIn(needle, stored + logs)
                self.assertNotIn(needle[:12], stored + logs)
                self.assertIn("<invalid>", json.dumps(env, default=str))

    def _degrade(self, s):
        real_qp = s._run_qp_step

        def degraded(intent):
            out = real_qp(intent)
            out.update(status="cbf_only_after:unknown", feasible=True, fail_closed=False)
            return out

        s._run_qp_step = degraded

    async def test_real_sqlite_integrity_error_on_final_write_is_labelled(self):
        # A real SQLite trigger aborts the linked stack_tightened row: the real
        # log_decision raises sqlite3.IntegrityError (message = CRAFTED).
        s = self.make_stack()
        self._degrade(s)
        msg = CRAFTED.replace("'", "''")
        s.engine.storage.conn.execute(
            "CREATE TRIGGER fail_final BEFORE INSERT ON audit_log WHEN NEW.result = 'stack_tightened' "
            f"BEGIN SELECT RAISE(ABORT, '{msg}'); END"
        )
        s.engine.storage.conn.commit()
        env, logs, _ = await self.run_govern(s, CONTROL)
        self.assertEqual(env["decision"], "BLOCK")
        self.assertEqual(env["audit"]["final_write_error"]["error_class"], "sqlite3.IntegrityError")
        self.assertIn("audit_final_write_failed:sqlite3.IntegrityError", env["notes"])
        trace = env["audit"]["final_write_trace"]
        self.assertEqual(trace["kind"], "audit_row")
        self.assertIn('"error_class":"sqlite3.IntegrityError"', db_text(s.engine.storage.conn).replace(" ", ""))

    async def test_real_sqlite_operational_error_on_final_write_is_logged(self):
        # Real read-only database for the final write and the trace row:
        # sqlite3.OperationalError ("attempt to write a readonly database"),
        # then the fallback file + the audit_final_write_failed log line.
        s = self.make_stack()
        self._degrade(s)
        storage = s.engine.storage
        real = storage.log_decision
        calls = {"n": 0}

        def readonly_after_first(*a, **kw):
            calls["n"] += 1
            if calls["n"] >= 2:
                storage.conn.execute("PRAGMA query_only = ON")
                try:
                    return real(*a, **kw)
                finally:
                    storage.conn.execute("PRAGMA query_only = OFF")
            return real(*a, **kw)

        storage.log_decision = readonly_after_first
        env, logs, _ = await self.run_govern(s, CONTROL)
        self.assertEqual(env["decision"], "BLOCK")
        self.assertEqual(env["audit"]["final_write_error"]["error_class"], "sqlite3.OperationalError")
        trace = env["audit"]["final_write_trace"]
        self.assertEqual(trace["kind"], "fallback_file")
        self.assertEqual(trace.get("trace_row_error", {}).get("error_class", "sqlite3.OperationalError"),
                         "sqlite3.OperationalError")
        self.assertIn("sqlite3.OperationalError", self.files_text())
        self.assertIn("audit_final_write_failed", logs)
        self.assertIn("sqlite3.OperationalError", logs)
        self.assertNotIn("<invalid>", json.dumps(env["audit"]["final_write_error"]))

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

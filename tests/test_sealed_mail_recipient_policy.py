"""Recipient policy fails closed at deployed entrypoints (MCP server, sidecar drafts).

Matches mail_relay (empty allowlist refuses all): an unset allowlist must not
mean "any recipient" at the gate while the relay later refuses the same draft.
"""

from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path

import pytest
from certified_governance_unified import CryptoEngine

from governed_stack import sealed_mail_mcp as smm
from governed_stack.sealed_mail import RecipientPolicyError, parse_recipient_allowlist
from governed_stack.sidecar import SidecarService, load_sidecar_config
from governed_stack.stack import GovernedStack

ME = "me@example.com"


class TestParseRecipientAllowlist(unittest.TestCase):
    def test_entries_parsed_and_trimmed(self):
        self.assertEqual(parse_recipient_allowlist(" a@x.com , ,b@y.org"), ["a@x.com", "b@y.org"])

    def test_empty_fails_closed(self):
        for raw in (None, "", "  ", " , ,"):
            with self.assertRaises(RecipientPolicyError):
                parse_recipient_allowlist(raw)

    def test_explicit_opt_out_allows_any(self):
        self.assertIsNone(parse_recipient_allowlist("", allow_any=True))

    def test_entries_win_over_opt_out(self):
        self.assertEqual(parse_recipient_allowlist(ME, allow_any=True), [ME])

    def test_display_names_and_junk_rejected(self):
        for raw in ("Alice <alice@x.com>", "not-an-address", "a@x.com,b@", "@x.com"):
            with self.assertRaises(RecipientPolicyError, msg=raw):
                parse_recipient_allowlist(raw)


    def test_wildcards_rejected_everywhere(self):
        # Entries are exact addresses, never patterns: any "*" is refused, also
        # next to a valid entry and also with the dev opt-out set.
        for raw in ("*", "*@example.com", "@*", "a@b.com,*", "a@*", "*@*", "a*@b.com",
                    "a@b.com, *@example.com", "@example.com"):
            for allow_any in (False, True):
                with self.subTest(raw=raw, allow_any=allow_any):
                    with self.assertRaises(RecipientPolicyError):
                        parse_recipient_allowlist(raw, allow_any=allow_any)

    def test_wildcard_error_does_not_echo_the_entry(self):
        with self.assertRaises(RecipientPolicyError) as cm:
            parse_recipient_allowlist("a@b.com,*@corp.test")
        self.assertNotIn("corp.test", str(cm.exception))


class TestMcpEntrypointPolicy(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="recip_policy_"))
        self.addCleanup(lambda: shutil.rmtree(self.dir, ignore_errors=True))
        self._env = {}

    def _setenv(self, **kv):
        import os

        for k, v in kv.items():
            self._env.setdefault(k, os.environ.get(k))
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self.addCleanup(self._restore)

    def _restore(self):
        import os

        for k, v in self._env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self._env = {}

    def test_unset_allowlist_refuses_to_build(self):
        self._setenv(SEALED_MAIL_OUTBOX=str(self.dir), SEALED_MAIL_ALLOWLIST=None,
                     SEALED_MAIL_ALLOW_ANY_RECIPIENT=None)
        with self.assertRaises(RecipientPolicyError):
            smm.adapter_from_env()

    def test_malformed_allowlist_refuses_to_build(self):
        self._setenv(SEALED_MAIL_OUTBOX=str(self.dir), SEALED_MAIL_ALLOWLIST="Boss <b@x.com>",
                     SEALED_MAIL_ALLOW_ANY_RECIPIENT=None)
        with self.assertRaises(RecipientPolicyError):
            smm.adapter_from_env()

    def test_dev_opt_out_builds_and_any_recipient_drafts(self):
        self._setenv(SEALED_MAIL_OUTBOX=str(self.dir), SEALED_MAIL_ALLOWLIST=None,
                     SEALED_MAIL_ALLOW_ANY_RECIPIENT="1")
        out = smm.adapter_from_env().propose_draft_sync(
            to="anyone@example.org", subject="Lunch", body="Are you free?"
        )
        self.assertEqual(out["decision"], "ALLOW", out)

    def test_audit_user_from_env(self):
        self._setenv(SEALED_MAIL_OUTBOX=str(self.dir), SEALED_MAIL_ALLOWLIST=ME,
                     SEALED_MAIL_USER="partner-assistant", SEALED_MAIL_ALLOW_ANY_RECIPIENT=None)
        ad = smm.adapter_from_env()
        self.assertEqual(ad._SealedMailAdapter__user, "partner-assistant")
        self._setenv(SEALED_MAIL_USER=None)
        self.assertEqual(smm.adapter_from_env()._SealedMailAdapter__user, smm.DEFAULT_AUDIT_USER)


class TestSidecarDraftPolicy(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="sidecar_policy_"))
        self.addCleanup(lambda: shutil.rmtree(self.dir, ignore_errors=True))
        db, key = str(self.dir / "audit.db"), str(self.dir / "k.pem")
        self.stack = GovernedStack(config={"db_path": db, "signing_key_path": key, "log_level": 50},
                                   crypto=CryptoEngine(private_key_path=key))
        self.addCleanup(lambda: self.stack.engine.storage.conn.close())
        self.spool = self.dir / "outbox"
        self.spool.mkdir()
        self.base = {"db_path": db, "signing_key_path": key, "api_key": None, "log_level": 50,
                     "rate_limit_per_min": 0, "draft_spool_dir": str(self.spool)}

    def _svc(self, **extra):
        return SidecarService(config=dict(self.base, **extra), stack=self.stack)

    def test_unset_allowlist_refuses_and_writes_nothing(self):
        status, out = self._svc().propose_draft({"to": [ME], "subject": "Lunch", "body": "Thursday?"})
        self.assertEqual((status, out["decision"], out["written"]), (503, "BLOCK", False), out)
        self.assertEqual(out["error"], "drafts_misconfigured")
        self.assertEqual(list(self.spool.iterdir()), [])
        self.assertNotIn("Thursday", json.dumps(out))

    def test_readiness_flags_unusable_policy(self):
        ok, reasons = self._svc().readiness()
        self.assertFalse(ok)
        self.assertTrue(any("recipient policy" in r for r in reasons), reasons)
        ok2, reasons2 = self._svc(draft_allowlist=ME).readiness()
        self.assertFalse(any("recipient policy" in r for r in reasons2), reasons2)

    def test_readiness_ignores_policy_when_drafts_disabled(self):
        svc = SidecarService(config=dict(self.base, draft_spool_dir=None), stack=self.stack)
        self.assertFalse(any("recipient policy" in r for r in svc.readiness()[1]))

    def test_allowlisted_draft_still_spools(self):
        status, out = self._svc(draft_allowlist=ME).propose_draft(
            {"to": [ME], "subject": "Lunch", "body": "Thursday?"})
        self.assertEqual((status, out["decision"], out["written"]), (200, "ALLOW", True), out)

    def test_dev_opt_out_flag_from_env(self):
        import os

        old = os.environ.get("GOVERNANCE_DRAFT_ALLOW_ANY_RECIPIENT")
        os.environ["GOVERNANCE_DRAFT_ALLOW_ANY_RECIPIENT"] = "1"
        try:
            self.assertTrue(load_sidecar_config()["draft_allow_any_recipient"])
        finally:
            if old is None:
                os.environ.pop("GOVERNANCE_DRAFT_ALLOW_ANY_RECIPIENT", None)
            else:
                os.environ["GOVERNANCE_DRAFT_ALLOW_ANY_RECIPIENT"] = old
        status, out = self._svc(draft_allow_any_recipient=True).propose_draft(
            {"to": ["anyone@example.org"], "subject": "Lunch", "body": "Thursday?"})
        self.assertEqual((status, out["decision"]), (200, "ALLOW"), out)

    def _serve(self, svc):
        import threading

        from governed_stack.sidecar import create_unix_server

        # AF_UNIX paths are short (~108 bytes): use a short temp dir.
        sock_dir = Path(tempfile.mkdtemp(prefix="gs_"))
        self.addCleanup(lambda: shutil.rmtree(sock_dir, ignore_errors=True))
        sock = sock_dir / "s.sock"
        httpd, _ = create_unix_server(str(sock), svc)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        return str(sock)

    def test_missing_allowlist_fails_ready_but_not_health(self):
        import http.client
        import socket

        class Conn(http.client.HTTPConnection):
            def __init__(self, path):
                super().__init__("localhost", timeout=10)
                self._path = path

            def connect(self):
                self.sock = socket.socket(socket.AF_UNIX)
                self.sock.settimeout(10)
                self.sock.connect(self._path)

        def get(path, route):
            c = Conn(path)
            c.request("GET", route)
            r = c.getresponse()
            body = json.loads(r.read())
            c.close()
            return r.status, body

        bad = self._serve(self._svc())
        self.assertEqual(get(bad, "/health")[0], 200)  # liveness: process is up
        st, body = get(bad, "/ready")
        self.assertEqual((st, body["status"]), (503, "not_ready"))
        self.assertTrue(any("recipient policy" in r for r in body["reasons"]), body)
        wild = self._serve(self._svc(draft_allowlist="*@example.com"))
        self.assertEqual(get(wild, "/health")[0], 200)
        self.assertEqual(get(wild, "/ready")[0], 503)
        good = self._serve(self._svc(draft_allowlist=ME))
        self.assertEqual(get(good, "/ready")[0], 200)

    def test_compose_healthcheck_runs_ready_and_tracks_the_policy(self):
        """deploy/no-creds sidecar healthcheck must probe /ready (not just the
        socket file), so a missing allowlist keeps the agent from starting."""
        import subprocess
        import sys

        yaml = pytest.importorskip("yaml")
        compose = yaml.safe_load(
            (Path(__file__).resolve().parents[1] / "deploy/no-creds/docker-compose.yml").read_text()
        )
        test = compose["services"]["sidecar"]["healthcheck"]["test"]
        self.assertEqual(test[:3], ["CMD", "python", "-c"])
        self.assertIn("/ready", test[3])
        self.assertNotIn("/health", test[3].replace("/ready", ""))
        self.assertEqual(
            compose["services"]["agent"]["depends_on"]["sidecar"], {"condition": "service_healthy"}
        )
        for svc_kw, want in (({}, 1), ({"draft_allowlist": "*@example.com"}, 1),
                             ({"draft_allowlist": ME}, 0)):
            sock = self._serve(self._svc(**svc_kw))
            src = test[3].replace("/run/governance/sidecar.sock", sock)
            rc = subprocess.run([sys.executable, "-c", src], timeout=30).returncode
            self.assertEqual(rc, want, svc_kw)


if __name__ == "__main__":
    unittest.main()

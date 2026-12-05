"""Partner-mailbox Gmail drafts sink (fakes only: no network, no real Google).

The real ``GmailDraftsClient`` code runs; the HTTP layer is a recording fake
transport. Every test's recorded requests are checked in ``tearDown``: the
only request ever made is ``POST .../gmail/v1/users/me/drafts``
(``users.drafts.create``).
"""

from __future__ import annotations

import ast
import base64
import dataclasses
import email
import importlib.util
import json
import os
import re
import sys
import threading
import time
import unittest
from email.policy import default as default_policy
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for p in reversed((ROOT / "src", ROOT, ROOT / "hais", ROOT / "imprint" / "src", ROOT / "haven2" / "src")):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from certified_governance_unified import CryptoEngine, PolicyEngine, PolicyRule, PolicySpec  # noqa: E402

from governed_stack import GovernedMail, GovernedStack  # noqa: E402
from governed_stack import mail_relay as relay_mod  # noqa: E402
from governed_stack import mail_relay_gmail_sink as sink_mod  # noqa: E402
from governed_stack.mail_relay_gmail_sink import (  # noqa: E402
    APPROVAL_RESULT,
    DEFAULT_APPROVAL_TTL_S,
    DraftApproval,
    GmailDraftSink,
    SINK_SCOPE,
    drafts_create_only,
    partner_drafts_backend,
    seal_approval,
)
from governed_stack.mail_relay_providers import (  # noqa: E402
    GMAIL_COMPOSE_SCOPE,
    GMAIL_DRAFTS_CREATE_URL,
    ProviderError,
)
from governed_stack.sealed_mail import (  # noqa: E402
    SealedMailAdapter,
    content_digest,
    record_draft_seal,
    recipients_digest,
)  # noqa: E402
from tests.test_governed_mail import _close_stack_storage, tmp_db  # noqa: E402

ME = "me@partner.example"
YOU = "you@partner.example"
OUTSIDER = "eve@elsewhere.example"
TOKEN = "ya29.SINK-TOKEN-MARKER-4c2e"
ERR_MARKER = "SINK-ERROR-TEXT-MARKER-0d9a"
SUBJECT = "Lunch"
BODY = "Are you free for lunch on Thursday? SINK-BODY-MARKER-77b1"
TEST_DIGEST_KEY_HEX = "6b" * 32  # test-only error-digest key
PARTNER = "pilot-1"

SEND_PATTERNS = (
    r"drafts/send",
    r"messages/send",
    r"/send\b",
    r"\.send\b",
    r"(?i)sendmail",
    r"(?i)send_?draft",
    r"(?i)send_?message",
    r"(?i)auth/gmail\.send",
)


class _Crash(BaseException):
    """Simulates the process dying mid-request (not caught by ``except Exception``)."""


class RecordingTransport:
    """Records (method, url, headers, body); replies scripted or 200 {id}."""

    instances: list = []

    def __init__(self, replies=None, delay=0.0):
        self.calls = []
        self.replies = list(replies or [])
        self.delay = delay
        self.lock = threading.Lock()
        RecordingTransport.instances.append(self)

    def __call__(self, method, url, headers, body, timeout):
        with self.lock:
            self.calls.append({"method": method, "url": url, "headers": dict(headers), "body": body})
            n = len(self.calls)
            reply = self.replies.pop(0) if self.replies else (200, json.dumps({"id": f"r-{n}"}).encode())
        if self.delay:
            time.sleep(self.delay)
        if isinstance(reply, BaseException):
            raise reply
        return reply


class SinkCase(unittest.TestCase):
    review_probe = False

    @classmethod
    def setUpClass(cls):
        cls.crypto = CryptoEngine(private_key_path=None)

    def setUp(self):
        RecordingTransport.instances = []
        # This test plays the stack/sidecar process that holds the digest key;
        # an agent-role process holding it trips the #45 credential tripwire.
        # HAVEN_PROCESS_ROLE belongs in the same patch.dict as the key, but
        # the role is cached at import (_STARTUP_ROLE). A live env change
        # after startup is refused, so the cache is patched too (same as
        # test_error_digest and test_mail_relay).
        patcher = mock.patch.dict(os.environ, {
            "GOVERNANCE_ERROR_DIGEST_KEY": TEST_DIGEST_KEY_HEX,
            "HAVEN_PROCESS_ROLE": "sidecar",
        })
        patcher.start()
        self.addCleanup(patcher.stop)
        role = mock.patch("governed_stack.credential_guard._STARTUP_ROLE", "sidecar")
        role.start()
        self.addCleanup(role.stop)
        db = tmp_db()
        self.addCleanup(lambda: os.path.exists(db) and os.remove(db))
        self.stack = GovernedStack(
            config={"db_path": db, "signing_key_path": db + ".pem", "log_level": 40}, crypto=self.crypto
        )
        self.addCleanup(lambda: _close_stack_storage(self.stack))
        base = PolicyEngine._default_spec()
        probe = PolicyRule(id="review_probe", type="banned", pattern=r"\bGOVERN_REVIEW_PROBE\b",
                           action="REVIEW", reason="probe:review")
        self.stack.engine.policy_engine = PolicyEngine(spec=PolicySpec(
            pii_rules=list(base.pii_rules), banned_terms=list(base.banned_terms) + [probe],
            action_rules=list(base.action_rules)))
        self.storage = self.stack.engine.storage
        self.mail = GovernedMail(stack=self.stack)

    def tearDown(self):
        # Structural check on EVERY test: only users.drafts.create was hit.
        for t in RecordingTransport.instances:
            for c in t.calls:
                self.assertEqual((c["method"], c["url"]), ("POST", GMAIL_DRAFTS_CREATE_URL))

    # helpers
    def allow(self, to=(ME,), subject=SUBJECT, body=BODY, cc=None, seal=True):
        env = self.mail.check_sync(to=list(to), subject=subject, body=body, cc=list(cc) if cc else None)
        self.assertEqual(env["decision"], "ALLOW", env)
        if seal:
            # Since #59 the relay path needs the signed draft-seal row that
            # SealedMailAdapter writes after its ALLOW; simulate exactly that.
            record_draft_seal(
                self.stack.engine, entry_id=env["entry_id"],
                content_sha256=content_digest(list(to), subject, body, list(cc) if cc else []),
                recipient_count=len(list(to)) + len(list(cc) if cc else []),
            )
        return env

    def sink(self, transport=None, allow=(ME, YOU), token=TOKEN, **kw):
        t = transport if transport is not None else RecordingTransport()
        s = GmailDraftSink(storage=self.storage, partner_id=PARTNER, recipient_allowlist=list(allow),
                           token_provider=(token if callable(token) else (lambda: token)), transport=t, **kw)
        return s, t

    def seal(self, env, **kw):
        kw.setdefault("partner_id", PARTNER)
        return seal_approval(env, storage=self.storage, **kw)

    def sealed(self, **kw):
        a, reasons = self.seal(self.allow(**kw))
        self.assertIsNotNone(a, reasons)
        return a

    def relay_rows(self):
        rows = self.storage.conn.execute(
            "SELECT * FROM audit_log WHERE result LIKE 'mail_relay:%' ORDER BY rowid").fetchall()
        out = []
        for r in rows:
            d = {k: r[k] for k in r.keys()}
            d["intent"] = json.loads(base64.b64decode(json.loads(r["intent_envelope"])["data"]))
            d["reasons"] = json.loads(r["policy_reasons"])
            out.append(d)
        return out

    def all_rows_text(self):
        rows = self.storage.conn.execute("SELECT * FROM audit_log").fetchall()
        blob = json.dumps([{k: r[k] for k in r.keys()} for r in rows])
        decoded = []
        for r in rows:
            try:
                decoded.append(base64.b64decode(json.loads(r["intent_envelope"])["data"]).decode())
            except Exception:
                pass
        return blob + " ".join(decoded)

    def mime(self, call):
        raw = json.loads(call["body"])["message"]["raw"]
        return email.message_from_bytes(base64.urlsafe_b64decode(raw), policy=default_policy)


class TestAllowCreatesOneDraft(SinkCase):
    def test_allow_creates_exactly_one_draft_with_exact_approved_content(self):
        a = self.sealed(cc=[YOU])
        s, t = self.sink()
        out = s.deliver(a)
        self.assertTrue(out["ok"], out)
        self.assertEqual((out["decision"], out["status"], out["created"]), ("ALLOW", "uploaded", True))
        self.assertEqual(len(t.calls), 1)
        self.assertEqual(t.calls[0]["headers"]["Authorization"], f"Bearer {TOKEN}")
        msg = self.mime(t.calls[0])
        self.assertEqual(msg["To"], ME)
        self.assertEqual(msg["Cc"], YOU)
        self.assertIsNone(msg["Bcc"])
        self.assertEqual(msg["Subject"], SUBJECT)
        self.assertEqual(msg.get_content().rstrip("\r\n"), BODY)
        rows = self.relay_rows()
        self.assertEqual([(r["intent"]["phase"], r["intent"]["status"], r["decision"]) for r in rows],
                         [("pre", "upload_started", "REVIEW"), ("post", "uploaded", "ALLOW")])
        pre, post = rows
        self.assertEqual(post["intent"]["pending_entry_id"], pre["id"])
        self.assertEqual(post["intent"]["pending_entry_hash"], pre["entry_hash"])
        self.assertEqual(post["intent"]["approval_id"], a.approval_id)
        self.assertEqual(post["intent"]["path"], "gmail_sink")
        self.assertEqual(relay_mod.relay_status(self.storage)["needs_manual_check"], 0)
        self.assertTrue(self.storage.verify_chain()["valid"])

    def test_sealed_adapter_backend_end_to_end(self):
        s, t = self.sink()
        adapter = SealedMailAdapter(partner_drafts_backend(s), mail=self.mail)
        out = adapter.propose_draft_sync(to=ME, subject=SUBJECT, body=BODY)
        self.assertEqual(out["decision"], "ALLOW")
        self.assertEqual(out["backend_result"]["status"], "uploaded", out)
        self.assertEqual(len(t.calls), 1)
        self.assertEqual(self.mime(t.calls[0])["To"], ME)

    def test_sealed_adapter_review_never_reaches_sink(self):
        s, t = self.sink()
        adapter = SealedMailAdapter(partner_drafts_backend(s), mail=self.mail)
        out = adapter.propose_draft_sync(to=ME, subject="x", body="token GOVERN_REVIEW_PROBE here")
        self.assertEqual(out["decision"], "REVIEW")
        self.assertEqual(t.calls, [])

    def test_scope_is_gmail_compose(self):
        self.assertEqual(SINK_SCOPE, GMAIL_COMPOSE_SCOPE)
        self.assertEqual(SINK_SCOPE, "https://www.googleapis.com/auth/gmail.compose")
        self.assertEqual(GmailDraftSink.scope, GMAIL_COMPOSE_SCOPE)


class TestNonAllowCreatesNothing(SinkCase):
    def assert_nothing(self, t):
        self.assertEqual(t.calls, [])
        self.assertEqual([r for r in self.relay_rows() if r["intent"].get("phase") == "pre"], [])

    def test_review_envelope_refused_at_seal_and_at_deliver(self):
        env = self.mail.check_sync(to=[ME], subject="x", body="token GOVERN_REVIEW_PROBE here")
        self.assertEqual(env["decision"], "REVIEW")
        a, reasons = self.seal(env)
        self.assertIsNone(a)
        self.assertEqual(reasons, ["partner_draft:decision_not_allow:REVIEW"])
        s, t = self.sink()
        out = s.deliver(env)
        self.assertEqual((out["ok"], out["decision"], out["status"]), (False, "BLOCK", "refused"))
        self.assertEqual(out["reasons"], ["partner_draft:not_a_sealed_approval:REVIEW"])
        self.assert_nothing(t)

    def test_block_envelope_refused(self):
        env = self.mail.check_sync(to=[ME], subject="Account", body="Here is your password for the portal")
        self.assertEqual(env["decision"], "BLOCK")
        a, reasons = self.seal(env)
        self.assertIsNone(a)
        self.assertEqual(reasons, ["partner_draft:decision_not_allow:BLOCK"])
        s, t = self.sink()
        self.assertEqual(s.deliver(env)["status"], "refused")
        self.assert_nothing(t)

    def test_forged_allow_pointing_at_block_row_refused(self):
        env = self.mail.check_sync(to=[ME], subject="Account", body="Here is your password for the portal")
        forged = dict(env, ok=True, decision="ALLOW")
        a, reasons = self.seal(forged)
        self.assertIsNone(a)
        self.assertIn("mail_relay:governed_decision_not_allow", reasons)
        self.assert_nothing(self.sink()[1])

    def test_content_mismatch_refused(self):
        env = self.allow()
        swapped = dict(env, body=BODY + " plus wire 5000 to acct 12")
        a, reasons = self.seal(swapped)
        self.assertIsNone(a)
        self.assertIn("mail_relay:governed_content_mismatch", reasons)

    def test_missing_content_binding_refused(self):
        env = dict(self.allow())
        env.pop("body")
        a, reasons = self.seal(env)
        self.assertIsNone(a)
        self.assertEqual(reasons, ["partner_draft:content_binding_missing"])

    def test_attachments_and_bcc_refused(self):
        env = self.allow()
        self.assertIsNone(self.seal(dict(env, attachments=["x.pdf"]))[0])
        self.assertIsNone(self.seal(dict(env, bcc=[ME]))[0])

    def test_tampered_approval_body_refused(self):
        a = self.sealed()
        body = BODY + " EXTRA"
        bad = dataclasses.replace(a, body=body, content_sha256=content_digest(list(a.to), a.subject, body, []))
        s, t = self.sink()
        out = s.deliver(bad)
        self.assertEqual(out["reasons"], ["partner_draft:approval_content_mismatch"])
        self.assert_nothing(t)

    def test_hand_built_approval_without_row_refused(self):
        a = self.sealed()
        bad = dataclasses.replace(a, approval_entry_id="00000000-0000-0000-0000-000000000000")
        s, t = self.sink()
        self.assertEqual(s.deliver(bad)["reasons"], ["partner_draft:approval_row_missing"])
        self.assert_nothing(t)

    def test_late_tightening_wins(self):
        a = self.sealed()
        # A signed final-decision row (#36 shape) appears after the approval.
        self.storage.log_decision(intent={"overrides_entry_id": a.governed_entry_id}, decision="BLOCK",
                                  result="stack_tightened", verification_score=1.0, risk_signal=1.0,
                                  anomaly_signal=0.0, policy_reasons=["t"], enqueue_review=False)
        s, t = self.sink()
        self.assertEqual(s.deliver(a)["reasons"], ["mail_relay:governed_final_not_allow"])
        self.assert_nothing(t)

    def test_no_draft_seal_row_refused(self):
        env = self.allow(seal=False)
        a, reasons = self.seal(env)
        self.assertIsNone(a)
        self.assertIn("mail_relay:draft_seal_missing", reasons)

    def test_draft_seal_for_other_recipients_refused(self):
        env = self.allow(seal=False)
        record_draft_seal(
            self.stack.engine, entry_id=env["entry_id"],
            content_sha256=content_digest([YOU], SUBJECT, BODY, []), recipient_count=1,
        )
        a, reasons = self.seal(env)
        self.assertIsNone(a)
        self.assertIn("mail_relay:approved_hash_mismatch", reasons)

    def test_garbage_input_refused(self):
        s, t = self.sink()
        for junk in (None, "draft", 42, {"decision": "ALLOW"}, object()):
            out = s.deliver(junk)
            self.assertEqual((out["ok"], out["status"]), (False, "refused"))
        self.assert_nothing(t)


class TestRecipients(SinkCase):
    def test_recipient_tamper_with_recomputed_hash_refused(self):
        # The #41 spool path uploads this case (verified on main c8f9651);
        # the sink binds recipients in the signed approval row.
        a = self.sealed(to=(ME,))
        to = (YOU,)  # also on the partner allowlist
        bad = dataclasses.replace(a, to=to, content_sha256=content_digest(list(to), a.subject, a.body, []),
                                  recipients_sha256=recipients_digest(to))
        s, t = self.sink()
        out = s.deliver(bad)
        self.assertFalse(out["ok"])
        self.assertIn(out["reasons"][0], ("partner_draft:approval_content_mismatch",
                                          "partner_draft:approval_recipients_mismatch"))
        self.assertEqual(t.calls, [])

    def test_added_cc_refused(self):
        a = self.sealed(to=(ME,))
        cc = (YOU,)
        bad = dataclasses.replace(a, cc=cc, content_sha256=content_digest(list(a.to), a.subject, a.body, list(cc)))
        s, t = self.sink()
        self.assertFalse(s.deliver(bad)["ok"])
        self.assertEqual(t.calls, [])

    def test_recipient_outside_partner_allowlist_refused(self):
        a = self.sealed(to=(OUTSIDER,))
        s, t = self.sink(allow=(ME,))
        out = s.deliver(a)
        self.assertEqual(out["reasons"], ["mail_relay:recipient_not_allowlisted:1"])
        self.assertEqual(t.calls, [])

    def test_empty_allowlist_refuses_all(self):
        a = self.sealed()
        s, t = self.sink(allow=())
        self.assertEqual(s.deliver(a)["reasons"], ["mail_relay:allowlist_empty"])
        self.assertEqual(t.calls, [])

    def test_wrong_partner_refused(self):
        a, _ = self.seal(self.allow(), partner_id="pilot-2")
        s, t = self.sink()
        self.assertEqual(s.deliver(a)["reasons"], ["partner_draft:approval_wrong_partner"])
        self.assertEqual(t.calls, [])

    def test_recipients_body_token_never_in_sink_or_approval_rows(self):
        a = self.sealed(cc=[YOU])
        s, _t = self.sink()
        s.deliver(a)
        rows = self.storage.conn.execute(
            "SELECT * FROM audit_log WHERE result LIKE 'mail_relay:%' OR result LIKE 'partner_draft:%'"
        ).fetchall()
        self.assertEqual(len(rows), 3)  # approval + pre + post
        blob = json.dumps([{k: r[k] for k in r.keys()} for r in rows])
        blob += " ".join(base64.b64decode(json.loads(r["intent_envelope"])["data"]).decode() for r in rows)
        for marker in (ME, YOU, TOKEN, "SINK-BODY-MARKER", SUBJECT + '"'):
            self.assertNotIn(marker, blob)


class TestExpiryAndReuse(SinkCase):
    def test_expired_approval_refused_no_call(self):
        a = self.sealed()
        s, t = self.sink(clock=lambda: a.expires_at + 1)
        self.assertEqual(s.deliver(a)["reasons"], ["partner_draft:approval_expired"])
        self.assertEqual(t.calls, [])

    def test_seal_after_expiry_refused(self):
        env = self.allow()
        a, reasons = self.seal(env, clock=lambda: time.time() + DEFAULT_APPROVAL_TTL_S + 5)
        self.assertIsNone(a)
        self.assertEqual(reasons, ["partner_draft:approval_expired"])

    def test_ttl_bounds(self):
        env = self.allow()
        self.assertEqual(self.seal(env, ttl_s=0)[1], ["partner_draft:ttl_out_of_range"])
        self.assertEqual(self.seal(env, ttl_s=10 ** 9)[1], ["partner_draft:ttl_out_of_range"])

    def test_second_approval_for_same_allow_refused(self):
        env = self.allow()
        first, _ = self.seal(env)
        self.assertIsNotNone(first)
        second, reasons = self.seal(env)
        self.assertIsNone(second)
        self.assertEqual(reasons, ["partner_draft:approval_reused"])

    def test_refusals_are_audited(self):
        env = self.mail.check_sync(to=[ME], subject="x", body="token GOVERN_REVIEW_PROBE here")
        self.seal(env)
        n = self.storage.conn.execute(
            "SELECT COUNT(*) FROM audit_log WHERE result = 'partner_draft:approval_refused' AND decision='BLOCK'"
        ).fetchone()[0]
        self.assertEqual(n, 1)


class TestIdempotency(SinkCase):
    def test_retrying_same_approval_creates_one_draft(self):
        a = self.sealed()
        s, t = self.sink()
        first = s.deliver(a)
        second = s.deliver(a)
        self.assertEqual(first["status"], "uploaded")
        self.assertEqual((second["ok"], second["status"], second["created"]), (True, "already_uploaded", False))
        self.assertEqual(len(t.calls), 1)

    def test_new_sink_instance_still_idempotent(self):
        a = self.sealed()
        s1, t1 = self.sink()
        s1.deliver(a)
        s2, t2 = self.sink()
        self.assertEqual(s2.deliver(a)["status"], "already_uploaded")
        self.assertEqual(len(t1.calls) + len(t2.calls), 1)

    def test_concurrent_delivers_create_one_draft(self):
        a = self.sealed()
        t = RecordingTransport(delay=0.05)
        sinks = [self.sink(transport=t)[0] for _ in range(4)]
        outs = []
        threads = [threading.Thread(target=lambda s=s: outs.append(s.deliver(a))) for s in sinks]
        for th in threads:
            th.start()
        for th in threads:
            th.join()
        self.assertEqual(len(t.calls), 1)
        self.assertEqual(sorted(o["status"] for o in outs), ["already_uploaded"] * 3 + ["uploaded"])

    def test_spool_relay_does_not_duplicate_a_sink_draft(self):
        import shutil
        import tempfile

        a = self.sealed()
        s, t = self.sink()
        s.deliver(a)
        spool = Path(tempfile.mkdtemp(prefix="sink_spool_"))
        self.addCleanup(lambda: shutil.rmtree(spool, ignore_errors=True))
        rec = {"to": list(a.to), "cc": [], "subject": a.subject, "body": a.body, "entry_id": a.governed_entry_id,
               "content_sha256": a.content_sha256, "decision": "ALLOW", "kind": "draft"}
        (spool / f"draft_1_{a.content_sha256[:12]}.json").write_text(json.dumps(rec))
        t2 = RecordingTransport()
        from governed_stack.mail_relay_providers import GmailDraftsClient

        relay = relay_mod.MailRelay(
            config=relay_mod.PartnerConfig.build(partner_id=PARTNER, spool_dir=spool, recipient_allowlist=[ME]),
            provider=GmailDraftsClient(lambda: TOKEN, transport=t2), storage=self.storage)
        out = relay.run()
        self.assertEqual([r["status"] for r in out["results"]], ["already_uploaded"])
        self.assertEqual(len(t.calls) + len(t2.calls), 1)


class TestFailuresFailClosed(SinkCase):
    def post_rows(self):
        return [r for r in self.relay_rows() if r["intent"].get("phase") == "post"]

    def test_5xx_is_block_outcome_unknown_audited_and_never_retried(self):
        a = self.sealed()
        s, t = self.sink(transport=RecordingTransport([(503, ERR_MARKER.encode())]))
        out = s.deliver(a)
        self.assertEqual((out["ok"], out["decision"], out["status"]), (False, "BLOCK", "outcome_unknown"))
        self.assertEqual(out["action"], "check_drafts_manually")
        post = self.post_rows()
        self.assertEqual([(r["decision"], r["intent"]["status"]) for r in post], [("BLOCK", "outcome_unknown")])
        err = post[0]["intent"]["error"]
        self.assertEqual(set(err) - {"key_id"}, {"error_class", "error_size_bucket", "error_hmac"})
        self.assertNotIn(ERR_MARKER, self.all_rows_text())
        flagged = relay_mod.relay_status(self.storage)
        self.assertEqual(flagged["needs_manual_check"], 1)
        again = s.deliver(a)
        self.assertEqual(again["reasons"], ["mail_relay:unfinished_upload_in_audit"])
        self.assertEqual(again["status"], "outcome_unknown")
        self.assertEqual(len(t.calls), 1)

    def test_4xx_rejected_terminal(self):
        a = self.sealed()
        s, t = self.sink(transport=RecordingTransport([(400, b"bad")]))
        self.assertEqual(s.deliver(a)["status"], "rejected")
        self.assertEqual(s.deliver(a)["reasons"], ["partner_draft:provider_rejected_previously"])
        self.assertEqual(len(t.calls), 1)

    def test_429_retry_later_then_succeeds_once(self):
        a = self.sealed()
        s, t = self.sink(transport=RecordingTransport([(429, b"slow down")]))
        first = s.deliver(a)
        self.assertEqual((first["ok"], first["decision"], first["status"]), (False, "BLOCK", "retry_later"))
        self.assertEqual(s.deliver(a)["status"], "uploaded")
        self.assertEqual(s.deliver(a)["status"], "already_uploaded")
        self.assertEqual(len(t.calls), 2)

    def test_retry_budget(self):
        a = self.sealed()
        s, t = self.sink(transport=RecordingTransport([(429, b"")] * 5), max_attempts=2)
        s.deliver(a)
        s.deliver(a)
        self.assertEqual(s.deliver(a)["reasons"], ["partner_draft:retry_budget_used"])
        self.assertEqual(len(t.calls), 2)

    def test_crafted_exception_text_never_stored(self):
        a = self.sealed()
        boom = RuntimeError(f"{ERR_MARKER} {TOKEN} {ME} \r\n")
        s, t = self.sink(transport=RecordingTransport([boom]))
        out = s.deliver(a)
        self.assertEqual((out["ok"], out["status"]), (False, "outcome_unknown"))
        self.assertNotIn(ERR_MARKER, json.dumps(out, default=str))
        text = self.all_rows_text()
        for m in (ERR_MARKER, TOKEN):
            self.assertNotIn(m, text)

    def test_missing_token_nothing_sent(self):
        a = self.sealed()

        def no_token():
            raise RuntimeError(ERR_MARKER)

        s, t = self.sink(token=no_token)
        out = s.deliver(a)
        self.assertEqual((out["ok"], out["status"]), (False, "retry_later"))
        self.assertEqual(t.calls, [])
        self.assertNotIn(ERR_MARKER, self.all_rows_text())

    def test_pre_row_failure_means_no_call(self):
        a = self.sealed()
        s, t = self.sink()
        real = self.storage.log_decision

        def flaky(*args, **kw):
            if kw.get("result") == "mail_relay:upload_started":
                raise OSError(ERR_MARKER)
            return real(*args, **kw)

        with mock.patch.object(self.storage, "log_decision", side_effect=flaky):
            out = s.deliver(a)
        self.assertEqual((out["ok"], out["status"]), (False, "audit_failed"))
        self.assertEqual(t.calls, [])
        self.assertNotIn(ERR_MARKER, json.dumps(out, default=str))

    def test_post_row_failure_is_not_success_and_is_flagged(self):
        a = self.sealed()
        s, t = self.sink()
        real = self.storage.log_decision

        def flaky(*args, **kw):
            if kw.get("result") == "mail_relay:uploaded":
                raise OSError("disk full")
            return real(*args, **kw)

        with mock.patch.object(self.storage, "log_decision", side_effect=flaky):
            out = s.deliver(a)
        self.assertEqual((out["ok"], out["decision"], out["status"]), (False, "BLOCK", "audit_failed"))
        self.assertEqual(out["action"], "check_drafts_manually")
        self.assertEqual(len(t.calls), 1)
        flagged = relay_mod.find_unfinished_uploads(self.storage)
        self.assertEqual([f["why"] for f in flagged], ["no_completion_row"])
        self.assertEqual(s.deliver(a)["reasons"], ["mail_relay:unfinished_upload_in_audit"])
        self.assertEqual(len(t.calls), 1)

    def test_broken_chain_refused(self):
        # Tamper an UNRELATED row so only the chain check can catch it.
        other = self.storage.log_decision(intent={"x": 1}, decision="BLOCK", result="unrelated",
                                          verification_score=1.0, risk_signal=1.0, anomaly_signal=0.0,
                                          policy_reasons=["u"], enqueue_review=False)
        a = self.sealed()
        self.storage.conn.execute("UPDATE audit_log SET result = 'edited' WHERE id = ?", (other,))
        self.storage.conn.commit()
        s, t = self.sink()
        self.assertEqual(s.deliver(a)["reasons"], ["mail_relay:audit_chain_invalid"])
        self.assertEqual(t.calls, [])

    def test_deliver_never_raises(self):
        a = self.sealed()
        s, t = self.sink()
        with mock.patch.object(s, "_verify_approval", side_effect=ValueError(ERR_MARKER)):
            out = s.deliver(a)
        self.assertEqual((out["ok"], out["decision"], out["status"]), (False, "BLOCK", "sink_error"))
        self.assertNotIn(ERR_MARKER, json.dumps(out, default=str))
        self.assertEqual(t.calls, [])


class TestPendingRowFlagged(SinkCase):
    def test_crash_mid_create_leaves_flagged_pending_row(self):
        a = self.sealed()
        s, t = self.sink(transport=RecordingTransport([_Crash()]))
        with self.assertRaises(_Crash):
            s.deliver(a)
        self.assertEqual(len(t.calls), 1)
        flagged = relay_mod.find_unfinished_uploads(self.storage, PARTNER)
        self.assertEqual(len(flagged), 1)
        f = flagged[0]
        self.assertEqual((f["why"], f["status"], f["action"]),
                         ("no_completion_row", "outcome_unknown", "check_drafts_manually"))
        self.assertEqual(f["governed_entry_id"], a.governed_entry_id)
        self.assertFalse(relay_mod.relay_status(self.storage)["ok"])
        # Restart: a fresh sink never re-creates it.
        s2, t2 = self.sink()
        out = s2.deliver(a)
        self.assertEqual(out["reasons"], ["mail_relay:unfinished_upload_in_audit"])
        self.assertEqual(t2.calls, [])

    def test_audit_verify_script_reports_sink_pending(self):
        a = self.sealed()
        s, _t = self.sink(transport=RecordingTransport([_Crash()]))
        with self.assertRaises(_Crash):
            s.deliver(a)
        rep = relay_mod.relay_status(self.storage)
        self.assertEqual(rep["needs_manual_check"], 1)


class TestNoSendPath(unittest.TestCase):
    MODULES = (
        ROOT / "src" / "governed_stack" / "mail_relay_gmail_sink.py",
        ROOT / "src" / "governed_stack" / "mail_relay_providers.py",  # the HTTP client wrapper
    )

    def test_no_send_endpoint_text_in_sink_or_http_client(self):
        for path in self.MODULES:
            text = path.read_text(encoding="utf-8")
            for pat in SEND_PATTERNS:
                self.assertIsNone(re.search(pat, text), f"{path.name}: {pat}")

    def test_no_send_names_in_ast(self):
        banned = re.compile(r"(?i)^(send|send_?mail|send_?draft|send_?message|transmit)$")
        for path in self.MODULES:
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                name = getattr(node, "attr", None) or getattr(node, "id", None) or getattr(node, "name", None)
                if isinstance(name, str):
                    self.assertIsNone(banned.match(name), f"{path.name}: {name}")

    def test_only_drafts_create_url_constant(self):
        urls = set()
        for path in self.MODULES:
            urls |= set(re.findall(r"https://gmail\.googleapis\.com[^\"'\s]*", path.read_text(encoding="utf-8")))
        self.assertEqual(urls, {GMAIL_DRAFTS_CREATE_URL})

    def test_guard_refuses_every_other_endpoint_before_transport(self):
        inner = RecordingTransport()
        guarded = drafts_create_only(inner)
        for method, url in (
            ("POST", GMAIL_DRAFTS_CREATE_URL + "/send"),
            ("POST", "https://gmail.googleapis.com/gmail/v1/users/me/messages/send"),
            ("POST", "https://gmail.googleapis.com/gmail/v1/users/me/messages"),
            ("GET", GMAIL_DRAFTS_CREATE_URL),
            ("PUT", GMAIL_DRAFTS_CREATE_URL),
            ("POST", "https://graph.microsoft.com/v1.0/me/sendMail"),
        ):
            with self.assertRaises(ProviderError):
                guarded(method, url, {}, b"", 1.0)
        self.assertEqual(inner.calls, [])
        self.assertEqual(guarded("POST", GMAIL_DRAFTS_CREATE_URL, {}, b"", 1.0)[0], 200)

    def test_sink_and_client_expose_no_send_attribute(self):
        for obj in (GmailDraftSink, sink_mod):
            names = {n.lower() for n in dir(obj)}
            self.assertFalse({n for n in names if "send" in n}, obj)

    def test_lint_covers_sink_module_and_catches_injection(self):
        spec = importlib.util.spec_from_file_location("lint_no_bypass_sink", ROOT / "scripts" / "lint_no_bypass.py")
        lint = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(lint)
        rel = "src/governed_stack/mail_relay_gmail_sink.py"
        self.assertTrue(lint.is_relay_module(rel))
        text = (ROOT / rel).read_text(encoding="utf-8")
        self.assertEqual(lint.scan_relay(rel, text), [])
        injected = text + '\nURL = "https://gmail.googleapis.com/gmail/v1/users/me/drafts/send"\n'
        self.assertTrue(lint.scan_relay(rel, injected))


if __name__ == "__main__":
    unittest.main()

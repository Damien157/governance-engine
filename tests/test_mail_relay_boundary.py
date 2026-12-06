"""feat/agent-boundary: replay protection, seal binding, split-mode relay.

Damien's three replay cases, plus the pieces that keep signing keys out of the
agent (sidecar writes the spool) and the gate key out of the relay (public-key
snapshot). Fakes only: no network, no real credentials.
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import threading
import time
import unittest
from pathlib import Path

from certified_governance_unified import AuditStorage, CryptoEngine  # noqa: E402

from governed_stack import GovernedMail  # noqa: E402
from governed_stack.key_providers import PublicKeyOnlyProvider  # noqa: E402
from governed_stack.mail_relay import (  # noqa: E402
    ALREADY_UPLOADED,
    REFUSED,
    STATE_FILE,
    UPLOADED,
    MailRelay,
    PartnerConfig,
    open_gate_snapshot,
)
from governed_stack.mail_relay_providers import ProviderError, file_token  # noqa: E402
from governed_stack.sealed_mail import SealedMailAdapter, content_digest, spool_backend  # noqa: E402
from tests.test_mail_relay import ME, YOU, FakeTransport, RelayCase  # noqa: E402


def _claims(storage):
    return storage.conn.execute(
        "SELECT entry_id, content_sha256, status FROM mail_relay_allow_claims ORDER BY entry_id"
    ).fetchall()


class TestReplay(RelayCase):
    def _forge(self, src: Path, name: str, *, drop_src: bool = False, **changes) -> Path:
        d = json.loads(src.read_text())
        if drop_src:
            os.remove(src)
        d.update(changes)
        if {"to", "cc", "subject", "body"} & set(changes):
            d["content_sha256"] = content_digest(d["to"], d["subject"], d["body"], d["cc"])
        p = self.spool / name
        p.write_text(json.dumps(d))
        return p

    def test_same_allow_sent_twice_second_refused(self):
        p = self.spool_draft()
        t = FakeTransport()
        out1 = self.relay(self.gmail(t)).run()
        self.assertEqual([r["status"] for r in out1["results"]], [UPLOADED])
        # Replay: same ALLOW, new file name, relay state file wiped.
        self._forge(p, "draft_9999999999999_feedfacecafe.json")
        (self.spool / STATE_FILE).unlink()
        out2 = self.relay(self.gmail(t)).run()
        replay = [r for r in out2["results"] if r["file"].startswith("draft_9999")][0]
        self.assertIn(replay["status"], (REFUSED, ALREADY_UPLOADED), replay)
        self.assertEqual(len(t.calls), 1, "the ALLOW row must reach the provider once")
        # The claim itself refuses a second use, independent of state/audit.
        rel = self.relay(self.gmail(t))
        eid, sha = json.loads(p.read_text())["entry_id"], json.loads(p.read_text())["content_sha256"]
        self.assertEqual(rel._claim_allow(eid, sha, "attempt-x"), "allow_row_already_consumed")
        self.assertEqual([tuple(r) for r in _claims(self.storage)], [(eid, sha, UPLOADED)])

    def test_claim_is_atomic_across_relay_instances(self):
        p = self.spool_draft()
        d = json.loads(p.read_text())
        rels = [self.relay(self.gmail(FakeTransport())) for _ in range(8)]
        wins, barrier = [], threading.Barrier(len(rels))

        def go(i):
            barrier.wait()
            if rels[i]._claim_allow(d["entry_id"], d["content_sha256"], f"a{i}") is None:
                wins.append(i)

        ts = [threading.Thread(target=go, args=(i,)) for i in range(len(rels))]
        [t.start() for t in ts]
        [t.join() for t in ts]
        self.assertEqual(len(wins), 1)

    def test_different_recipients_under_valid_allow_refused(self):
        # Same subject/body (govern row matches), recipients swapped: only the
        # signed seal catches this.
        p = self.spool_draft()
        self._forge(p, "draft_1_aaaaaaaaaaaa.json", drop_src=True, to=["attacker@evil.example"])
        t = FakeTransport()
        out = self.relay(self.gmail(t), allow=(ME, YOU, "attacker@evil.example")).run()
        self.assertEqual([r["status"] for r in out["results"]], [REFUSED], out)
        self.assertIn("mail_relay:approved_hash_mismatch", out["results"][0]["reasons"])
        self.assertEqual(t.calls, [])

    def test_different_body_under_valid_allow_refused(self):
        p = self.spool_draft()
        self._forge(p, "draft_1_bbbbbbbbbbbb.json", drop_src=True, body="Wire the money today")
        t = FakeTransport()
        out = self.relay(self.gmail(t)).run()
        self.assertEqual([r["status"] for r in out["results"]], [REFUSED], out)
        self.assertEqual(t.calls, [])

    def test_allow_consumed_then_other_content_refused_by_claim(self):
        # govern() reuses one entry_id for identical text; both drafts are
        # sealed, but the ALLOW row may be consumed once only.
        self.spool_draft(to=ME)
        time.sleep(0.002)
        self.spool_draft(to=YOU)
        t = FakeTransport()
        out = self.relay(self.gmail(t)).run()
        st = sorted(r["status"] for r in out["results"])
        self.assertEqual(st, [REFUSED, UPLOADED], out)
        ref = [r for r in out["results"] if r["status"] == REFUSED][0]
        self.assertIn("mail_relay:allow_row_consumed_by_other_content", ref["reasons"])
        self.assertEqual(len(t.calls), 1)

    def test_forged_spool_with_no_matching_entry_id_refused(self):
        p = self.spool_draft()
        self._forge(p, "draft_1_cccccccccccc.json", drop_src=True, entry_id="11111111-2222-3333-4444-555555555555")
        t = FakeTransport()
        out = self.relay(self.gmail(t)).run()
        self.assertEqual([r["status"] for r in out["results"]], [REFUSED], out)
        self.assertIn("mail_relay:governed_row_missing", out["results"][0]["reasons"])
        self.assertEqual(t.calls, [])

    def test_forged_spool_pointing_at_unsealed_allow_row_refused(self):
        # A real ALLOW govern row with no seal (gate called directly, no adapter).
        res = GovernedMail(stack=self.stack).check_sync(to=[ME], subject="Unsealed", body="nobody sealed me")
        self.assertEqual(res["decision"], "ALLOW", res)
        d = {"kind": "draft", "decision": "ALLOW", "entry_id": res["entry_id"], "to": [ME], "cc": [],
             "subject": "Unsealed", "body": "nobody sealed me"}
        d["content_sha256"] = content_digest(d["to"], d["subject"], d["body"], d["cc"])
        (self.spool / "draft_1_dddddddddddd.json").write_text(json.dumps(d))
        t = FakeTransport()
        out = self.relay(self.gmail(t)).run()
        self.assertEqual([r["status"] for r in out["results"]], [REFUSED], out)
        self.assertIn("mail_relay:draft_seal_missing", out["results"][0]["reasons"])
        self.assertEqual(t.calls, [])


class TestSplitMode(RelayCase):
    def test_relay_with_public_key_snapshot_and_own_db(self):
        self.spool_draft()
        pub = Path(tempfile.mkdtemp()) / "gate.pub.pem"
        self.addCleanup(lambda: shutil.rmtree(pub.parent, ignore_errors=True))
        pub.write_bytes(self.crypto.public_pem)
        gate, cleanup = open_gate_snapshot(self.storage.db_path, str(pub))
        self.addCleanup(cleanup)
        relay_db = str(pub.parent / "relay.db")
        relay_store = AuditStorage(relay_db, CryptoEngine(private_key_path=None))
        self.addCleanup(lambda: relay_store.conn.close())
        cfg = PartnerConfig.build(partner_id="pilot-1", spool_dir=self.spool, recipient_allowlist=[ME])
        t = FakeTransport()
        out = MailRelay(config=cfg, provider=self.gmail(t), storage=relay_store, gate_storage=gate).run()
        self.assertEqual([r["status"] for r in out["results"]], [UPLOADED], out)
        n_gate_relay_rows = self.storage.conn.execute(
            "SELECT COUNT(*) FROM audit_log WHERE result LIKE 'mail_relay:%'").fetchone()[0]
        self.assertEqual(n_gate_relay_rows, 0, "relay rows go to the relay's own DB")
        self.assertEqual(len(_claims(relay_store)), 1)

    def test_public_key_only_provider_cannot_sign(self):
        v = PublicKeyOnlyProvider(self.crypto.public_pem)
        with self.assertRaises(PermissionError):
            v.sign(b"x")
        self.assertEqual(v.public_pem.strip(), self.crypto.public_pem.strip())

    def test_file_token_reads_at_call_time_and_fails_closed(self):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: shutil.rmtree(d, ignore_errors=True))
        tp = file_token(str(d / "tok"))
        with self.assertRaises(ProviderError) as cm:
            tp()
        self.assertNotIn(str(d), str(cm.exception))
        (d / "tok").write_text("  \n")
        with self.assertRaises(ProviderError):
            tp()
        (d / "tok").write_text("opaque-token\n")
        self.assertEqual(tp(), "opaque-token")


class TestSidecarDraftEndpoint(unittest.TestCase):
    def setUp(self):
        from governed_stack.sidecar import SidecarService
        from governed_stack.stack import GovernedStack

        self.dir = Path(tempfile.mkdtemp(prefix="sidecar_draft_"))
        self.addCleanup(lambda: shutil.rmtree(self.dir, ignore_errors=True))
        db, key = str(self.dir / "audit.db"), str(self.dir / "k.pem")
        stack = GovernedStack(config={"db_path": db, "signing_key_path": key, "log_level": 50},
                              crypto=CryptoEngine(private_key_path=key))
        self.addCleanup(lambda: stack.engine.storage.conn.close())
        self.spool = self.dir / "outbox"
        self.spool.mkdir()
        base = {"db_path": db, "signing_key_path": key, "api_key": None, "log_level": 50, "rate_limit_per_min": 0}
        self.svc = SidecarService(
            config=dict(base, draft_spool_dir=str(self.spool), draft_allowlist=ME), stack=stack
        )
        self.off = SidecarService(config=base, stack=stack)

    def test_draft_is_gated_sealed_and_spooled_by_sidecar(self):
        status, out = self.svc.propose_draft({"to": [ME], "subject": "Lunch", "body": "Thursday at noon?"})
        self.assertEqual((status, out["decision"], out["written"]), (200, "ALLOW", True), out)
        self.assertTrue(out["seal_entry_id"])
        self.assertNotIn("Thursday", json.dumps(out))
        files = list(self.spool.glob("draft_*.json"))
        self.assertEqual(len(files), 1)
        self.assertEqual(json.loads(files[0].read_text())["content_sha256"], out["content_sha256"])

    def test_disabled_without_spool_dir_and_bad_input_rejected(self):
        self.assertEqual(self.off.propose_draft({"to": [ME], "subject": "s", "body": "b"})[0], 404)
        self.assertEqual(self.svc.propose_draft({"subject": "s"})[0], 400)
        self.assertEqual(list(self.spool.iterdir()), [])


class TestSealRequired(unittest.TestCase):
    def test_no_spool_when_seal_write_fails(self):
        from unittest import mock

        from governed_stack import sealed_mail
        from governed_stack.stack import GovernedStack

        d = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: shutil.rmtree(d, ignore_errors=True))
        stack = GovernedStack(config={"db_path": str(d / "a.db"), "signing_key_path": str(d / "k.pem"),
                                      "log_level": 50}, crypto=CryptoEngine(private_key_path=None))
        self.addCleanup(lambda: stack.engine.storage.conn.close())
        ad = SealedMailAdapter(spool_backend(d / "out"), mail=GovernedMail(stack=stack))
        with mock.patch.object(sealed_mail, "record_draft_seal", side_effect=RuntimeError("disk full")):
            out = ad.propose_draft_sync(to=[ME], subject="Lunch", body="Thursday?")
        self.assertFalse(out["ok"])
        self.assertIn("sealed_mail:draft_seal_write_failed", out["reasons"])
        self.assertFalse((d / "out").exists() and list((d / "out").glob("draft_*.json")))

"""Haven gate start-up: the local audit chain is checked against the newest
off-box anchor before the replay (main's verify_with_sink, Rekor rollback
reference and high-water mark). Direct governor mutations go through the gate."""
from __future__ import annotations

import asyncio
import os
import shutil
import sqlite3
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
for p in reversed((ROOT / "src", ROOT, ROOT / "hais", ROOT / "imprint" / "src",
                   ROOT / "haven2" / "src", ROOT / "packages" / "haven-core" / "src")):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import certified_governance_unified as cg  # noqa: E402
from haven_core import Assessment, Governor, IdentityAuthority, StepResult, TrustStore  # noqa: E402
from haven_core.example_rules import example_ruleset  # noqa: E402

from governed_stack import GovernedStack  # noqa: E402
from governed_stack import audit_anchor as aa  # noqa: E402
from governed_stack.anchor_key import AnchorPublicKey, AnchorSigningKey  # noqa: E402
from governed_stack.anchor_state import AnchorStateStore  # noqa: E402
from governed_stack.haven_anchor import OffboxAnchorCheck  # noqa: E402
from governed_stack.key_providers import LocalPEMKeyProvider  # noqa: E402
from governed_stack.remote_signer import PublicKeyOnlyProvider  # noqa: E402
from tests.test_audit_anchor_rekor import FakeRekor  # noqa: E402
from governed_stack.rekor_anchor import RekorClient  # noqa: E402

GOOD = Assessment(risk=0.001, legality=1.0, safety=1.0, confidence=1.0)
READ = {"action": "read_file", "payload": {"path": "notes.txt"}}


@pytest.fixture(scope="module")
def audit_key():
    return LocalPEMKeyProvider()


@pytest.fixture(scope="module")
def anchor_key():
    return AnchorSigningKey.generate()


class Clock:
    t = 1_800_000_000.0

    def __call__(self):
        self.t += 1.0
        return self.t


class Site:
    def __init__(self, tmp, audit_key):
        self.tmp = tmp
        self.db = tmp / "audit.db"
        self.crypto = cg.CryptoEngine(provider=audit_key)
        self.ids = IdentityAuthority(b"k" * 32)
        self.trust = TrustStore()
        self.trust.set("agent-1", 1.0)
        self.a1 = self.ids.issue("agent-1", "team-a")
        self.stack = None

    def boot(self, offbox=None):
        self.shutdown()
        gov = Governor(example_ruleset(), self.ids, lambda p, i: GOOD, trust=self.trust)
        if offbox is not None:
            gov.offbox_anchor = offbox
        self.gov = gov
        self.stack = GovernedStack(config={"db_path": str(self.db), "signing_key_path": str(self.db) + ".pem",
                                           "log_level": 40}, crypto=self.crypto, haven_governor=gov)
        self.token = self.stack.issue_token("alice", "user")
        return gov

    def shutdown(self):
        if self.stack is not None:
            self.stack.engine.storage.close()
        self.stack = None

    def govern(self, pid):
        return asyncio.run(self.stack.govern(READ, self.token, haven={
            "credential": self.a1, "domain": "logistics", "proposal_id": pid}))

    def rows(self, result=None):
        con = sqlite3.connect(self.db)
        try:
            if result is None:
                return con.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
            return con.execute("SELECT COUNT(*) FROM audit_log WHERE result = ?", (result,)).fetchone()[0]
        finally:
            con.close()

    def snapshot(self, name):
        d = self.tmp / name
        d.mkdir()
        for suf in ("", "-wal", "-shm", ".anchor"):
            if os.path.exists(str(self.db) + suf):
                shutil.copy(str(self.db) + suf, str(d / ("audit.db" + suf)))
        return d

    def restore(self, d):
        for suf in ("", "-wal", "-shm", ".anchor"):
            if os.path.exists(str(self.db) + suf):
                os.remove(str(self.db) + suf)
            if os.path.exists(str(d / ("audit.db" + suf))):
                shutil.copy(str(d / ("audit.db" + suf)), str(self.db) + suf)


@pytest.fixture()
def site(tmp_path, audit_key):
    s = Site(tmp_path, audit_key)
    yield s
    s.shutdown()


def file_sink(tmp):
    return aa.LocalAppendOnlyFileSink(str(tmp / "anchors.jsonl"))


def publisher(site, sink, anchor_key, audit_key):
    return aa.AnchorPublisher(str(site.db), sink, anchor_key, PublicKeyOnlyProvider(audit_key.public_pem),
                              chain_id="c1", clock=Clock())


def cfg(sink, anchor_key, **kw):
    return OffboxAnchorCheck(sink=sink, anchor_verifier=AnchorPublicKey(anchor_key.public_pem),
                             chain_id="c1", **kw)


def halted(gov):
    return gov.healthy is False


# --- no sink -------------------------------------------------------------------

def test_no_sink_is_unanchored_and_runs(site):
    gov = site.boot()
    assert gov.healthy
    assert site.stack.haven.offbox_anchor_status["status"] == "unanchored"


# --- file sink -----------------------------------------------------------------

def test_consistent_anchor_is_anchored(site, anchor_key, audit_key):
    site.boot()
    site.govern("p1")
    sink = file_sink(site.tmp)
    publisher(site, sink, anchor_key, audit_key).publish()
    site.shutdown()
    gov = site.boot(cfg(sink, anchor_key))
    assert gov.healthy, gov.halt_reason
    st = site.stack.haven.offbox_anchor_status
    assert st["status"] == "anchored" and st["reasons"] == []


def test_rows_after_newest_anchor_are_fine(site, anchor_key, audit_key):
    site.boot()
    site.govern("p1")
    sink = file_sink(site.tmp)
    publisher(site, sink, anchor_key, audit_key).publish()
    site.govern("p2")                      # unanchored tail
    site.shutdown()
    gov = site.boot(cfg(sink, anchor_key))
    assert gov.healthy, gov.halt_reason


def test_rolled_back_db_halts(site, anchor_key, audit_key):
    site.boot()
    site.govern("p1")
    old = site.snapshot("old")
    site.govern("p2")
    site.stack.haven.revoke("p2", "incident")
    sink = file_sink(site.tmp)
    publisher(site, sink, anchor_key, audit_key).publish()
    site.shutdown()
    site.restore(old)                      # DB + #35 anchor rolled back together
    gov = site.boot(cfg(sink, anchor_key))
    assert halted(gov)
    assert gov.halt_reason.startswith("anchor:")
    assert "truncated_past_anchor" in gov.halt_reason


def test_forked_db_halts(site, anchor_key, audit_key):
    site.boot()
    site.govern("p1")
    fork = site.snapshot("fork")
    site.govern("p2")
    sink = file_sink(site.tmp)
    publisher(site, sink, anchor_key, audit_key).publish()
    site.shutdown()
    site.restore(fork)
    site.boot()                            # grow a different history from the same prefix
    site.govern("other")
    site.govern("other2")
    site.shutdown()
    gov = site.boot(cfg(sink, anchor_key))
    assert halted(gov)
    assert "anchor_head_mismatch" in gov.halt_reason


def test_bad_anchor_signature_halts(site, anchor_key, audit_key):
    site.boot()
    site.govern("p1")
    sink = file_sink(site.tmp)
    publisher(site, sink, anchor_key, audit_key).publish()
    site.shutdown()
    other = AnchorSigningKey.generate()
    gov = site.boot(cfg(sink, other))
    assert halted(gov)
    assert "anchor_bad_signature" in gov.halt_reason


def test_empty_sink_halts(site, anchor_key):
    gov = site.boot(cfg(file_sink(site.tmp), anchor_key))
    assert halted(gov)
    assert "missing_anchors" in gov.halt_reason


class DownSink(aa.AnchorSink):
    def publish(self, record):
        raise OSError("down")

    def read_all(self):
        raise OSError("down")


def test_unreachable_sink_halts_by_default(site, anchor_key):
    gov = site.boot(cfg(DownSink(), anchor_key))
    assert halted(gov)
    assert "anchor_store_unreachable" in gov.halt_reason


def test_unreachable_sink_continue_is_configurable(site, anchor_key):
    gov = site.boot(cfg(DownSink(), anchor_key, on_unreachable="continue"))
    assert gov.healthy
    st = site.stack.haven.offbox_anchor_status
    assert st["status"] == "anchor_unreachable"
    assert any("anchor_store_unreachable" in r for r in st["reasons"])


def test_unknown_unreachable_policy_halts(site, anchor_key):
    gov = site.boot(cfg(DownSink(), anchor_key, on_unreachable="ignore"))
    assert halted(gov)


def test_bad_config_halts(site):
    gov = site.boot({"sink": "not a config"})
    assert halted(gov)
    assert gov.halt_reason == "anchor:config_invalid"


def test_publisher_config(site, anchor_key, audit_key):
    site.boot()
    site.govern("p1")
    sink = file_sink(site.tmp)
    pub = publisher(site, sink, anchor_key, audit_key)
    pub.publish()
    site.shutdown()
    gov = site.boot(OffboxAnchorCheck(publisher=pub))
    assert gov.healthy, gov.halt_reason
    assert site.stack.haven.offbox_anchor_status["status"] == "anchored"


# --- high-water mark -------------------------------------------------------------

def test_high_water_mark_backwards_halts(site, anchor_key, audit_key):
    site.boot()
    site.govern("p1")
    sink = file_sink(site.tmp)
    pub = publisher(site, sink, anchor_key, audit_key)
    pub.publish()
    old_db = site.snapshot("old")
    shutil.copy(site.tmp / "anchors.jsonl", site.tmp / "old_anchors.jsonl")
    site.govern("p2")
    pub.publish()
    state_path = site.tmp / "vstate" / "state.json"
    site.shutdown()
    gov = site.boot(cfg(sink, anchor_key, state=AnchorStateStore(str(state_path), allow_create=True)))
    assert gov.healthy, gov.halt_reason
    assert site.stack.haven.offbox_anchor_status["state_check"] == "initialised"
    site.shutdown()
    # DB, #35 anchor and anchor store rolled back together: self-consistent and old
    site.restore(old_db)
    shutil.copy(site.tmp / "old_anchors.jsonl", site.tmp / "anchors.jsonl")
    gov = site.boot(cfg(sink, anchor_key))
    assert gov.healthy, "without the high-water mark this rollback is invisible"
    site.shutdown()
    gov = site.boot(cfg(sink, anchor_key, state=AnchorStateStore(str(state_path))))
    assert halted(gov)
    assert "state_rollback" in gov.halt_reason


def test_missing_state_file_halts(site, anchor_key, audit_key):
    site.boot()
    site.govern("p1")
    sink = file_sink(site.tmp)
    publisher(site, sink, anchor_key, audit_key).publish()
    site.shutdown()
    gov = site.boot(cfg(sink, anchor_key, state=AnchorStateStore(str(site.tmp / "none.json"))))
    assert halted(gov)
    assert "state_missing" in gov.halt_reason


# --- Rekor rollback reference (fake Rekor) ---------------------------------------

def rekor_cfg(sink, anchor_key, rekor, **kw):
    rc = aa.RekorCheck(rekor_public_pem=rekor.pub_pem,
                       reference_source=RekorClient("https://rekor.test", opener=rekor))
    return cfg(sink, anchor_key, rekor=rc, **kw)


def test_rekor_reference_ahead_halts(site, anchor_key, audit_key):
    rekor = FakeRekor()
    sink = aa.RekorAnchorSink(RekorClient("https://rekor.test", opener=rekor),
                              str(site.tmp / "receipts"), anchor_key, rekor.pub_pem)
    site.boot()
    site.govern("p1")
    pub = publisher(site, sink, anchor_key, audit_key)
    pub.publish()
    old_db = site.snapshot("old")
    shutil.copytree(site.tmp / "receipts", site.tmp / "old_receipts")
    site.govern("p2")
    pub.publish()
    site.shutdown()
    gov = site.boot(rekor_cfg(sink, anchor_key, rekor))
    assert gov.healthy, gov.halt_reason
    site.shutdown()
    site.restore(old_db)
    shutil.rmtree(site.tmp / "receipts")
    shutil.copytree(site.tmp / "old_receipts", site.tmp / "receipts")
    gov = site.boot(rekor_cfg(sink, anchor_key, rekor))
    assert halted(gov)
    assert "rollback:rekor_reference_ahead" in gov.halt_reason


def test_rekor_down_halts_by_default(site, anchor_key, audit_key):
    rekor = FakeRekor()
    sink = aa.RekorAnchorSink(RekorClient("https://rekor.test", opener=rekor),
                              str(site.tmp / "receipts"), anchor_key, rekor.pub_pem)
    site.boot()
    site.govern("p1")
    publisher(site, sink, anchor_key, audit_key).publish()
    site.shutdown()
    rekor.down = True
    gov = site.boot(rekor_cfg(sink, anchor_key, rekor))
    assert halted(gov)
    assert "reference_unavailable" in gov.halt_reason


# --- direct governor mutations -----------------------------------------------------

def test_direct_revoke_is_logged_through_gate(site):
    gov = site.boot()
    site.govern("p1")
    before = site.rows("haven_lifecycle")
    r = gov.revoke("p1", "incident")
    assert isinstance(r, StepResult)
    assert site.rows("haven_lifecycle") == before + 1


def test_direct_rotate_rules_logs_manifest(site):
    import dataclasses
    gov = site.boot()
    base = example_ruleset()
    tight = type(base)("tight", tuple(dataclasses.replace(d, max_risk=0.01) for d in base.domains),
                       trace=base.trace)
    before = site.rows("haven_rules")
    r = gov.rotate_rules(tight)
    assert r.ok, r
    assert site.rows("haven_rules") == before + 1


def test_direct_evaluate_halts(site):
    from haven_core import Proposal
    gov = site.boot()
    v = gov.evaluate(site.a1, Proposal("px", "logistics", "read_file", {"action": "read_file"}))
    assert v.decision == "BLOCK"
    assert gov.halt_reason == "direct_governor_mutation:evaluate"
    assert gov.state("px") is None


def test_direct_replay_halts(site):
    gov = site.boot()
    assert gov.replay_chain([]) is False
    assert gov.halt_reason == "direct_governor_mutation:replay_chain"


def test_startup_replay_is_not_treated_as_direct(site):
    gov = site.boot()
    site.govern("p1")
    site.shutdown()
    gov = site.boot()
    assert gov.healthy, gov.halt_reason


def test_verifier_exception_halts(site, anchor_key, audit_key, monkeypatch):
    site.boot()
    site.govern("p1")
    sink = file_sink(site.tmp)
    publisher(site, sink, anchor_key, audit_key).publish()
    site.shutdown()

    def boom(*a, **k):
        raise RuntimeError("injected")
    monkeypatch.setattr(aa, "verify_with_sink", boom)
    gov = site.boot(cfg(sink, anchor_key))
    assert halted(gov)
    assert gov.halt_reason == "anchor:check_error:RuntimeError"


def test_invalid_result_without_reasons_halts(site, anchor_key, audit_key, monkeypatch):
    site.boot()
    site.govern("p1")
    sink = file_sink(site.tmp)
    publisher(site, sink, anchor_key, audit_key).publish()
    site.shutdown()
    monkeypatch.setattr(aa, "verify_with_sink", lambda *a, **k: {"valid": False, "reasons": []})
    gov = site.boot(cfg(sink, anchor_key))
    assert halted(gov)
    assert gov.halt_reason == "anchor:anchor_result_invalid"


def test_direct_replay_rule_manifests_halts(site):
    gov = site.boot()
    assert gov.replay_rule_manifests([]) is None
    assert gov.halt_reason == "direct_governor_mutation:replay_rule_manifests"

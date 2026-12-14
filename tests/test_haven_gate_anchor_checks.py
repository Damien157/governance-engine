"""The Haven gate checks the anchor, not just configures it, and anchors every revoke.

* start-up: the log head is checked against the latest off-box anchor; a log
  (and lifecycle store) rolled back past a revocation halts the gate, and the
  revoked proposal does not come back APPROVED;
* before an approval or an execution start, the log head is checked again;
* every revoke is followed by an anchor of the new head; if that anchor cannot
  be written and verified the governor halts and the call returns ok=False;
* the deliberate opt-out (gov.allow_unanchored_haven is True) is written into
  the signed Haven rows as unanchored_opt_in.
"""
from __future__ import annotations

import asyncio
import json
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

from certified_governance_unified import CryptoEngine  # noqa: E402
from haven_core import (  # noqa: E402
    HUMAN,
    Assessment,
    Governor,
    IdentityAuthority,
    SqliteLifecycleStore,
    StepResult,
    TrustStore,
)
from haven_core.example_rules import example_ruleset  # noqa: E402

from governed_stack import GovernedStack  # noqa: E402
from governed_stack.haven_anchor import OffboxAnchorCheck  # noqa: E402
from governed_stack.haven_gate import HavenGate  # noqa: E402
from tests.haven_gate_anchor_support import attach_test_anchor as attach_anchor  # noqa: E402

GOOD = Assessment(risk=0.01, legality=1.0, safety=1.0, confidence=1.0)
READ = {"action": "read_file", "payload": {"path": "notes.txt"}}
SKEY = b"s" * 32
SUFFIXES = ("", "-wal", "-shm")


@pytest.fixture(scope="module")
def crypto():
    return CryptoEngine(private_key_path=None)


class Site:
    """One audit DB, one durable lifecycle store, one anchor sink. Each boot() is a restart."""

    def __init__(self, tmp: Path, crypto):
        self.tmp, self.crypto = tmp, crypto
        self.db = str(tmp / "audit.db")
        self.store_path = str(tmp / "lifecycle.db")
        self.ids = IdentityAuthority(b"k" * 32)
        self.trust = TrustStore()
        self.trust.set("agent-1", 1.0)
        self.a1 = self.ids.issue("agent-1", "team-a")
        self.human = self.ids.issue("alice", "alice", HUMAN)
        self.stack = self.store = self.gov = None

    def boot(self, *, anchor="publisher", opt_out=None):
        self.shutdown()
        self.store = SqliteLifecycleStore(self.store_path, SKEY)
        gov = Governor(example_ruleset(), self.ids, lambda p, i: GOOD, trust=self.trust, store=self.store)
        if anchor in ("publisher", "verify_only"):
            attach_anchor(gov, self.db, self.crypto, self.tmp)
            if anchor == "verify_only":
                cfg = gov.offbox_anchor
                gov.offbox_anchor = OffboxAnchorCheck(sink=cfg.publisher.sink, anchor_verifier=cfg.anchor_verifier,
                                                      chain_id="c1")
        if opt_out is not None:
            gov.allow_unanchored_haven = opt_out
        self.gov = gov
        self.stack = GovernedStack(config={"db_path": self.db, "signing_key_path": self.db + ".pem",
                                           "log_level": 40}, crypto=self.crypto, haven_governor=gov)
        self.token = self.stack.issue_token("alice", "user")
        return gov

    def shutdown(self):
        if self.stack is not None:
            self.stack.engine.storage.close()
        if self.store is not None:
            self.store.close()
        self.stack = self.store = None

    def govern(self, pid):
        return asyncio.run(self.stack.govern(READ, self.token, haven={
            "credential": self.a1, "domain": "logistics", "proposal_id": pid}))

    def anchors(self):
        return self.gov.offbox_anchor.publisher.sink.read_all()

    def rows(self):
        con = sqlite3.connect(self.db)
        try:
            return con.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
        finally:
            con.close()

    def metas(self, result):
        con = sqlite3.connect(self.db)
        try:
            return [json.loads(m) for (m,) in con.execute(
                "SELECT metadata FROM audit_log WHERE result = ? ORDER BY rowid", (result,))]
        finally:
            con.close()

    def snapshot(self, name):
        d = self.tmp / name
        d.mkdir()
        for base in (self.db, self.store_path):
            for suf in SUFFIXES + ((".anchor",) if base == self.db else ()):
                if os.path.exists(base + suf):
                    shutil.copy(base + suf, d / (os.path.basename(base) + suf))
        return d

    def restore(self, d):
        for base in (self.db, self.store_path):
            for suf in SUFFIXES + ((".anchor",) if base == self.db else ()):
                if os.path.exists(base + suf):
                    os.remove(base + suf)
                src = d / (os.path.basename(base) + suf)
                if src.exists():
                    shutil.copy(src, base + suf)

    def drop_last_audit_row(self):
        """Truncate the live log by one row (an attacker with the DB file)."""
        con = sqlite3.connect(self.db)
        try:
            con.execute("DELETE FROM audit_log WHERE rowid = (SELECT MAX(rowid) FROM audit_log)")
            con.commit()
        finally:
            con.close()


@pytest.fixture
def site(tmp_path, crypto):
    s = Site(tmp_path, crypto)
    yield s
    s.shutdown()


def halted(gov):
    return gov.healthy is False


# --- the head is checked against the anchor at start-up -----------------------

def test_log_rolled_back_before_a_revocation_halts_and_the_revoked_id_does_not_return(site):
    gov = site.boot()
    assert site.govern("p1")["decision"] == "ALLOW"
    assert site.govern("p2")["decision"] == "ALLOW"
    pre = site.snapshot("pre")                     # audit DB + lifecycle store, p2 APPROVED
    assert gov.state("p2") == "APPROVED"
    assert site.stack.haven.revoke("p2", "incident")["ok"] is True
    site.govern("p3")
    site.shutdown()
    site.restore(pre)                              # log and store rolled back to before the revoke
    gov = site.boot()
    assert halted(gov)
    assert gov.halt_reason.startswith("anchor:"), gov.halt_reason
    assert gov.state("p2") != "APPROVED"           # without the check it comes back APPROVED
    assert site.govern("p2")["decision"] == "BLOCK"


# --- every revoke is anchored -------------------------------------------------

def test_revoke_is_anchored_so_a_rollback_to_just_before_it_halts(site):
    gov = site.boot()
    site.govern("p1")
    site.govern("p2")
    site.gov.offbox_anchor.publisher.publish()     # the previous anchor
    before = len(site.anchors())
    pre = site.snapshot("pre")                     # exactly the previously anchored state
    r = site.stack.haven.revoke("p2", "incident")
    assert r["ok"] is True and r["state"] == "REVOKED"
    anchors = site.anchors()
    assert len(anchors) == before + 1              # the revoke produced an anchor...
    assert anchors[-1]["row_count"] == site.rows() # ...that covers the revoke row
    site.shutdown()
    site.restore(pre)
    gov = site.boot()
    assert halted(gov)
    assert gov.halt_reason.startswith("anchor:"), gov.halt_reason
    assert gov.state("p2") != "APPROVED"


def test_direct_and_unbound_revokes_are_anchored_too(site):
    gov = site.boot()
    for pid in ("p1", "p2"):
        site.govern(pid)
    n = len(site.anchors())
    assert gov.revoke("p1", "direct").ok is True
    assert len(site.anchors()) == n + 1
    assert Governor.revoke(gov, "p2", "unbound").ok is True
    assert len(site.anchors()) == n + 2
    assert site.anchors()[-1]["row_count"] == site.rows()


def test_failed_anchor_write_fails_the_revoke_closed_and_halts(site):
    gov = site.boot()
    site.govern("p1")

    def broken(record):
        raise OSError("sink down")

    site.gov.offbox_anchor.publisher.sink.publish = broken
    r = site.stack.haven.revoke("p1", "incident")
    assert r["ok"] is False
    assert r["reason"].startswith("anchor:revoke_unanchored"), r
    assert halted(gov) and gov.halt_reason.startswith("anchor:revoke_unanchored")
    assert gov.state("p1") == "REVOKED"            # a revoke only tightens; it stays revoked
    assert site.govern("p2")["decision"] == "BLOCK"


def test_failed_anchor_write_on_a_direct_revoke_returns_not_ok(site):
    gov = site.boot()
    site.govern("p1")
    site.gov.offbox_anchor.publisher.sink.publish = lambda record: (_ for _ in ()).throw(OSError("down"))
    r = gov.revoke("p1", "incident")
    assert isinstance(r, StepResult) and r.ok is False
    assert halted(gov)


def test_verify_only_anchor_cannot_anchor_a_revoke_so_it_halts(site):
    gov = site.boot(anchor="verify_only")
    assert gov.healthy, gov.halt_reason
    site.govern("p1")
    r = site.stack.haven.revoke("p1", "incident")
    assert r["ok"] is False and r["reason"] == "anchor:revoke_unanchorable"
    assert halted(gov)


def test_a_revoke_that_changes_nothing_is_not_anchored_and_does_not_halt(site):
    gov = site.boot()
    site.govern("p1")
    n = len(site.anchors())
    r = site.stack.haven.revoke("no-such-proposal", "x")
    assert r["ok"] is False
    assert gov.healthy and len(site.anchors()) == n


# --- the head is checked again before an approval / execution start ------------

def test_approval_checks_the_log_head_against_the_anchor(site):
    gov = site.boot()
    site.trust.set("agent-1", 0.1)                 # low trust: REVIEW, a human must approve
    env = site.govern("pr")
    assert env["haven"]["lifecycle_state"] == "PROPOSED"
    site.gov.offbox_anchor.publisher.publish()
    site.drop_last_audit_row()                     # the live log is cut back behind the anchor
    r = site.stack.haven.approve("pr", site.human)
    assert r["ok"] is False and r["reason"].startswith("anchor:"), r
    assert halted(gov)
    assert gov.state("pr") == "PROPOSED"           # not approved


def test_approval_goes_through_when_the_log_matches_the_anchor(site):
    gov = site.boot()
    site.trust.set("agent-1", 0.1)
    site.govern("pr")
    site.gov.offbox_anchor.publisher.publish()
    r = site.stack.haven.approve("pr", site.human)
    assert r["ok"] is True, r
    assert gov.healthy and gov.state("pr") == "APPROVED"


def test_execution_start_checks_the_log_head_against_the_anchor(site):
    gov = site.boot()
    assert site.govern("p1")["decision"] == "ALLOW"
    site.gov.offbox_anchor.publisher.publish()
    site.drop_last_audit_row()
    r = site.stack.haven.begin_execution("p1", site.a1, HavenGate.content_for(READ))
    assert r["ok"] is False and r["reason"].startswith("anchor:"), r
    assert halted(gov)
    assert gov.state("p1") == "APPROVED"           # never moved to EXECUTING


# --- the opt-out is visible in the signed rows ---------------------------------

def test_opt_out_is_written_into_every_signed_haven_row(site):
    gov = site.boot(anchor=None, opt_out=True)
    assert gov.healthy, gov.halt_reason
    site.govern("p1")
    assert site.stack.haven.revoke("p1", "incident")["ok"] is True   # no anchor needed under the opt-out
    assert gov.healthy
    for result in ("haven_gate", "haven_lifecycle", "haven_rules"):
        metas = site.metas(result)
        assert metas, result
        assert all(m.get("unanchored_opt_in") is True for m in metas), (result, metas)
        assert all(m.get("unanchored_opt_in") is True for m in metas)
    assert site.metas("haven_gate")[0]["anchor_status"] == "unanchored_opt_in"


def test_anchored_deployment_rows_do_not_carry_the_opt_out(site):
    site.boot()
    site.govern("p1")
    site.stack.haven.revoke("p1", "incident")
    for result in ("haven_gate", "haven_lifecycle", "haven_rules"):
        assert all("unanchored_opt_in" not in m for m in site.metas(result)), result
    assert site.metas("haven_gate")[0]["anchor_status"] == "anchored"



# --- an unanchored revoke does not survive a restart ----------------------------

def _revoke_with_failed_publish(site, pid):
    """Revoke pid while the anchor sink is down: the row is logged, the anchor is not."""
    def broken(record):
        raise OSError("sink down")

    sink = site.gov.offbox_anchor.publisher.sink
    real = sink.publish
    sink.publish = broken
    r = site.stack.haven.revoke(pid, "incident")
    sink.publish = real
    return r


def test_unanchored_revoke_is_anchored_at_the_next_start_and_a_rollback_then_halts(site):
    """The full scenario: failed publish, restart with a working sink, then a
    rollback of the audit DB and lifecycle store to before the revoke."""
    gov = site.boot()
    site.govern("p1")
    site.govern("p2")
    pre = site.snapshot("pre")                      # p2 APPROVED, before the revoke
    assert gov.state("p2") == "APPROVED"
    r = _revoke_with_failed_publish(site, "p2")
    assert r["ok"] is False and r["revoked_unanchored"] is True
    assert halted(gov)
    revoke_row = site.rows()
    assert site.anchors()[-1]["row_count"] < revoke_row     # nothing anchors the revoke

    site.shutdown()
    gov = site.boot()                               # restart, sink working again
    assert gov.healthy, gov.halt_reason
    assert gov.state("p2") == "REVOKED"
    assert site.anchors()[-1]["row_count"] >= revoke_row    # re-anchored at attach
    assert site.stack.haven.offbox_anchor_status["status"] == "anchored"

    site.shutdown()
    site.restore(pre)                               # the attacker's rollback
    gov = site.boot()
    assert halted(gov)
    assert gov.halt_reason.startswith("anchor:"), gov.halt_reason
    assert gov.state("p2") != "APPROVED"            # without the fix it is APPROVED again
    assert site.govern("p2")["decision"] == "BLOCK"


def test_revoke_that_cannot_be_anchored_at_start_halts_unanchored_revoke(site):
    gov = site.boot()
    site.govern("p1")
    _revoke_with_failed_publish(site, "p1")
    site.shutdown()
    gov = site.boot(anchor="verify_only")           # no publisher: cannot anchor now
    assert halted(gov)
    assert gov.halt_reason == "anchor:unanchored_revoke", gov.halt_reason
    assert gov.state("p1") == "REVOKED"
    assert site.stack.haven.offbox_anchor_status["cause"] == "anchor:revoke_unanchorable"


def test_start_with_every_revoke_already_anchored_publishes_nothing(site):
    gov = site.boot()
    site.govern("p1")
    assert site.stack.haven.revoke("p1", "incident")["ok"] is True
    n = len(site.anchors())
    site.shutdown()
    gov = site.boot()
    assert gov.healthy, gov.halt_reason
    assert len(site.anchors()) == n


def test_failed_revoke_attempts_do_not_trigger_a_start_up_anchor(site):
    gov = site.boot()
    assert site.stack.haven.revoke("never-seen", "x")["ok"] is False   # not ok: nothing to anchor
    n = len(site.anchors())
    site.shutdown()
    gov = site.boot()
    assert gov.healthy, gov.halt_reason
    assert len(site.anchors()) == n


# --- the two revoke failure branches ---------------------------------------------

def test_anchor_that_does_not_cover_the_revoke_row_fails_the_revoke(site):
    """The sink accepts the write but stores nothing: verification passes
    against the older anchor, so only the row_count coverage check catches it."""
    gov = site.boot()
    site.govern("p1")
    site.gov.offbox_anchor.publisher.sink.publish = lambda record: "dropped"
    r = site.stack.haven.revoke("p1", "incident")
    assert r["ok"] is False and r["revoked_unanchored"] is True
    assert r["reason"] == "anchor:revoke_unanchored:head_not_covered", r
    assert halted(gov) and gov.halt_reason == "anchor:revoke_unanchored:head_not_covered"


def test_revoke_row_that_cannot_be_logged_halts_revoke_unlogged(site):
    gov = site.boot()
    site.govern("p1")
    storage = site.stack.engine.storage
    real = storage.log_decision

    def flaky(*a, **k):
        if k.get("result") == "haven_lifecycle":
            raise sqlite3.OperationalError("locked")
        return real(*a, **k)

    storage.log_decision = flaky
    r = site.stack.haven.revoke("p1", "incident")
    storage.log_decision = real
    assert r["ok"] is False and r["reason"] == "anchor:revoke_unlogged", r
    assert r["revoked_unanchored"] is True and r["audit_error"] == "OperationalError"
    assert halted(gov) and gov.halt_reason == "anchor:revoke_unlogged"
    assert gov.state("p1") == "REVOKED"


# --- a quiet revoke of an approved proposal halts the gate -------------------------

def _fail_log_for(site, result):
    storage = site.stack.engine.storage
    real = storage.log_decision

    def flaky(*a, **k):
        if k.get("result") == result:
            raise sqlite3.OperationalError("locked")
        return real(*a, **k)

    storage.log_decision = flaky
    return lambda: setattr(storage, "log_decision", real)


def test_failed_audit_write_on_approve_revokes_and_halts(site):
    site.trust.set("agent-1", 0.1)                  # REVIEW: waits for a human
    gov = site.boot()
    site.govern("p1")
    assert gov.state("p1") == "PROPOSED"
    restore = _fail_log_for(site, "haven_lifecycle")
    r = site.stack.haven.approve("p1", site.human)
    restore()
    assert (r["ok"], r["reason"]) == (False, "haven_audit_write_failed")
    assert gov.state("p1") == "REVOKED"
    assert halted(gov) and gov.halt_reason == "haven_audit_write_failed:approve"
    assert site.govern("p2")["decision"] == "BLOCK"


def test_failed_audit_write_on_begin_execution_revokes_and_halts(site):
    gov = site.boot()
    site.govern("p1")
    assert gov.state("p1") == "APPROVED"
    restore = _fail_log_for(site, "haven_lifecycle")
    r = site.stack.haven.begin_execution("p1", site.a1, READ)
    restore()
    assert (r["ok"], r["reason"]) == (False, "haven_audit_write_failed")
    assert gov.state("p1") == "REVOKED"
    assert halted(gov) and gov.halt_reason == "haven_audit_write_failed:begin_execution"


def test_failed_verdict_row_for_an_approved_proposal_revokes_and_halts(site):
    gov = site.boot()
    restore = _fail_log_for(site, "haven_gate")
    env = site.govern("p1")
    restore()
    assert env["decision"] == "BLOCK" and "haven_audit_write_failed" in env["reasons"]
    assert gov.state("p1") == "REVOKED"
    assert halted(gov) and gov.halt_reason == "haven_audit_write_failed"


def test_failed_verdict_row_for_a_proposal_that_was_never_approved_does_not_halt(site):
    site.trust.set("agent-1", 0.1)                  # REVIEW: PROPOSED, never approved
    gov = site.boot()
    restore = _fail_log_for(site, "haven_gate")
    env = site.govern("p1")
    restore()
    assert env["decision"] == "BLOCK"
    assert gov.state("p1") == "REVOKED"
    assert gov.healthy, gov.halt_reason

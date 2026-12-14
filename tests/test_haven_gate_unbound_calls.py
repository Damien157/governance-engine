"""Unbound calls such as ``Governor.revoke(gov, ...)`` on an attached governor go
through the gate, like ``gov.revoke(...)``. Before the fix they reached the
governor directly and were not logged."""
from __future__ import annotations

import asyncio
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
from haven_core import Assessment, Governor, IdentityAuthority, Proposal, StepResult, TrustStore  # noqa: E402
from haven_core.example_rules import example_ruleset  # noqa: E402

from governed_stack import GovernedStack  # noqa: E402
from tests.haven_gate_anchor_support import attach_test_anchor as attach_anchor  # noqa: E402

GOOD = Assessment(risk=0.01, legality=1.0, safety=1.0, confidence=1.0)
READ = {"action": "read_file", "payload": {"path": "notes.txt"}}


class Site:
    def __init__(self, tmp):
        self.tmp = tmp
        self.db = str(tmp / "audit.db")
        self.crypto = CryptoEngine(private_key_path=None)
        self.ids = IdentityAuthority(b"k" * 32)
        self.trust = TrustStore()
        self.trust.set("agent-1", 1.0)
        self.a1 = self.ids.issue("agent-1", "team-a")
        self.stack = None

    def boot(self):
        self.shutdown()
        gov = Governor(example_ruleset(), self.ids, lambda p, i: GOOD, trust=self.trust)
        attach_anchor(gov, self.db, self.crypto, self.tmp)
        self.gov = gov
        self.stack = GovernedStack(config={"db_path": self.db, "signing_key_path": self.db + ".pem",
                                           "log_level": 40}, crypto=self.crypto, haven_governor=gov)
        self.token = self.stack.issue_token("alice", "user")
        assert gov.healthy, gov.halt_reason
        return gov

    def shutdown(self):
        if self.stack is not None:
            self.stack.engine.storage.close()
        self.stack = None

    def govern(self, pid):
        return asyncio.run(self.stack.govern(READ, self.token, haven={
            "credential": self.a1, "domain": "logistics", "proposal_id": pid}))

    def rows(self, result):
        con = sqlite3.connect(self.db)
        try:
            return con.execute("SELECT COUNT(*) FROM audit_log WHERE result = ?", (result,)).fetchone()[0]
        finally:
            con.close()

    def lifecycle_ops(self):
        import json
        con = sqlite3.connect(self.db)
        try:
            return [json.loads(m).get("haven_lifecycle") for (m,) in con.execute(
                "SELECT metadata FROM audit_log WHERE result = 'haven_lifecycle' ORDER BY rowid")]
        finally:
            con.close()


@pytest.fixture()
def site(tmp_path):
    s = Site(tmp_path)
    yield s
    s.shutdown()


def test_unbound_revoke_is_logged_through_gate(site):
    gov = site.boot()
    assert site.govern("p1")["decision"] == "ALLOW"
    before = site.rows("haven_lifecycle")
    r = Governor.revoke(gov, "p1", "incident")
    assert isinstance(r, StepResult) and r.ok and r.state == "REVOKED"
    assert site.rows("haven_lifecycle") == before + 1
    assert site.lifecycle_ops()[-1] == "revoke"
    assert gov.state("p1") == "REVOKED"


def test_unbound_lifecycle_steps_are_logged_through_gate(site):
    gov = site.boot()
    for pid in ("p1", "p2", "p3"):
        assert site.govern(pid)["decision"] == "ALLOW"
    before = site.rows("haven_lifecycle")
    assert Governor.begin_execution(gov, "p1", site.a1, site.stack.haven.content_for(READ)).ok
    assert Governor.complete(gov, "p1", site.a1).ok
    assert site.rows("haven_lifecycle") == before + 2
    assert site.lifecycle_ops()[-2:] == ["begin_execution", "complete"]


def test_unbound_evaluate_and_replay_halt(site):
    gov = site.boot()
    v = Governor.evaluate(gov, site.a1, Proposal("px", "logistics", "read_file", {"action": "read_file"}))
    assert v.decision == "BLOCK"
    assert gov.halt_reason == "direct_governor_mutation:evaluate"
    gov2 = site.boot()
    assert Governor.replay_chain(gov2, []) is False
    assert gov2.halt_reason == "direct_governor_mutation:replay_chain"


def test_unbound_revoke_after_instance_guard_removed_halts(site):
    gov = site.boot()
    assert site.govern("p1")["decision"] == "ALLOW"
    del gov.__dict__["revoke"]
    before = site.rows("haven_lifecycle")
    r = Governor.revoke(gov, "p1", "incident")
    assert isinstance(r, StepResult) and not r.ok
    assert gov.halt_reason == "direct_governor_mutation_unbound:revoke"
    assert gov.state("p1") != "REVOKED"
    assert site.rows("haven_lifecycle") == before


def test_standalone_governor_unbound_calls_unchanged():
    ids = IdentityAuthority(b"k" * 32)
    trust = TrustStore()
    trust.set("agent-1", 1.0)
    gov = Governor(example_ruleset(), ids, lambda p, i: GOOD, trust=trust)
    a1 = ids.issue("agent-1", "team-a")
    v = Governor.evaluate(gov, a1, Proposal("s1", "logistics", "read_file", {"action": "read_file"}))
    assert v.decision == "ALLOW"
    r = Governor.revoke(gov, "s1", "incident")
    assert r.ok and gov.state("s1") == "REVOKED"
    assert gov.healthy


def test_restart_after_earlier_attach_still_replays(site):
    """A second attach in the same process finds the class guards already installed."""
    site.boot()
    assert site.govern("p1")["decision"] == "ALLOW"
    site.stack.haven.revoke("p1", "incident")
    gov = site.boot()
    assert gov.healthy, gov.halt_reason
    assert gov.state("p1") == "REVOKED"

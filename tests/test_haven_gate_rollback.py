"""Review fix (finding 3): the Haven gate replays the verified signed chain at start-up.

A lifecycle store rolled back to an older, validly signed copy (or lost
entirely) must not bring back revoked ids or free used ids, and a durable
store that is behind the chain must halt the governor."""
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
    HUMAN, Assessment, Governor, IdentityAuthority, MemoryLifecycleStore, SqliteLifecycleStore,
    TrustStore,
)
from haven_core.example_rules import example_ruleset  # noqa: E402

from governed_stack import GovernedStack  # noqa: E402
from governed_stack.haven_gate import HavenGate  # noqa: E402
from tests.haven_gate_anchor_support import attach_test_anchor as attach_anchor  # noqa: E402

GOOD = Assessment(risk=0.01, legality=1.0, safety=1.0, confidence=1.0)
READ = {"action": "read_file", "payload": {"path": "notes.txt"}}
SKEY = b"s" * 32


@pytest.fixture(scope="module")
def crypto():
    return CryptoEngine(private_key_path=None)


class Site:
    """One audit DB + one identity authority; each boot() is a process restart."""

    def __init__(self, tmp: Path, crypto, durable: bool):
        self.tmp, self.crypto, self.durable = tmp, crypto, durable
        self.db = str(tmp / "audit.db")
        self.store_path = str(tmp / "lifecycle.db")
        self.ids = IdentityAuthority(b"k" * 32)
        self.trust = TrustStore()
        self.a1 = self.ids.issue("agent-1", "team-a")
        self.human = self.ids.issue("alice", "alice", HUMAN)
        self.stack = self.store = None

    def boot(self):
        self.shutdown()
        self.store = SqliteLifecycleStore(self.store_path, SKEY) if self.durable else MemoryLifecycleStore()
        gov = Governor(example_ruleset(), self.ids, lambda p, i: GOOD, trust=self.trust, store=self.store)
        attach_anchor(gov, self.db, self.crypto, self.tmp)
        self.stack = GovernedStack(config={"db_path": self.db, "signing_key_path": self.db + ".pem",
                                           "log_level": 40}, crypto=self.crypto, haven_governor=gov)
        self.token = self.stack.issue_token("alice", "user")
        return gov

    def shutdown(self):
        if self.stack is not None:
            self.stack.engine.storage.close()
        if self.store is not None and hasattr(self.store, "close"):
            self.store.close()
        self.stack = self.store = None

    def govern(self, pid):
        return asyncio.run(self.stack.govern(READ, self.token, haven={
            "credential": self.a1, "domain": "logistics", "proposal_id": pid}))

    def run_once_executed(self, pid):
        self.trust.set("agent-1", 1.0)
        assert self.govern(pid)["decision"] == "ALLOW"
        content = HavenGate.content_for(READ)
        assert self.stack.haven.begin_execution(pid, self.a1, content)["ok"]
        assert self.stack.haven.complete(pid, self.a1)["ok"]

    def pending(self, pid):
        self.trust.set("agent-1", 0.1)
        assert self.govern(pid)["haven"]["lifecycle_state"] == "PROPOSED"


@pytest.fixture
def site(tmp_path, crypto, request):
    s = Site(tmp_path, crypto, durable=getattr(request, "param", True))
    yield s
    s.shutdown()


def test_rows_carry_store_id_and_generation(site):
    gov = site.boot()
    site.pending("p1")
    con = sqlite3.connect(site.db)
    [meta] = [json.loads(m) for (m,) in con.execute(
        "SELECT metadata FROM audit_log WHERE result = 'haven_gate'")]
    con.close()
    assert meta["store_id"] == gov.store_id and len(meta["store_id"]) == 32
    assert meta["store_generation"] == gov.store_generation >= 1


def test_whole_store_rollback_is_caught(site):
    site.boot()
    site.pending("rb1")
    site.shutdown()                                         # clean close
    shutil.copy(site.store_path, site.tmp / "old.db")       # valid, signed, older copy
    site.boot()
    assert site.stack.haven.revoke("rb1", "incident")["ok"]
    site.run_once_executed("used")
    site.shutdown()
    shutil.copy(site.tmp / "old.db", site.store_path)       # roll the store back
    gov = site.boot()
    assert gov.state("rb1") == "REVOKED"
    assert gov.state("used") == "REVOKED"
    assert not site.stack.haven.approve("rb1", site.human)["ok"]
    assert not site.stack.haven.begin_execution("rb1", site.a1, HavenGate.content_for(READ))["ok"]
    site.trust.set("agent-1", 1.0)
    assert site.govern("used")["decision"] == "BLOCK"
    assert not gov.healthy and gov.halt_reason == "store_rolled_back"
    assert site.govern("fresh")["decision"] == "BLOCK"       # halted: nothing new either


@pytest.mark.parametrize("site", [False], indirect=True)
def test_memory_store_restart_keeps_revoked_and_used_ids(site):
    """No durable store at all: the chain alone keeps revoked and used ids dead."""
    site.boot()
    site.pending("rb1")
    assert site.stack.haven.revoke("rb1", "incident")["ok"]
    site.run_once_executed("used")
    gov = site.boot()                                        # restart: memory store is empty
    assert gov.healthy
    site.trust.set("agent-1", 1.0)
    e = site.govern("used")
    assert e["decision"] == "BLOCK" and "lifecycle.revoked" in e["haven"]["reasons"]
    e = site.govern("rb1")
    assert e["decision"] == "BLOCK" and "lifecycle.revoked" in e["haven"]["reasons"]
    assert site.govern("fresh")["decision"] == "ALLOW"


def test_deleted_store_halts(site):
    site.boot()
    site.run_once_executed("used")
    site.shutdown()
    for ext in ("", "-wal", "-shm"):
        if os.path.exists(site.store_path + ext):
            os.remove(site.store_path + ext)
    gov = site.boot()
    assert gov.halt_reason == "store_replaced"
    assert gov.state("used") == "REVOKED"
    assert site.govern("fresh")["decision"] == "BLOCK"


def test_tampered_audit_chain_halts(site):
    site.boot()
    site.pending("p1")
    site.shutdown()
    con = sqlite3.connect(site.db)
    con.execute("UPDATE audit_log SET metadata = replace(metadata, 'PROPOSED', 'APPROVED') "
                "WHERE result = 'haven_gate'")
    con.commit()
    con.close()
    gov = site.boot()
    assert gov.halt_reason == "audit_chain_invalid"
    site.trust.set("agent-1", 1.0)
    assert site.govern("fresh")["decision"] == "BLOCK"


def test_clean_restart_keeps_pending_reviews(site):
    site.boot()
    site.pending("p1")
    gov = site.boot()
    assert gov.healthy and gov.state("p1") == "PROPOSED"
    assert site.stack.haven.approve("p1", site.human)["ok"]


class _FakeStorage:
    def __init__(self, vc=None, rows=(), raise_on=None):
        self.vc, self.rows, self.raise_on = vc, rows, raise_on

    def verify_chain(self):
        if self.raise_on == "verify":
            raise RuntimeError("io")
        return self.vc

    @property
    def conn(self):
        storage = self

        class C:
            def execute(self, *a):
                if storage.raise_on == "read":
                    raise sqlite3.OperationalError("io")

                class R:
                    def fetchall(self):
                        return [("haven_gate", m) for m in storage.rows]
                return R()
        return C()


class _FakeStack:
    def __init__(self, storage):
        self.engine = type("E", (), {"storage": storage})()


@pytest.mark.parametrize("storage,why", [
    (_FakeStorage(raise_on="verify"), "chain_replay_error"),
    (_FakeStorage(vc={"valid": True, "broken_entries": []}, raise_on="read"), "chain_replay_error"),
    (_FakeStorage(vc={"valid": True, "broken_entries": []}, rows=["{not json"]), "chain_replay_error"),
    (_FakeStorage(vc={"valid": True, "broken_entries": ["x"]}), "audit_chain_invalid"),
    (_FakeStorage(vc=None), "audit_chain_invalid"),
])
def test_replay_errors_halt_the_governor(storage, why):
    ids = IdentityAuthority(b"k" * 32)
    gov = Governor(example_ruleset(), ids, lambda p, i: GOOD)
    HavenGate(gov, _FakeStack(storage))
    assert not gov.healthy and gov.halt_reason == why

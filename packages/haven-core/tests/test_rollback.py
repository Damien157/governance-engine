"""Review fix (finding 3): store rollback.

The store alone binds its rows to a signed head (digest + generation), so a
single row swapped for an older signed copy, or a deleted row, stops start-up.
A whole-file rollback cannot be seen from inside the file; Governor.replay_chain
re-applies what the (verified, external) audit chain says."""
import shutil
import sqlite3

import pytest
from conftest import GOOD, KEY, Clock

from haven_core import (
    ALLOW, BLOCK, REVIEW, Governor, IdentityAuthority, MemoryLifecycleStore, Proposal,
    SqliteLifecycleStore, StoreError, TrustStore, HUMAN,
)
from haven_core.example_rules import example_ruleset

SKEY = b"s" * 32


def P(pid, content=None):
    return Proposal(pid, "logistics", "ship_parcel", content or {"to": "w1"})


class Box:
    def __init__(self, path):
        self.path = str(path)
        self.ids = IdentityAuthority(KEY)
        self.trust = TrustStore()
        self.trust.set("agent-1", 1.0)
        self.a1 = self.ids.issue("agent-1", "team-a")
        self.human = self.ids.issue("alice", "alice", HUMAN)
        self.store = None
        self.restart()

    def restart(self):
        if self.store is not None:
            self.store.close()
        self.store = SqliteLifecycleStore(self.path, SKEY)
        self.gov = Governor(example_ruleset(), self.ids, lambda p, i: GOOD, trust=self.trust,
                            clock=Clock(), store=self.store)
        return self.gov

    def snapshot(self, to):
        self.store.close()
        self.store = None
        shutil.copy(self.path, to)
        self.restart()

    def restore(self, frm):
        self.store.close()
        self.store = None
        shutil.copy(frm, self.path)
        return self.restart()

    def chain_row(self, pid, **kw):
        """What the Haven gate logs after a step (see haven_gate.py)."""
        return {"proposal_id": pid, "lifecycle_state": self.gov.state(pid),
                "store_id": self.gov.store_id, "store_generation": self.gov.store_generation, **kw}


@pytest.fixture
def box(tmp_path):
    b = Box(tmp_path / "lifecycle.db")
    yield b
    if b.store is not None:
        b.store.close()


def _rows(path):
    con = sqlite3.connect(path)
    try:
        return {pid: (data, mac) for pid, data, mac in con.execute("SELECT * FROM haven_lifecycle")}
    finally:
        con.close()


def test_single_row_swapped_for_an_older_signed_copy_refuses_to_start(box, tmp_path):
    box.trust.set("agent-1", 0.1)
    box.gov.evaluate(box.a1, P("p1"))                 # PROPOSED
    box.store.close()
    old = _rows(box.path)["p1"]
    box.restart()
    box.gov.revoke("p1", "incident")                  # REVOKED
    box.store.close()
    con = sqlite3.connect(box.path)
    con.execute("UPDATE haven_lifecycle SET data = ?, mac = ? WHERE proposal_id = 'p1'", old)
    con.commit()
    con.close()
    box.store = None
    with pytest.raises(StoreError):
        box.restart()


def test_deleted_row_refuses_to_start(box):
    box.gov.evaluate(box.a1, P("p1"))
    box.store.close()
    con = sqlite3.connect(box.path)
    con.execute("DELETE FROM haven_lifecycle WHERE proposal_id = 'p1'")
    con.commit()
    con.close()
    box.store = None
    with pytest.raises(StoreError):
        box.restart()


def test_row_mac_is_bound_to_the_proposal_id(box):
    """Defence in depth under the head digest: a row moved to another id fails its own MAC."""
    assert box.store._mac("p1", "{}") != box.store._mac("p2", "{}")


def test_every_save_advances_the_generation(box):
    g0 = box.gov.store_generation
    box.gov.evaluate(box.a1, P("p1"))
    assert box.gov.store_generation == g0 + 1
    sid = box.gov.store_id
    box.restart()
    assert box.gov.store_id == sid and box.gov.store_generation >= g0 + 1


def test_whole_file_rollback_is_caught_by_the_chain(box, tmp_path):
    box.trust.set("agent-1", 0.1)
    box.gov.evaluate(box.a1, P("rb1"))
    chain = [box.chain_row("rb1")]
    box.snapshot(tmp_path / "old.db")                 # rb1 PROPOSED
    box.gov.revoke("rb1", "incident")
    chain.append(box.chain_row("rb1", haven_lifecycle="revoke", ok=True, state="REVOKED"))
    box.trust.set("agent-1", 1.0)
    box.gov.evaluate(box.a1, P("used"))
    chain.append(box.chain_row("used"))
    assert box.gov.begin_execution("used", box.a1, {"to": "w1"}).ok
    chain.append(box.chain_row("used", haven_lifecycle="begin_execution", ok=True, state="EXECUTING"))
    gov = box.restore(tmp_path / "old.db")
    # Without the chain the rollback is invisible (documented limitation):
    assert gov.state("rb1") == "PROPOSED" and gov.state("used") is None
    assert gov.replay_chain(chain) is False
    assert not gov.healthy and gov.halt_reason == "store_rolled_back"
    # ...and the ids are revoked in the store, not just the governor halted:
    assert gov.state("rb1") == "REVOKED" and gov.state("used") == "REVOKED"
    assert not gov.approve("rb1", box.human).ok
    assert gov.evaluate(box.a1, P("used")).decision == BLOCK


def _mem_gov(trust=1.0):
    ids = IdentityAuthority(KEY)
    t = TrustStore()
    t.set("agent-1", trust)
    g = Governor(example_ruleset(), ids, lambda p, i: GOOD, trust=t, clock=Clock(),
                 store=MemoryLifecycleStore())
    return g, ids.issue("agent-1", "team-a"), ids.issue("alice", "alice", HUMAN)


def test_replay_revokes_an_id_the_chain_shows_revoked():
    gov, a1, human = _mem_gov(trust=0.1)
    assert gov.evaluate(a1, P("p1")).decision == REVIEW          # PROPOSED in the store
    assert gov.replay_chain([{"proposal_id": "p1", "haven_lifecycle": "revoke",
                              "ok": True, "state": "REVOKED"}])
    assert gov.state("p1") == "REVOKED"
    assert not gov.approve("p1", human).ok


def test_replay_revokes_an_id_the_chain_shows_used():
    gov, a1, _ = _mem_gov()
    assert gov.evaluate(a1, P("p1")).decision == ALLOW           # APPROVED in the store
    assert gov.replay_chain([{"proposal_id": "p1", "haven_lifecycle": "begin_execution",
                              "ok": True, "state": "EXECUTING"}])
    assert gov.state("p1") == "REVOKED"
    assert not gov.begin_execution("p1", a1, {"to": "w1"}).ok


def test_replay_tombstones_ids_the_store_does_not_know():
    gov, a1, _ = _mem_gov()
    assert gov.replay_chain([{"proposal_id": "P1 ", "lifecycle_state": "COMPLETED"}])
    v = gov.evaluate(a1, P("p1"))
    assert v.decision == BLOCK and "lifecycle.revoked" in v.reasons


def test_replay_keeps_pending_reviews_the_chain_agrees_with():
    gov, a1, human = _mem_gov(trust=0.1)
    gov.evaluate(a1, P("p1"))
    assert gov.replay_chain([{"proposal_id": "p1", "lifecycle_state": "PROPOSED"}])
    assert gov.approve("p1", human).ok


@pytest.mark.parametrize("bad", [
    [None],
    [{"proposal_id": "p1", "store_id": "x" * 32, "store_generation": "7"}],
    [{"proposal_id": "p1", "store_id": 5, "store_generation": 1}],
    [{"proposal_id": "p1", "store_id": "x" * 32, "store_generation": -1}],
])
def test_malformed_chain_rows_halt(bad):
    gov, a1, _ = _mem_gov()
    assert gov.replay_chain(bad) is False
    assert not gov.healthy and gov.evaluate(a1, P("p9")).decision == BLOCK


def test_unreadable_chain_halts():
    gov, a1, _ = _mem_gov()

    def boom():
        raise RuntimeError("io")
        yield
    assert gov.replay_chain(boom()) is False
    assert gov.halt_reason == "chain_replay_error"


def test_replaced_store_halts(box):
    chain = [{"proposal_id": "p1", "lifecycle_state": "APPROVED",
              "store_id": "f" * 32, "store_generation": 1}]
    assert box.gov.replay_chain(chain) is False
    assert box.gov.halt_reason == "store_replaced"
    assert box.gov.evaluate(box.a1, P("p2")).decision == BLOCK


def test_store_ahead_of_the_chain_is_fine(box):
    """A save whose audit row failed leaves the store ahead of the chain: allowed."""
    box.gov.evaluate(box.a1, P("p1"))
    chain = [{"proposal_id": "p1", "lifecycle_state": "APPROVED",
              "store_id": box.gov.store_id, "store_generation": box.gov.store_generation - 1}]
    assert box.gov.replay_chain(chain)
    assert box.gov.evaluate(box.a1, P("p2")).decision == ALLOW


def test_memory_store_is_not_generation_checked():
    gov, a1, _ = _mem_gov()
    assert gov.store_id is None
    assert gov.replay_chain([{"proposal_id": "p1", "lifecycle_state": "APPROVED",
                              "store_id": "f" * 32, "store_generation": 99}])
    assert gov.evaluate(a1, P("p2")).decision == ALLOW


def test_halt_cannot_be_undone():
    gov, a1, _ = _mem_gov()
    gov.halt("x")
    assert gov.replay_chain([]) is False
    assert gov.evaluate(a1, P("p1")).decision == BLOCK

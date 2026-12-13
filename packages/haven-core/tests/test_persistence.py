"""Lifecycle state survives a restart, fails closed on tampering and on write failure."""
import sqlite3

import pytest
from conftest import GOOD, KEY, Clock

from haven_core import (
    ALLOW, BLOCK, REVIEW, Governor, IdentityAuthority, MemoryLifecycleStore, Proposal,
    SqliteLifecycleStore, StoreError, TrustStore, HUMAN,
)
from haven_core.example_rules import example_ruleset

SKEY = b"s" * 32


class Box:
    """One 'machine': identity key, trust and a store file. restart() builds a new Governor."""

    def __init__(self, path):
        self.path = str(path)
        self.ids = IdentityAuthority(KEY)
        self.trust = TrustStore()
        self.trust.set("agent-1", 1.0)
        self.a1 = self.ids.issue("agent-1", "team-a")
        self.human = self.ids.issue("alice", "alice", HUMAN)
        self.store = None
        self.gov = self.restart()

    def restart(self, clock_start=0.0):
        if self.store is not None:
            self.store.close()
        self.store = SqliteLifecycleStore(self.path, SKEY)
        self.clock = Clock(clock_start)
        self.gov = Governor(example_ruleset(), self.ids, lambda p, i: GOOD, trust=self.trust,
                            clock=self.clock, store=self.store)
        return self.gov


@pytest.fixture
def box(tmp_path):
    b = Box(tmp_path / "lifecycle.db")
    yield b
    b.store.close()


def P(pid, action="ship_parcel", content=None):
    return Proposal(pid, "logistics", action, content or {"to": "w1"})


def test_ids_cannot_be_reused_after_restart(box):
    assert box.gov.evaluate(box.a1, P("p1")).decision == ALLOW
    box.restart()
    v = box.gov.evaluate(box.a1, P("p1"))
    assert v.decision == BLOCK and "lifecycle.duplicate" in v.reasons


def test_revocation_survives_restart(box):
    box.gov.evaluate(box.a1, P("p1"))
    box.gov.revoke("p1", "incident")
    box.restart()
    assert box.gov.state("p1") == "REVOKED"
    assert "lifecycle.revoked" in box.gov.evaluate(box.a1, P("p1")).reasons


def test_approval_lapses_on_restart_even_with_a_smaller_clock(box):
    box.clock.t = 10_000.0
    box.gov.evaluate(box.a1, P("p1"))
    box.restart(clock_start=5.0)        # monotonic clock restarts from a new base
    r = box.gov.begin_execution("p1", box.a1, {"to": "w1"})
    assert not r.ok and r.reason == "execution.refused"
    assert box.gov._records["p1"].history[-1][2] == "restart:approval_lapsed"


def test_execution_in_flight_is_revoked_on_restart(box):
    box.gov.evaluate(box.a1, P("p1"))
    assert box.gov.begin_execution("p1", box.a1, {"to": "w1"}).ok
    box.restart()
    assert box.gov.state("p1") == "REVOKED"
    assert not box.gov.checkpoint("p1").ok


def test_pending_review_survives_restart_and_can_be_approved(box):
    box.trust.set("agent-1", 0.1)
    assert box.gov.evaluate(box.a1, P("p1")).decision == REVIEW
    box.restart()
    assert box.gov.state("p1") == "PROPOSED"
    assert box.gov.approve("p1", box.human).ok
    assert box.gov.begin_execution("p1", box.a1, {"to": "w1"}).ok


def test_restart_under_new_rules_cannot_execute_old_approvals(box):
    box.trust.set("agent-1", 0.1)
    box.gov.evaluate(box.a1, P("p1"))
    box.store.close()
    box.store = SqliteLifecycleStore(box.path, SKEY)
    gov2 = Governor(example_ruleset("example-2"), box.ids, lambda p, i: GOOD,
                    trust=box.trust, clock=Clock(), store=box.store)
    assert gov2.approve("p1", box.human).reason == "approval.state"


@pytest.mark.parametrize("edit", [
    "UPDATE haven_lifecycle SET data = replace(data, 'REJECTED', 'PROPOSED')",
    "UPDATE haven_lifecycle SET mac = 'ab' || substr(mac, 3)",
    "UPDATE haven_lifecycle SET proposal_id = 'p9'",
])
def test_tampered_store_refuses_to_start(box, edit):
    box.gov.evaluate(box.a1, P("p1", action="disable_tracking"))      # REJECTED
    box.store.close()
    con = sqlite3.connect(box.path)
    con.execute(edit)
    con.commit()
    con.close()
    box.store = None
    with pytest.raises(StoreError):
        box.restart()


def test_wrong_store_key_refuses_to_start(box):
    box.gov.evaluate(box.a1, P("p1"))
    box.store.close()
    st = SqliteLifecycleStore(box.path, b"x" * 32)
    with pytest.raises(StoreError):
        Governor(example_ruleset(), box.ids, lambda p, i: GOOD, clock=Clock(), store=st)
    st.close()


def test_mac_valid_but_malformed_record_refuses_to_start(box):
    box.store.save("p1", {"state": "APPROVED", "human_required": "no"})
    with pytest.raises(StoreError):
        box.restart()


class FailingStore(MemoryLifecycleStore):
    def __init__(self):
        super().__init__()
        self.fail = False

    def save(self, pid, rec):
        if self.fail:
            raise OSError("disk full")
        super().save(pid, rec)


def _gov(store, trust=1.0):
    ids = IdentityAuthority(KEY)
    t = TrustStore()
    t.set("agent-1", trust)
    return Governor(example_ruleset(), ids, lambda p, i: GOOD, trust=t, clock=Clock(), store=store), \
        ids.issue("agent-1", "team-a"), ids.issue("alice", "alice", HUMAN)


def test_failed_save_blocks_and_stops_further_grants():
    st = FailingStore()
    gov, a1, _ = _gov(st)
    st.fail = True
    v = gov.evaluate(a1, P("p1"))
    assert v.decision == BLOCK and v.reasons == ("internal.error",)
    assert gov.state("p1") is None and not gov.healthy
    st.fail = False
    assert gov.evaluate(a1, P("p2")).decision == BLOCK         # stays stopped


@pytest.mark.parametrize("step", ["approve", "begin_execution", "complete"])
def test_failed_save_leaves_state_unchanged(step):
    st = FailingStore()
    gov, a1, human = _gov(st, trust=0.1 if step == "approve" else 1.0)
    gov.evaluate(a1, P("p1"))
    if step == "complete":
        gov.begin_execution("p1", a1, {"to": "w1"})
    before = gov.state("p1")
    st.fail = True
    args = {"approve": ("p1", human), "begin_execution": ("p1", a1, {"to": "w1"}),
            "complete": ("p1", a1)}[step]
    r = getattr(gov, step)(*args)
    assert not r.ok and r.reason == "internal.error" and gov.state("p1") == before


def test_revoke_takes_effect_even_if_save_fails():
    st = FailingStore()
    gov, a1, _ = _gov(st)
    gov.evaluate(a1, P("p1"))
    gov.begin_execution("p1", a1, {"to": "w1"})
    st.fail = True
    r = gov.revoke("p1", "incident")
    # In effect at once, but reported as not durable.
    assert not r.ok and r.state == "REVOKED" and r.reason == "internal.error"
    assert not gov.checkpoint("p1").ok and not gov.healthy


def test_revoke_whose_save_failed_does_not_come_back_after_restart(box):
    """Review fix (finding 2): the row stayed PROPOSED, so after a restart a
    human could approve it and begin_execution succeeded."""
    box.trust.set("agent-1", 0.1)
    assert box.gov.evaluate(box.a1, P("p1")).decision == REVIEW
    real = box.store.save

    def broken(*a, **k):
        raise StoreError("disk full")
    box.store.save = broken
    r = box.gov.revoke("p1", "incident")
    assert not r.ok and box.gov.state("p1") == "REVOKED"
    assert not box.gov.approve("p1", box.human).ok              # this process
    box.store.save = real
    box.restart()
    assert box.gov.state("p1") == "REVOKED"
    assert not box.gov.approve("p1", box.human).ok              # after restart
    assert not box.gov.begin_execution("p1", box.a1, {"to": "w1"}).ok


def test_save_failure_inside_the_store_also_taints_it(box):
    box.trust.set("agent-1", 0.1)
    box.gov.evaluate(box.a1, P("p1"))
    con = box.store._con

    class Boom:
        def execute(self, *a, **k):
            raise sqlite3.OperationalError("disk I/O error")
    box.store._con = Boom()
    assert not box.gov.revoke("p1", "incident").ok
    box.store._con = con
    box.restart()
    assert box.gov.state("p1") == "REVOKED"
    assert not box.gov.approve("p1", box.human).ok


def test_crash_without_clean_close_drops_pending_proposals(box):
    """No clean-shutdown mark: a pending proposal may be older than the truth."""
    box.trust.set("agent-1", 0.1)
    box.gov.evaluate(box.a1, P("p1"))
    box.store._con.close()                  # process dies: no clean close
    box.store._lockfile.close()
    box.store = None
    box.restart()
    assert box.gov.state("p1") == "REVOKED"
    assert box.gov._records["p1"].history[-1][2] == "restart:unclean_shutdown"
    assert not box.gov.approve("p1", box.human).ok


def test_store_with_rows_but_no_head_refuses_to_start(box):
    box.gov.evaluate(box.a1, P("p1"))
    box.store.close()
    con = sqlite3.connect(box.path)
    con.execute("DELETE FROM haven_meta")
    con.commit()
    con.close()
    box.store = None
    with pytest.raises(StoreError):
        box.restart()


def test_forged_clean_head_refuses_to_start(box):
    box.gov.evaluate(box.a1, P("p1"))
    box.store._con.close()
    box.store._lockfile.close()
    box.store = None
    con = sqlite3.connect(box.path)
    con.execute("UPDATE haven_meta SET data = replace(data, 'false', 'true')")
    con.commit()
    con.close()
    with pytest.raises(StoreError):
        box.restart()


def test_store_key_must_be_long(tmp_path):
    with pytest.raises(ValueError):
        SqliteLifecycleStore(str(tmp_path / "x.db"), b"short")


def test_default_store_is_memory():
    gov, a1, _ = _gov(None)
    assert gov.evaluate(a1, P("p1")).decision == ALLOW


def test_second_writer_on_the_same_store_is_refused(box):
    """Review fix: two Governors on one file each keep their own view; the second
    could reuse an id the first revoked and overwrite its row. Only one writer."""
    box.gov.evaluate(box.a1, P("p1"))
    box.gov.revoke("p1", "incident")
    with pytest.raises(StoreError):
        SqliteLifecycleStore(box.path, SKEY)
    box.store.close()                       # the lock goes with the store
    st = SqliteLifecycleStore(box.path, SKEY)
    st.close()

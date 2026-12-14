"""govkit writes on a connection it shares with its caller.

If the caller has a transaction open, a govkit write must neither commit the
caller's unfinished work (success path) nor roll it back (failure path). It
nests in a SAVEPOINT instead, and becomes durable when the caller commits.
"""
from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent / "stub"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from govkit.ledger import (  # noqa: E402
    AttestationStore,
    ClaimRefused,
    ClaimType,
    RiskCommitmentStore,
)

SIGN = lambda m: b"\x01" * 64  # noqa: E731 - signature content is irrelevant here


@pytest.fixture()
def conn(tmp_path):
    c = sqlite3.connect(str(tmp_path / "db.sqlite"))
    c.execute("CREATE TABLE app (k TEXT PRIMARY KEY)")
    c.commit()
    yield c
    c.close()


def _other(conn):
    db = conn.execute("PRAGMA database_list").fetchone()[2]
    return sqlite3.connect(db)


def _seen_elsewhere(conn, sql):
    o = _other(conn)
    try:
        return o.execute(sql).fetchone()[0]
    finally:
        o.close()


def test_commitment_does_not_commit_the_callers_open_work(conn):
    store = RiskCommitmentStore(lambda: conn, SIGN)
    conn.execute("INSERT INTO app VALUES ('half-done')")
    assert conn.in_transaction
    store.create("e1", 0.2)
    assert conn.in_transaction, "govkit committed the caller's transaction"
    assert _seen_elsewhere(conn, "SELECT COUNT(*) FROM app") == 0
    conn.rollback()  # caller changes its mind: both go
    assert conn.execute("SELECT COUNT(*) FROM app").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM govkit_risk_commitments").fetchone()[0] == 0


def test_commitment_becomes_durable_with_the_callers_commit(conn):
    store = RiskCommitmentStore(lambda: conn, SIGN)
    conn.execute("INSERT INTO app VALUES ('x')")
    store.create("e1", 0.2)
    conn.commit()
    assert _seen_elsewhere(conn, "SELECT COUNT(*) FROM govkit_risk_commitments") == 1
    assert _seen_elsewhere(conn, "SELECT COUNT(*) FROM app") == 1


def test_failed_commitment_does_not_roll_back_the_caller(conn):
    store = RiskCommitmentStore(lambda: conn, SIGN)
    store.create("dup", 0.1)
    conn.execute("INSERT INTO app VALUES ('keep-me')")
    with pytest.raises(sqlite3.IntegrityError):
        store.create("dup", 0.1)  # entry_id is UNIQUE
    assert conn.in_transaction
    assert conn.execute("SELECT COUNT(*) FROM app").fetchone()[0] == 1
    conn.commit()
    assert _seen_elsewhere(conn, "SELECT COUNT(*) FROM app") == 1
    assert _seen_elsewhere(conn, "SELECT COUNT(*) FROM govkit_risk_commitments") == 1


def test_refused_risk_touches_nothing(conn):
    store = RiskCommitmentStore(lambda: conn, SIGN)
    conn.execute("INSERT INTO app VALUES ('keep-me')")
    with pytest.raises(ClaimRefused):
        store.create("e", float("nan"))
    assert conn.in_transaction
    assert conn.execute("SELECT COUNT(*) FROM app").fetchone()[0] == 1


def test_attestation_does_not_commit_or_roll_back_the_caller(conn):
    att = AttestationStore(lambda: conn, SIGN)
    conn.execute("INSERT INTO app VALUES ('a')")
    att.store("e1", ClaimType.POLICY_REDACTION, "k", "s", {}, None, None)
    assert conn.in_transaction
    assert _seen_elsewhere(conn, "SELECT COUNT(*) FROM app") == 0
    with pytest.raises(ClaimRefused):  # duplicate (entry, type, key)
        att.store("e1", ClaimType.POLICY_REDACTION, "k", "s", {}, None, None)
    assert conn.in_transaction
    assert conn.execute("SELECT COUNT(*) FROM app").fetchone()[0] == 1
    conn.commit()
    assert _seen_elsewhere(conn, "SELECT COUNT(*) FROM govkit_attestations") == 1


def test_construction_inside_a_caller_transaction_leaves_it_open(conn):
    conn.execute("INSERT INTO app VALUES ('b')")
    RiskCommitmentStore(lambda: conn, SIGN)
    AttestationStore(lambda: conn, SIGN)
    assert conn.in_transaction
    assert _seen_elsewhere(conn, "SELECT COUNT(*) FROM app") == 0


def test_without_a_caller_transaction_writes_are_committed(conn):
    store = RiskCommitmentStore(lambda: conn, SIGN)
    store.create("e1", 0.3)
    assert not conn.in_transaction
    assert _seen_elsewhere(conn, "SELECT COUNT(*) FROM govkit_risk_commitments") == 1


def test_chain_still_links_after_nested_writes(conn):
    store = RiskCommitmentStore(lambda: conn, SIGN)
    store.create("a", 0.1)
    conn.execute("INSERT INTO app VALUES ('c')")
    store.create("b", 0.2)
    store.create("c", 0.3)
    conn.commit()
    rows = conn.execute(
        "SELECT json_extract(body,'$.prev_record_hash'), record_hash FROM govkit_risk_commitments ORDER BY seq"
    ).fetchall()
    for (prev, _), (_, h) in zip(rows[1:], rows[:-1]):
        assert prev == h

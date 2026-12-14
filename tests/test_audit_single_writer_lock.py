"""Single-writer lock for the signed audit log (AuditStorage).

At most one writer, across threads AND processes, may run the
read-tip -> hash/sign -> INSERT -> commit -> anchor step at a time.
Without it, two writers that each cache the chain tip in memory both link
to the same prev_hash: the chain forks, verify_chain BLOCKs, and two rows
share a prev_hash. The lock is an fcntl.flock on a sidecar "<db>.lock"
file plus BEGIN IMMEDIATE, and the tip is re-read from the DB under it.

Fail closed: if the lock cannot be taken within writer_lock_timeout the
append raises AuditWriterLockTimeout, writes nothing, and the engine turns
the decision into a BLOCK with reasons audit_log_unavailable +
audit_writer_lock_timeout. It never writes unlocked.
"""
from __future__ import annotations

import asyncio
import fcntl
import logging
import multiprocessing as mp
import os
import sqlite3
import threading
from collections import Counter
from pathlib import Path

import pytest

import certified_governance_unified as cg

N_PROC = 4
M_PER = 25


def _crypto(tmp: Path) -> cg.CryptoEngine:
    return cg.CryptoEngine(private_key_path=str(tmp / "k.pem"))


def _storage(tmp: Path, **kw) -> cg.AuditStorage:
    return cg.AuditStorage(str(tmp / "audit.db"), _crypto(tmp), **kw)


def _log(st: cg.AuditStorage, i: int = 0) -> str:
    return st.log_decision(
        intent={"i": i}, decision="ALLOW", result="r", verification_score=0.0,
        risk_signal=0.0, anomaly_signal=0.0, policy_reasons=[],
    )


def _rows(db: str):
    c = sqlite3.connect(db)
    try:
        return c.execute(
            "SELECT id, prev_hash, entry_hash FROM audit_log ORDER BY timestamp, rowid"
        ).fetchall()
    finally:
        c.close()


def _assert_single_chain(tmp: Path, expected: int) -> None:
    db = str(tmp / "audit.db")
    rows = _rows(db)
    assert len(rows) == expected, f"rows={len(rows)} expected={expected}"
    prevs = Counter(r[1] for r in rows)
    dup_prev = {h: n for h, n in prevs.items() if n > 1}
    assert not dup_prev, f"forked chain: {len(dup_prev)} prev_hash values used more than once"
    assert len({r[2] for r in rows}) == expected, "duplicate entry_hash"
    # Link order == verify order: each row points at the one before it.
    last = cg.GENESIS_HASH
    for _id, prev, h in rows:
        assert prev == last, "row does not link to its predecessor"
        last = h
    st = _storage(tmp)
    try:
        v = st.verify_chain()
        assert v["valid"], v
        assert v.get("total_entries", expected) == expected
    finally:
        st.close()


def _proc_writer(tmp: str, barrier, q) -> None:
    logging.disable(logging.CRITICAL)
    try:
        st = _storage(Path(tmp))
        barrier.wait(timeout=60)
        for i in range(M_PER):
            _log(st, i)
        st.close()
        q.put(("ok", os.getpid()))
    except BaseException as e:  # report, never hang the parent
        q.put(("err", type(e).__name__))


def test_multiprocess_writers_never_fork_the_chain(tmp_path):
    _crypto(tmp_path)  # create the key once, before the children race for it
    _storage(tmp_path).close()  # create the schema once
    ctx = mp.get_context("fork")
    barrier, q = ctx.Barrier(N_PROC), ctx.Queue()
    ps = [ctx.Process(target=_proc_writer, args=(str(tmp_path), barrier, q)) for _ in range(N_PROC)]
    for p in ps:
        p.start()
    results = [q.get(timeout=120) for _ in ps]
    for p in ps:
        p.join(timeout=60)
    assert all(r[0] == "ok" for r in results), results
    _assert_single_chain(tmp_path, N_PROC * M_PER)


def test_two_storages_in_one_process_threads_never_fork_the_chain(tmp_path):
    # Two AuditStorage objects on one DB do not share _chain_lock, so only the
    # cross-process lock (and the tip re-read under it) keeps one chain.
    _crypto(tmp_path)
    a, b = _storage(tmp_path), _storage(tmp_path)
    start = threading.Barrier(4)
    errs = []

    def run(st, k):
        try:
            start.wait(timeout=30)
            for i in range(M_PER):
                _log(st, k * 1000 + i)
        except BaseException as e:
            errs.append(type(e).__name__)

    ts = [threading.Thread(target=run, args=(st, k)) for k, st in enumerate((a, b, a, b))]
    for t in ts:
        t.start()
    for t in ts:
        t.join(timeout=120)
    assert not errs, errs
    _assert_single_chain(tmp_path, 4 * M_PER)


def _hold_lock(tmp: Path):
    fh = open(str(tmp / "audit.db") + ".lock", "a+b")
    fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    return fh


def test_lock_timeout_fails_closed_and_writes_nothing(tmp_path):
    st = _storage(tmp_path, writer_lock_timeout=0.3)
    _log(st, 0)
    before = len(_rows(st.db_path))
    tip = st._last_hash
    holder = _hold_lock(tmp_path)
    try:
        with pytest.raises(cg.AuditWriterLockTimeout):
            _log(st, 1)
    finally:
        holder.close()
    assert len(_rows(st.db_path)) == before
    assert st._last_hash == tip
    # Lock released: the next append works and the chain still verifies.
    _log(st, 2)
    st.close()
    _assert_single_chain(tmp_path, before + 1)


def test_lock_file_is_a_sidecar_next_to_the_db(tmp_path):
    st = _storage(tmp_path)
    assert st.lock_path == str(tmp_path / "audit.db") + ".lock"
    _log(st, 0)
    assert os.path.exists(st.lock_path)
    st.close()


def test_engine_turns_lock_timeout_into_audited_block(tmp_path, caplog):
    crypto = _crypto(tmp_path)
    cfg = {
        "db_path": str(tmp_path / "audit.db"),
        "cache_ttl_seconds": 0,
        "log_level": 50,
        "risk_review_threshold": 0.99,
        "risk_block_threshold": 0.999,
    }
    eng = cg.CertifiedGovernanceEngine(cfg, crypto=crypto)
    eng.storage.writer_lock_timeout = 0.3
    token = eng.security.generate_token("agent", "operator")
    before = len(_rows(cfg["db_path"]))
    holder = _hold_lock(tmp_path)
    try:
        with caplog.at_level(logging.ERROR, logger="certified_governance"):
            out = asyncio.run(eng.execute_governed_action({"action": "read", "scope": "x"}, token))
    finally:
        holder.close()
    r = out["result"]
    # The action errors out (degraded, BLOCK); nothing is ALLOWed unlogged.
    assert r["status"] == "degraded", r.get("status")
    assert r["decision"] == "BLOCK"
    assert "audit_log_unavailable" in r["policy_reasons"]
    assert "audit_writer_lock_timeout" in r["policy_reasons"]
    assert r.get("entry_id") is None
    assert len(_rows(cfg["db_path"])) == before
    msgs = [rec.getMessage() for rec in caplog.records]
    assert any("audit writer lock timeout" in m for m in msgs), msgs
    # The keyed digest labels the (allowlisted) class, never "<invalid>".
    assert any("AuditWriterLockTimeout" in m for m in msgs), msgs

def test_begin_immediate_serialises_a_writer_without_the_flock(tmp_path):
    # A writer with no sidecar lock (the :memory:/URI/non-POSIX path) is
    # still serialised against a flock writer by BEGIN IMMEDIATE + the tip
    # re-read inside that transaction.
    _crypto(tmp_path)
    a, b = _storage(tmp_path), _storage(tmp_path)
    b.lock_path = None
    start = threading.Barrier(4)
    errs = []

    def run(st, k):
        try:
            start.wait(timeout=30)
            for i in range(M_PER):
                _log(st, k * 1000 + i)
        except BaseException as e:
            errs.append(type(e).__name__)

    ts = [threading.Thread(target=run, args=(st, k)) for k, st in enumerate((a, b, a, b))]
    for t in ts:
        t.start()
    for t in ts:
        t.join(timeout=120)
    assert not errs, errs
    _assert_single_chain(tmp_path, 4 * M_PER)

# --- same-step writes stay atomic under the lock (voucher + anchor) --------

def _proc_mixed(tmp: str, barrier, q) -> None:
    # Every process appends M_PER plain rows AND races to consume one shared
    # voucher jti inside the same locked audit transaction.
    logging.disable(logging.CRITICAL)
    try:
        st = _storage(Path(tmp))
        barrier.wait(timeout=60)
        used = 0
        for i in range(M_PER):
            _log(st, i)
            if i == M_PER // 2:
                try:
                    st.log_decision(
                        intent={"v": 1}, decision="ALLOW", result="r", verification_score=0.0,
                        risk_signal=0.0, anomaly_signal=0.0, policy_reasons=[],
                        consume_voucher_jti="shared-jti",
                    )
                    used += 1
                except cg.VoucherAlreadyUsedError:
                    pass
        st.close()
        q.put(("ok", used))
    except BaseException as e:
        q.put(("err", type(e).__name__))


def test_voucher_consume_and_anchor_stay_atomic_under_concurrent_writers(tmp_path):
    _crypto(tmp_path)
    _storage(tmp_path).close()
    ctx = mp.get_context("fork")
    barrier, q = ctx.Barrier(N_PROC), ctx.Queue()
    ps = [ctx.Process(target=_proc_mixed, args=(str(tmp_path), barrier, q)) for _ in range(N_PROC)]
    for p in ps:
        p.start()
    results = [q.get(timeout=120) for _ in ps]
    for p in ps:
        p.join(timeout=60)
    assert all(r[0] == "ok" for r in results), results
    # Exactly one process consumed the voucher; it wrote exactly one row, the
    # losers wrote none (jti INSERT and audit INSERT commit or roll back
    # together inside the BEGIN IMMEDIATE transaction).
    assert sum(r[1] for r in results) == 1
    expected = N_PROC * M_PER + 1
    _assert_single_chain(tmp_path, expected)
    c = sqlite3.connect(str(tmp_path / "audit.db"))
    try:
        assert c.execute("SELECT COUNT(*) FROM token_blacklist WHERE jti='shared-jti'").fetchone()[0] == 1
        head = c.execute(
            "SELECT entry_hash FROM audit_log ORDER BY timestamp DESC, rowid DESC LIMIT 1"
        ).fetchone()[0]
    finally:
        c.close()
    # The anchor sidecar is advanced under the same flock: after the race it
    # names the true row count and head, so verify_chain's anchor check holds.
    st = _storage(tmp_path)
    try:
        anchor = st._read_anchor()
        assert anchor == {"seq": expected, "head_hash": head}, anchor
        assert st.verify_chain()["valid"]
    finally:
        st.close()


def test_refused_voucher_rolls_back_inside_the_lock_and_releases_it(tmp_path):
    st = _storage(tmp_path, writer_lock_timeout=0.5)
    st.log_decision(
        intent={"v": 1}, decision="ALLOW", result="r", verification_score=0.0,
        risk_signal=0.0, anomaly_signal=0.0, policy_reasons=[], consume_voucher_jti="j",
    )
    before = len(_rows(st.db_path))
    with pytest.raises(cg.VoucherAlreadyUsedError):
        st.log_decision(
            intent={"v": 2}, decision="ALLOW", result="r", verification_score=0.0,
            risk_signal=0.0, anomaly_signal=0.0, policy_reasons=[], consume_voucher_jti="j",
        )
    assert len(_rows(st.db_path)) == before
    assert not st.conn.in_transaction
    # Lock was released on the error path: another holder can take it now.
    fh = _hold_lock(tmp_path)
    fh.close()
    _log(st, 3)
    st.close()
    _assert_single_chain(tmp_path, before + 1)

"""F-04: an approval voucher authorises exactly one execution.

The use is recorded by a plain INSERT into ``token_blacklist`` inside the same
transaction as the ALLOW audit row, so it is atomic: also across processes
sharing the DB, and never "used but not logged" or "logged but not used".
"""
from __future__ import annotations

import asyncio
import json
import multiprocessing as mp
import sqlite3
import sys
from pathlib import Path

import pytest

import certified_governance_unified as cg

INTENT = {"action": "export", "scope": "partial"}


def _cfg(db: str) -> dict:
    return {
        "db_path": db,
        "cache_ttl_seconds": 0,
        "log_level": 50,
        "risk_review_threshold": 0.01,
        "risk_block_threshold": 0.99,
    }


@pytest.fixture()
def tmp(tmp_path):
    return tmp_path


def _engine(tmp: Path, key: str = "k.pem") -> cg.CertifiedGovernanceEngine:
    crypto = cg.CryptoEngine(private_key_path=str(tmp / key))
    return cg.CertifiedGovernanceEngine(_cfg(str(tmp / "audit.db")), crypto=crypto)


def _run(eng, intent, token, **kw):
    return asyncio.run(eng.execute_governed_action(intent, token, **kw))["result"]


def _approved_voucher(eng):
    token = eng.security.generate_token("agent", "operator")
    r = _run(eng, INTENT, token)
    assert r["decision"] == "REVIEW"
    v = eng.resolve_review(r["entry_id"], "auditor", True)["approval_voucher"]
    return token, v


def _count(db: str, sql: str, args=()) -> int:
    c = sqlite3.connect(db)
    try:
        return c.execute(sql, args).fetchone()[0]
    finally:
        c.close()


# --- storage level --------------------------------------------------------

def _log(storage, decision="ALLOW", jti=None):
    return storage.log_decision(
        intent={"a": 1}, decision=decision, result="r", verification_score=0.0,
        risk_signal=0.0, anomaly_signal=0.0, policy_reasons=[], consume_voucher_jti=jti,
    )


def test_second_consume_raises_and_writes_nothing(tmp):
    eng = _engine(tmp)
    st = eng.storage
    _log(st, jti="j-1")
    rows = _count(st.db_path, "SELECT COUNT(*) FROM audit_log")
    with pytest.raises(cg.VoucherAlreadyUsedError):
        _log(st, jti="j-1")
    assert _count(st.db_path, "SELECT COUNT(*) FROM audit_log") == rows
    # Connection is left clean: the next append works and the chain verifies.
    _log(st)
    assert st.verify_chain()["valid"]


def test_failed_row_does_not_consume_the_voucher(tmp):
    eng = _engine(tmp)
    st = eng.storage
    st.conn.execute(
        "CREATE TRIGGER no_rows BEFORE INSERT ON audit_log "
        "BEGIN SELECT RAISE(ABORT, 'disk says no'); END"
    )
    st.conn.commit()
    with pytest.raises(sqlite3.DatabaseError):
        _log(st, jti="j-2")
    assert _count(st.db_path, "SELECT COUNT(*) FROM token_blacklist WHERE jti='j-2'") == 0
    st.conn.execute("DROP TRIGGER no_rows")
    st.conn.commit()
    _log(st, jti="j-2")  # still usable once
    assert _count(st.db_path, "SELECT COUNT(*) FROM token_blacklist WHERE jti='j-2'") == 1


@pytest.mark.parametrize("bad", ["", 5, b"x"])
def test_bad_jti_is_refused(tmp, bad):
    eng = _engine(tmp)
    with pytest.raises(ValueError):
        _log(eng.storage, jti=bad)


def test_storage_alone_has_the_blacklist_table(tmp):
    crypto = cg.CryptoEngine(private_key_path=str(tmp / "k2.pem"))
    st = cg.AuditStorage(str(tmp / "solo.db"), crypto)
    _log(st, jti="solo")
    with pytest.raises(cg.VoucherAlreadyUsedError):
        _log(st, jti="solo")


# --- engine level ---------------------------------------------------------

def test_reuse_is_a_logged_block(tmp):
    eng = _engine(tmp)
    token, v = _approved_voucher(eng)
    first = _run(eng, INTENT, token, approval_voucher=v)
    assert first["decision"] == "ALLOW"
    raw = asyncio.run(eng.execute_governed_action(INTENT, token, approval_voucher=v))
    assert raw.get("result", {}).get("decision") != "ALLOW"
    assert raw.get("status") == "error" and raw.get("error") == "GovernanceAuthError"
    assert eng.storage.verify_chain()["valid"]


def test_used_check_in_the_db_blocks_even_if_the_pre_check_misses(tmp, monkeypatch):
    """Simulates the race: the read-only pre-check passes for a voucher whose
    use another writer has already committed. The atomic INSERT still wins."""
    eng = _engine(tmp)
    token, v = _approved_voucher(eng)
    assert _run(eng, INTENT, token, approval_voucher=v)["decision"] == "ALLOW"
    real = eng.security.verify_approval_voucher

    def stale_check(voucher, intent):
        c = eng.storage.conn
        rows = c.execute("SELECT jti, revoked_at FROM token_blacklist").fetchall()
        c.execute("DELETE FROM token_blacklist")
        try:
            return real(voucher, intent)
        finally:
            c.executemany("INSERT INTO token_blacklist VALUES (?, ?)", [tuple(r) for r in rows])
            c.commit()

    monkeypatch.setattr(eng.security, "verify_approval_voucher", stale_check)
    r = _run(eng, INTENT, token, approval_voucher=v)
    assert r["decision"] == "BLOCK"
    assert "approval_voucher_already_used" in r["policy_reasons"]
    row = eng.storage.conn.execute(
        "SELECT decision, policy_reasons FROM audit_log WHERE id = ?", (r["entry_id"],)
    ).fetchone()
    assert row["decision"] == "BLOCK"
    assert "approval_voucher_already_used" in json.loads(row["policy_reasons"])
    assert eng.storage.verify_chain()["valid"]


def test_hard_gate_block_leaves_voucher_unused(tmp):
    eng = _engine(tmp)
    token, v = _approved_voucher(eng)
    eng.config["integrity_block_threshold"] = -1.0
    assert _run(eng, INTENT, token, approval_voucher=v)["decision"] == "BLOCK"
    assert _count(eng.storage.db_path, "SELECT COUNT(*) FROM token_blacklist") == 0
    eng.config["integrity_block_threshold"] = 0.99
    assert _run(eng, INTENT, token, approval_voucher=v)["decision"] == "ALLOW"


# --- across processes -----------------------------------------------------

def _worker(tmp: str, token: str, voucher: str, barrier, q) -> None:
    import logging
    logging.disable(logging.CRITICAL)
    eng = _engine(Path(tmp))
    barrier.wait()
    r = asyncio.run(eng.execute_governed_action(INTENT, token, approval_voucher=voucher))
    q.put(r.get("result", {}).get("decision", "ERR"))


@pytest.mark.skipif(sys.platform == "win32", reason="fork start method")
def test_one_voucher_one_allow_across_processes(tmp):
    eng = _engine(tmp)
    token, v = _approved_voucher(eng)
    ctx = mp.get_context("fork")
    n = 4
    barrier, q = ctx.Barrier(n), ctx.Queue()
    ps = [ctx.Process(target=_worker, args=(str(tmp), token, v, barrier, q)) for _ in range(n)]
    for p in ps:
        p.start()
    for p in ps:
        p.join(60)
    results = [q.get(timeout=5) for _ in range(n)]
    assert results.count("ALLOW") == 1, results
    assert _count(eng.storage.db_path, "SELECT COUNT(*) FROM token_blacklist") == 1


# --- approval evidence for offline verification ---------------------------

def test_voucher_allow_records_id_and_expiry(tmp):
    eng = _engine(tmp)
    token, v = _approved_voucher(eng)
    r = _run(eng, INTENT, token, approval_voucher=v)
    md = json.loads(eng.storage.conn.execute(
        "SELECT metadata FROM audit_log WHERE id = ?", (r["entry_id"],)).fetchone()[0])
    jti = eng.storage.conn.execute("SELECT jti FROM token_blacklist").fetchone()[0]
    assert md["approval_voucher_jti"] == jti
    assert isinstance(md["approval_voucher_expires_at"], int)


def _review(eng):
    token = eng.security.generate_token("agent", "operator")
    r = _run(eng, INTENT, token)
    assert r["decision"] == "REVIEW"
    return r["entry_id"]


def _resolution_md(eng, res):
    return json.loads(eng.storage.conn.execute(
        "SELECT metadata FROM audit_log WHERE id = ?", (res["resolution_entry_id"],)).fetchone()[0])


def test_verified_reviewer_role_is_recorded(tmp):
    eng = _engine(tmp)
    tok = eng.security.generate_token("aoife", "reviewer")
    res = eng.resolve_review(_review(eng), "aoife", True, reviewer_token=tok,
                             approver_roles={"reviewer"})
    ev = _resolution_md(eng, res)["reviewer_evidence"]
    assert ev["role"] == "reviewer" and ev["authenticated_by"] == "engine-token"
    assert ev["token_id"]


def test_resolution_without_token_records_no_evidence(tmp):
    eng = _engine(tmp)
    res = eng.resolve_review(_review(eng), "auditor", True)
    assert _resolution_md(eng, res)["reviewer_evidence"] is None


@pytest.mark.parametrize("case", ["other_user", "wrong_role", "forged", "voucher", "system",
                                  "roles_without_token"])
def test_bad_reviewer_credentials_are_refused_and_nothing_written(tmp, case):
    eng = _engine(tmp)
    rid = _review(eng)
    n = _count(eng.storage.db_path, "SELECT COUNT(*) FROM audit_log")
    kw = {"approver_roles": {"reviewer"}}
    who = "aoife"
    if case == "other_user":
        kw["reviewer_token"] = eng.security.generate_token("mallory", "reviewer")
    elif case == "wrong_role":
        kw["reviewer_token"] = eng.security.generate_token("aoife", "operator")
    elif case == "forged":
        kw["reviewer_token"] = cg.CryptoEngine(private_key_path=None).encode_jwt(
            {"user": "aoife", "role": "reviewer", "exp": 4102444800})
    elif case == "voucher":
        _, v = _approved_voucher(eng)
        rid = _review(eng)
        n = _count(eng.storage.db_path, "SELECT COUNT(*) FROM audit_log")
        kw["reviewer_token"] = v
    elif case == "system":
        who = "system"
        kw["reviewer_token"] = eng.security.generate_token("system", "reviewer")
    with pytest.raises(cg.GovernanceAuthError):
        eng.resolve_review(rid, who, True, **kw)
    assert _count(eng.storage.db_path, "SELECT COUNT(*) FROM audit_log") == n
    assert _count(eng.storage.db_path,
                  f"SELECT COUNT(*) FROM review_queue WHERE entry_id='{rid}' AND status='PENDING'") == 1

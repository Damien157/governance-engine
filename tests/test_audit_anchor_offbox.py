"""Off-box audit anchoring (governed_stack.audit_anchor).

Signed checkpoints {seq, tip_hash, running_hash} are published to a store the
agent host cannot write. The verifier must FAIL on a hash mismatch, a fork, a
rollback and a truncated tail, and fail CLOSED when the anchor is unreachable
or returns garbage.

Several scenarios below are ones the on-host guards (row hashes + the #35
signed head anchor) cannot see, because the attacker holds the host and its
signing key: they rewrite/roll back/truncate the DB and re-anchor locally. Each
such test first asserts that ``verify_chain()`` still says ``valid`` (the gap
on main), then that the off-box verifier fails.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import sqlite3
import stat
import subprocess
import tempfile
import threading
import time
import uuid
from pathlib import Path

import pytest

import certified_governance_unified as cg
from governed_stack.audit_anchor import (
    AnchorPublisher,
    AnchorRefused,
    AnchorUnavailable,
    AnchorVerifier,
    Checkpoint,
    GitRefAnchorReader,
    GitRefAnchorWriter,
    InMemoryAnchorStore,
    running_hash,
)

LOG_ID = "tenant-a/audit.db"


@pytest.fixture(scope="module")
def audit_key():
    """The agent host's audit signing key (assume the attacker has it)."""
    return cg.CryptoEngine(private_key_path=None)


@pytest.fixture(scope="module")
def witness_key():
    """The off-host publisher's checkpoint key (attacker does not have it)."""
    return cg.CryptoEngine(private_key_path=None)


@pytest.fixture()
def tmp():
    d = tempfile.TemporaryDirectory()
    yield Path(d.name)
    d.cleanup()


@pytest.fixture()
def store():
    return InMemoryAnchorStore()


def _storage(tmp: Path, key) -> cg.AuditStorage:
    return cg.AuditStorage(str(tmp / "audit.db"), key)


def _log(st: cg.AuditStorage, k: int, tag: str = "real") -> None:
    for i in range(k):
        st.log_decision({"action": "ping", "n": i, "tag": tag}, "ALLOW", "ok", 1.0, 0.0, 0.0, [], {})


def _publisher(st, store, witness_key) -> AnchorPublisher:
    return AnchorPublisher(st, store.writer(), store.reader(), witness_key.sign, witness_key.verify, LOG_ID)


def _verifier(store, witness_key, **kw) -> AnchorVerifier:
    return AnchorVerifier(store.reader(), witness_key.verify, LOG_ID, **kw)


def _flush(db: str) -> None:
    c = sqlite3.connect(db)
    c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    c.close()


def _sql(db: str, q: str, args=()) -> None:
    c = sqlite3.connect(db)
    c.execute(q, args)
    c.commit()
    c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    c.close()


def _backup(st: cg.AuditStorage, dest: Path) -> None:
    """Attacker snapshot of DB + its local anchor file."""
    src = sqlite3.connect(st.db_path)
    dst = sqlite3.connect(str(dest))
    src.backup(dst)
    dst.close()
    src.close()
    shutil.copy(st.anchor_path, str(dest) + ".anchor")


def _restore(st: cg.AuditStorage, backup: Path, key) -> cg.AuditStorage:
    db = st.db_path
    st.close()
    for suffix in ("", "-wal", "-shm", ".anchor"):
        if os.path.exists(db + suffix):
            os.remove(db + suffix)
    shutil.copy(str(backup), db)
    shutil.copy(str(backup) + ".anchor", db + ".anchor")
    return cg.AuditStorage(db, key)


def _drop_tail_and_reanchor(st: cg.AuditStorage, k: int, key) -> cg.AuditStorage:
    """Attacker with the host: delete the last k rows, delete the local anchor,
    reopen so AuditStorage re-bootstraps a fresh local anchor."""
    db = st.db_path
    st.close()
    _sql(db, "DELETE FROM audit_log WHERE rowid IN "
             "(SELECT rowid FROM audit_log ORDER BY rowid DESC LIMIT ?)", (k,))
    os.remove(db + ".anchor")
    return cg.AuditStorage(db, key)


def _signed_cp(witness_key, seq, tip, run, log_id=LOG_ID) -> bytes:
    return Checkpoint(log_id, seq, tip, run, 1.0).encode(witness_key.sign)


def _assert_fails(rep, prefix: str) -> None:
    assert rep.ok is False, rep
    assert any(f.startswith(prefix) for f in rep.failures), rep.failures


# ---------------------------------------------------------------------------
# Happy path
# ---------------------------------------------------------------------------


def test_happy_path_publish_and_verify(tmp, store, audit_key, witness_key):
    st = _storage(tmp, audit_key)
    pub = _publisher(st, store, witness_key)
    _log(st, 3)
    cp1 = pub.publish_once()
    assert cp1 is not None and cp1.seq == 3
    assert pub.publish_once() is None  # nothing new -> no duplicate checkpoint
    _log(st, 2)
    cp2 = pub.publish_once()
    assert cp2 is not None and cp2.seq == 5
    hashes = [r[0] for r in st.conn.execute(
        "SELECT entry_hash FROM audit_log ORDER BY timestamp, rowid")]
    assert cp2.tip_hash == hashes[-1] and cp2.running_hash == running_hash(hashes)
    _log(st, 2)  # rows after the last checkpoint are fine
    rep = _verifier(store, witness_key).verify(st)
    assert rep.ok, rep.failures
    assert (rep.local_seq, rep.anchored_seq, rep.checkpoints_checked) == (7, 5, 2)


def test_periodic_publisher_advances(tmp, store, audit_key, witness_key):
    st = _storage(tmp, audit_key)
    _log(st, 2)
    pub = _publisher(st, store, witness_key)
    stop = threading.Event()
    errors: list = []
    t = threading.Thread(target=pub.run_periodic, args=(0.01, stop, errors.append), daemon=True)
    t.start()
    try:
        deadline = time.time() + 10
        while len(store) < 1 and time.time() < deadline:
            time.sleep(0.01)
        _log(st, 3)
        while _verifier(store, witness_key).verify(st).anchored_seq < 5 and time.time() < deadline:
            time.sleep(0.01)
    finally:
        stop.set()
        t.join(5)
    assert not errors, errors
    rep = _verifier(store, witness_key).verify(st)
    assert rep.ok and rep.anchored_seq == 5, rep


def test_agent_host_reader_has_no_write_method(tmp):
    # Interface split: what the agent host is given cannot append.
    assert not hasattr(InMemoryAnchorStore().reader(), "append_checkpoint")
    assert not hasattr(GitRefAnchorReader(str(tmp), "refs/heads/a"), "append_checkpoint")


# ---------------------------------------------------------------------------
# Hash mismatch
# ---------------------------------------------------------------------------


def test_hash_mismatch_fails(tmp, store, audit_key, witness_key):
    st = _storage(tmp, audit_key)
    _log(st, 4)
    _publisher(st, store, witness_key).publish_once()
    _sql(st.db_path, "UPDATE audit_log SET decision='BLOCK' WHERE rowid=2")
    _assert_fails(_verifier(store, witness_key).verify(st), "hash_mismatch:")


@pytest.mark.parametrize("column,value", [
    ("metadata", '{"ops_decision":"BLOCK"}'),
    ("policy_reasons", '["human_review:approved_via_voucher:forged"]'),
])
def test_metadata_and_policy_reasons_edits_fail(column, value, tmp, store, audit_key, witness_key):
    # Relies on hash body v2 (#39): these columns are inside entry_hash, so
    # the anchor (which commits to entry_hash) covers them too.
    st = _storage(tmp, audit_key)
    _log(st, 4)
    _publisher(st, store, witness_key).publish_once()
    assert st.verify_chain()["valid"]
    _sql(st.db_path, f"UPDATE audit_log SET {column}=? WHERE rowid=2", (value,))
    _assert_fails(_verifier(store, witness_key).verify(st), "hash_mismatch:")


def test_git_ref_must_be_a_branch_ref():
    with pytest.raises(ValueError):
        GitRefAnchorWriter("x", "refs/haven/audit-anchor/a")


# ---------------------------------------------------------------------------
# Mixed v1 (legacy) / v2 (#39) chains: the anchor only reads entry_hash and
# leaves per-row verification to verify_chain, which picks v1 or v2 per row.
# ---------------------------------------------------------------------------

_LEGACY_SCHEMA = """
CREATE TABLE audit_log (
    id TEXT PRIMARY KEY, timestamp REAL, decision TEXT, result TEXT,
    verification_score REAL, risk_signal REAL, anomaly_signal REAL,
    policy_reasons TEXT, metadata TEXT, trace_id TEXT, intent_envelope TEXT,
    prev_hash TEXT, entry_hash TEXT, signature TEXT, engine_version TEXT,
    environment_id TEXT
)
"""


def _legacy_v1_db(path: str, key, n: int = 3) -> None:
    """A DB as main@43712f9 wrote it: no hash_schema column, v1 hash body."""
    c = sqlite3.connect(path)
    c.execute(_LEGACY_SCHEMA)
    prev, ts = "0" * 64, time.time() - 100
    for i in range(n):
        eid = str(uuid.uuid4())
        env = {"data": base64.b64encode(json.dumps({"legacy": i}).encode()).decode()}
        body = json.dumps(
            {"id": eid, "ts": ts + i, "decision": "ALLOW", "result": f"old{i}", "envelope": env,
             "prev_hash": prev, "engine_version": "CertifiedGovernanceEngine v1.0",
             "environment_id": "default"},
            sort_keys=True,
        ).encode()
        h = hashlib.sha256(body).hexdigest()
        c.execute(
            "INSERT INTO audit_log VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (eid, ts + i, "ALLOW", f"old{i}", 0.9, 0.1, 0.0, json.dumps(["legacy"]),
             json.dumps({"m": i}), "", json.dumps(env), prev, h,
             base64.b64encode(key.sign(body)).decode(), "CertifiedGovernanceEngine v1.0", "default"),
        )
        prev = h
    c.commit()
    c.close()


def _mixed_chain(tmp, store, audit_key, witness_key) -> cg.AuditStorage:
    db = str(tmp / "audit.db")
    _legacy_v1_db(db, audit_key, 3)
    st = cg.AuditStorage(db, audit_key)  # migrates: legacy rows become hash_schema=1
    pub = _publisher(st, store, witness_key)
    pub.publish_once()  # checkpoint over the 3 v1 rows
    _log(st, 3)  # new rows are v2
    pub.publish_once()  # checkpoint spanning v1 + v2
    schemas = [r[0] for r in st.conn.execute(
        "SELECT hash_schema FROM audit_log ORDER BY timestamp, rowid")]
    assert schemas == [1, 1, 1, 2, 2, 2]
    return st


def test_mixed_v1_v2_chain_passes(tmp, store, audit_key, witness_key):
    st = _mixed_chain(tmp, store, audit_key, witness_key)
    rep = _verifier(store, witness_key).verify(st)
    assert rep.ok, rep.failures
    assert (rep.local_seq, rep.anchored_seq, rep.checkpoints_checked) == (6, 6, 2)


@pytest.mark.parametrize("stmt", [
    "UPDATE audit_log SET decision='BLOCK' WHERE rowid=2",
    "UPDATE audit_log SET result='forged' WHERE rowid=1",
    "UPDATE audit_log SET hash_schema=2 WHERE rowid=3",  # v1 row relabelled v2
])
def test_tampered_v1_row_in_mixed_chain_fails(stmt, tmp, store, audit_key, witness_key):
    st = _mixed_chain(tmp, store, audit_key, witness_key)
    _sql(st.db_path, stmt)
    _assert_fails(_verifier(store, witness_key).verify(st), "hash_mismatch:")


def test_v1_row_metadata_edit_is_accepted_residual(tmp, store, audit_key, witness_key):
    # Documented residual (#39): legacy v1 rows never signed metadata /
    # policy_reasons, so neither the row hash nor the anchor covers them.
    st = _mixed_chain(tmp, store, audit_key, witness_key)
    _sql(st.db_path, "UPDATE audit_log SET metadata='{\"m\":99}' WHERE rowid=1")
    assert _verifier(store, witness_key).verify(st).ok


# ---------------------------------------------------------------------------
# Fork
# ---------------------------------------------------------------------------


def test_fork_rewritten_history_with_stolen_key(tmp, store, audit_key, witness_key):
    st = _storage(tmp, audit_key)
    pub = _publisher(st, store, witness_key)
    _log(st, 3)
    pub.publish_once()  # seq 3
    _log(st, 2)
    pub.publish_once()  # seq 5
    # Attacker drops rows 3-4, re-anchors locally, appends 2 different rows
    # signed with the (stolen) audit key: same length, different index 3-4.
    st = _drop_tail_and_reanchor(st, 2, audit_key)
    _log(st, 2, tag="forged")
    vc = st.verify_chain()
    assert vc["valid"] and vc["entries_checked"] == 5  # on-host guards miss it
    rep = _verifier(store, witness_key).verify(st)
    assert rep.failures == ["fork:index_4"], rep.failures  # seq-3 checkpoint still matches
    with pytest.raises(AnchorRefused):
        pub.publish_once()
    assert len(store) == 2  # never anchored the fork


def test_fork_checkpoint_tip_not_in_local_chain(tmp, store, audit_key, witness_key):
    st = _storage(tmp, audit_key)
    _log(st, 3)
    store.writer().append_checkpoint(_signed_cp(witness_key, 2, "ab" * 32, "cd" * 32))
    _assert_fails(_verifier(store, witness_key).verify(st), "fork:index_1")


def test_fork_two_checkpoints_same_index(tmp, store, audit_key, witness_key):
    st = _storage(tmp, audit_key)
    _log(st, 3)
    _publisher(st, store, witness_key).publish_once()
    store.writer().append_checkpoint(_signed_cp(witness_key, 3, "ab" * 32, "cd" * 32))
    _assert_fails(_verifier(store, witness_key).verify(st), "fork:conflicting_checkpoints@3")


def test_fork_running_hash_mismatch(tmp, store, audit_key, witness_key):
    st = _storage(tmp, audit_key)
    _log(st, 3)
    hashes = [r[0] for r in st.conn.execute("SELECT entry_hash FROM audit_log ORDER BY timestamp, rowid")]
    # Right tip, but the running hash commits to a different history.
    store.writer().append_checkpoint(
        _signed_cp(witness_key, 3, hashes[2], running_hash(["ee" * 32, hashes[1], hashes[2]])))
    _assert_fails(_verifier(store, witness_key).verify(st), "fork:running_hash@3")


# ---------------------------------------------------------------------------
# Rollback
# ---------------------------------------------------------------------------


def test_rollback_restore_db_and_local_anchor_from_backup(tmp, store, audit_key, witness_key):
    st = _storage(tmp, audit_key)
    pub = _publisher(st, store, witness_key)
    _log(st, 3)
    pub.publish_once()
    _backup(st, tmp / "snap.db")
    _log(st, 3)
    pub.publish_once()
    st = _restore(st, tmp / "snap.db", audit_key)
    vc = st.verify_chain()
    assert vc["valid"] and vc["anchor_ok"] and vc["entries_checked"] == 3  # on-host guards miss it
    rep = _verifier(store, witness_key).verify(st)
    assert rep.failures == ["rollback:restored_to_checkpoint_3<6"], rep.failures
    with pytest.raises(AnchorRefused):
        pub.publish_once()


def test_rollback_db_deleted_and_recreated_empty(tmp, store, audit_key, witness_key):
    st = _storage(tmp, audit_key)
    _log(st, 3)
    _publisher(st, store, witness_key).publish_once()
    db = st.db_path
    st.close()
    for suffix in ("", "-wal", "-shm", ".anchor"):
        if os.path.exists(db + suffix):
            os.remove(db + suffix)
    st = cg.AuditStorage(db, audit_key)
    assert st.verify_chain()["valid"]
    _assert_fails(_verifier(store, witness_key).verify(st), "rollback:local_empty<3")


# ---------------------------------------------------------------------------
# Truncated tail
# ---------------------------------------------------------------------------


def test_truncated_tail_with_local_reanchor(tmp, store, audit_key, witness_key):
    st = _storage(tmp, audit_key)
    _log(st, 6)
    _publisher(st, store, witness_key).publish_once()
    st = _drop_tail_and_reanchor(st, 2, audit_key)
    vc = st.verify_chain()
    assert vc["valid"] and vc["anchor_ok"] and vc["entries_checked"] == 4  # on-host guards miss it
    rep = _verifier(store, witness_key).verify(st)
    assert rep.failures == ["truncated_tail:4<6"], rep.failures


def test_truncated_tail_without_reanchor_reports_both(tmp, store, audit_key, witness_key):
    st = _storage(tmp, audit_key)
    _log(st, 6)
    _publisher(st, store, witness_key).publish_once()
    _sql(st.db_path, "DELETE FROM audit_log WHERE rowid IN "
                     "(SELECT rowid FROM audit_log ORDER BY rowid DESC LIMIT 2)")
    rep = _verifier(store, witness_key).verify(st)
    _assert_fails(rep, "truncated_tail:4<6")
    _assert_fails(rep, "local_anchor:truncated")


# ---------------------------------------------------------------------------
# Unreachable / garbage: fail closed
# ---------------------------------------------------------------------------


def test_unreachable_anchor_fails_closed(tmp, store, audit_key, witness_key):
    st = _storage(tmp, audit_key)
    _log(st, 3)
    _publisher(st, store, witness_key).publish_once()
    store.unreachable = True
    _assert_fails(_verifier(store, witness_key).verify(st), "anchor_unreachable:")
    # The publisher does not publish blind either.
    with pytest.raises(AnchorRefused):
        _publisher(st, store, witness_key).publish_once()


class _Raising:
    def fetch_checkpoints(self):
        raise RuntimeError("connection reset")


def test_reader_raising_anything_fails_closed(tmp, audit_key, witness_key):
    st = _storage(tmp, audit_key)
    _log(st, 1)
    rep = AnchorVerifier(_Raising(), witness_key.verify, LOG_ID, allow_empty=True).verify(st)
    _assert_fails(rep, "anchor_unreachable:RuntimeError")


def test_empty_anchor_with_rows_fails_unless_bootstrapping(tmp, store, audit_key, witness_key):
    st = _storage(tmp, audit_key)
    _log(st, 2)
    _assert_fails(_verifier(store, witness_key).verify(st), "anchor_empty")
    assert _verifier(store, witness_key, allow_empty=True).verify(st).ok


def _garbage_cases(witness_key, attacker_key, tip, run):
    good = Checkpoint(LOG_ID, 3, tip, run, 1.0)
    return {
        "not_json": [b"\x00\xffnot json"],
        "empty_bytes": [b""],
        "html_error_page": [b"<html>502 Bad Gateway</html>"],
        "json_list": [b"[1,2,3]"],
        "missing_signature": [b'{"checkpoint": {}}'],
        "missing_fields": [_signed_cp_raw(witness_key, {"v": 1, "log_id": LOG_ID, "seq": 3})],
        "seq_bool": [_signed_cp_raw(witness_key, {**good.body(), "seq": True})],
        "seq_string": [_signed_cp_raw(witness_key, {**good.body(), "seq": "3"})],
        "tip_not_hex": [_signed_cp_raw(witness_key, {**good.body(), "tip_hash": "Z" * 64})],
        "bad_b64_signature": [b'{"checkpoint":' + _json(good.body()) + b',"signature":"!!"}'],
        "signed_by_attacker": [good.encode(attacker_key.sign)],
        "wrong_log_id": [Checkpoint("tenant-b/audit.db", 3, tip, run, 1.0).encode(witness_key.sign)],
        "not_bytes": ["a string"],
        "response_not_list": None,  # handled below
    }


def _json(obj) -> bytes:
    import json
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def _signed_cp_raw(key, body: dict) -> bytes:
    import base64
    payload = _json(body)
    return _json({"checkpoint": body, "signature": base64.b64encode(key.sign(payload)).decode()})


@pytest.mark.parametrize("case", [
    "not_json", "empty_bytes", "html_error_page", "json_list", "missing_signature",
    "missing_fields", "seq_bool", "seq_string", "tip_not_hex", "bad_b64_signature",
    "signed_by_attacker", "wrong_log_id", "not_bytes", "response_not_list",
])
def test_garbage_from_anchor_fails_closed(case, tmp, store, audit_key, witness_key):
    attacker = cg.CryptoEngine(private_key_path=None)
    st = _storage(tmp, audit_key)
    _log(st, 3)
    hashes = [r[0] for r in st.conn.execute("SELECT entry_hash FROM audit_log ORDER BY timestamp, rowid")]
    cases = _garbage_cases(witness_key, attacker, hashes[2], running_hash(hashes))
    store.forced_response = {"rows": 3} if case == "response_not_list" else cases[case]
    rep = _verifier(store, witness_key, allow_empty=True).verify(st)
    _assert_fails(rep, "anchor_garbage:")


def test_non_monotonic_checkpoints_fail(tmp, store, audit_key, witness_key):
    st = _storage(tmp, audit_key)
    _log(st, 3)
    hashes = [r[0] for r in st.conn.execute("SELECT entry_hash FROM audit_log ORDER BY timestamp, rowid")]
    w = store.writer()
    w.append_checkpoint(_signed_cp(witness_key, 3, hashes[2], running_hash(hashes)))
    w.append_checkpoint(_signed_cp(witness_key, 2, hashes[1], running_hash(hashes, 2)))
    _assert_fails(_verifier(store, witness_key).verify(st), "anchor_garbage:non_monotonic")


# ---------------------------------------------------------------------------
# Real backend: git ref on an append-only remote
# ---------------------------------------------------------------------------

needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
REF = "refs/heads/audit-anchor/tenant-a"


def _git(*args, cwd=None, check=True):
    env = dict(os.environ, GIT_AUTHOR_NAME="x", GIT_AUTHOR_EMAIL="x@invalid",
               GIT_COMMITTER_NAME="x", GIT_COMMITTER_EMAIL="x@invalid")
    return subprocess.run(["git", *args], cwd=cwd, capture_output=True, env=env, check=check)


def _append_only_remote(tmp: Path) -> str:
    remote = str(tmp / "anchor.git")
    _git("init", "-q", "--bare", remote)
    _git("config", "receive.denyNonFastForwards", "true", cwd=remote)
    _git("config", "receive.denyDeletes", "true", cwd=remote)
    return remote


@needs_git
def test_git_backend_happy_path_and_append_only(tmp, audit_key, witness_key):
    remote = _append_only_remote(tmp)
    st = _storage(tmp, audit_key)
    w, r = GitRefAnchorWriter(remote, REF), GitRefAnchorReader(remote, REF)
    pub = AnchorPublisher(st, w, r, witness_key.sign, witness_key.verify, LOG_ID)
    assert r.fetch_checkpoints() == []
    _log(st, 2)
    pub.publish_once()
    _log(st, 2)
    pub.publish_once()
    rep = AnchorVerifier(r, witness_key.verify, LOG_ID).verify(st)
    assert rep.ok and rep.checkpoints_checked == 2 and rep.anchored_seq == 4, rep
    # Rewriting the ref (force push of an unrelated history) and deleting it
    # are refused by the remote's configuration.
    work = str(tmp / "attacker.git")
    _git("init", "-q", "--bare", work)
    blob = subprocess.run(["git", "hash-object", "-w", "--stdin"], cwd=work, input=b"{}",
                          capture_output=True, check=True).stdout.decode().strip()
    tree = subprocess.run(["git", "mktree"], cwd=work, input=f"100644 blob {blob}\tcheckpoint.json\n".encode(),
                          capture_output=True, check=True).stdout.decode().strip()
    commit = _git("commit-tree", tree, "-m", "rewrite", cwd=work).stdout.decode().strip()
    assert _git("push", "--force", remote, f"{commit}:{REF}", cwd=work, check=False).returncode != 0
    assert _git("push", remote, f":{REF}", cwd=work, check=False).returncode != 0
    assert AnchorVerifier(r, witness_key.verify, LOG_ID).verify(st).ok


@needs_git
def test_git_backend_detects_rollback(tmp, audit_key, witness_key):
    remote = _append_only_remote(tmp)
    st = _storage(tmp, audit_key)
    w, r = GitRefAnchorWriter(remote, REF), GitRefAnchorReader(remote, REF)
    pub = AnchorPublisher(st, w, r, witness_key.sign, witness_key.verify, LOG_ID)
    _log(st, 3)
    pub.publish_once()
    _backup(st, tmp / "snap.db")
    _log(st, 3)
    pub.publish_once()
    st = _restore(st, tmp / "snap.db", audit_key)
    _assert_fails(AnchorVerifier(r, witness_key.verify, LOG_ID).verify(st), "rollback:")


@needs_git
def test_git_backend_unreachable_remote_fails_closed(tmp, audit_key, witness_key):
    st = _storage(tmp, audit_key)
    _log(st, 1)
    r = GitRefAnchorReader(str(tmp / "does-not-exist.git"), REF)
    with pytest.raises(AnchorUnavailable):
        r.fetch_checkpoints()
    rep = AnchorVerifier(r, witness_key.verify, LOG_ID, allow_empty=True).verify(st)
    _assert_fails(rep, "anchor_unreachable:git:")


def test_git_backend_timeout_fails_closed(tmp, audit_key, witness_key):
    hang = tmp / "hanging-git"
    hang.write_text("#!/bin/sh\nsleep 30\n")
    hang.chmod(hang.stat().st_mode | stat.S_IXUSR)
    st = _storage(tmp, audit_key)
    _log(st, 1)
    r = GitRefAnchorReader("https://anchor.invalid/x.git", REF, timeout=0.5, git=str(hang))
    t0 = time.time()
    rep = AnchorVerifier(r, witness_key.verify, LOG_ID, allow_empty=True).verify(st)
    assert time.time() - t0 < 10
    _assert_fails(rep, "anchor_unreachable:git:timeout")


def test_git_missing_binary_fails_closed(tmp, audit_key, witness_key):
    st = _storage(tmp, audit_key)
    _log(st, 1)
    r = GitRefAnchorReader("x", REF, git=str(tmp / "no-such-git"))
    _assert_fails(AnchorVerifier(r, witness_key.verify, LOG_ID, allow_empty=True).verify(st),
                  "anchor_unreachable:git:oserror")

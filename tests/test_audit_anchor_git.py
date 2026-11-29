"""Git-branch anchor sink, ported from Universe's #46 (feat/audit-offbox-anchor,
3b888ef): one commit per anchor on a protected branch, pushed without force.
Weakest real sink: it helps only if someone else holds the account and branch
protection is on. Plus #46's mixed v1/v2 legacy-chain tests."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import sqlite3
import stat
import subprocess
import time
import uuid
from pathlib import Path

import certified_governance_unified as cg
import pytest

from governed_stack import audit_anchor as aa
from governed_stack.anchor_key import AnchorPublicKey, AnchorSigningKey
from governed_stack.key_providers import LocalPEMKeyProvider
from governed_stack.remote_signer import PublicKeyOnlyProvider

needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
REF = "refs/heads/audit-anchor/tenant-a"


@pytest.fixture(scope="module")
def audit_key():
    return LocalPEMKeyProvider()


@pytest.fixture(scope="module")
def anchor_key():
    return AnchorSigningKey.generate()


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


def _log(db: Path, key, n: int, tag: str = "a") -> None:
    st = cg.AuditStorage(str(db), cg.CryptoEngine(provider=key))
    for i in range(n):
        st.log_decision({"action": "ping", "tag": tag, "n": i}, "ALLOW", "ok", 1.0, 0.0, 0.0, [])
    st.close()


def _publisher(db, sink, anchor_key, audit_key):
    return aa.AnchorPublisher(str(db), sink, anchor_key,
                              PublicKeyOnlyProvider(audit_key.public_pem), chain_id="c1")


def _verify(db, sink, anchor_key, audit_key, **kw):
    return aa.verify_with_sink(str(db), sink, anchor_verifier=AnchorPublicKey(anchor_key.public_pem),
                               audit_verifier=PublicKeyOnlyProvider(audit_key.public_pem),
                               chain_id="c1", **kw)


def _has(res, prefix):
    return any(r.startswith(prefix) for r in res["reasons"])


def test_git_ref_must_be_a_branch_ref():
    with pytest.raises(ValueError):
        aa.GitRefAnchorWriter("x", "refs/haven/audit-anchor/a")


@needs_git
def test_git_sink_happy_path_and_append_only(tmp_path, audit_key, anchor_key):
    remote = _append_only_remote(tmp_path)
    sink = aa.GitRefAnchorSink(remote, REF)
    db = tmp_path / "audit.db"
    assert sink.read_all() == []
    _log(db, audit_key, 2)
    pub = _publisher(db, sink, anchor_key, audit_key)
    pub.publish()
    _log(db, audit_key, 2, "b")
    pub.publish()
    res = _verify(db, sink, anchor_key, audit_key)
    assert res["valid"] and res["anchors_checked"] == 2, res
    work = str(tmp_path / "attacker.git")
    _git("init", "-q", "--bare", work)
    blob = subprocess.run(["git", "hash-object", "-w", "--stdin"], cwd=work, input=b"{}",
                          capture_output=True, check=True).stdout.decode().strip()
    tree = subprocess.run(["git", "mktree"], cwd=work, input=f"100644 blob {blob}\tcheckpoint.json\n".encode(),
                          capture_output=True, check=True).stdout.decode().strip()
    commit = _git("commit-tree", tree, "-m", "rewrite", cwd=work).stdout.decode().strip()
    assert _git("push", "--force", remote, f"{commit}:{REF}", cwd=work, check=False).returncode != 0
    assert _git("push", remote, f":{REF}", cwd=work, check=False).returncode != 0
    assert _verify(db, sink, anchor_key, audit_key)["valid"]


@needs_git
def test_git_sink_detects_rollback(tmp_path, audit_key, anchor_key):
    sink = aa.GitRefAnchorSink(_append_only_remote(tmp_path), REF)
    db = tmp_path / "audit.db"
    _log(db, audit_key, 3)
    pub = _publisher(db, sink, anchor_key, audit_key)
    pub.publish()
    shutil.copy(db, tmp_path / "snap.db")
    shutil.copy(str(db) + ".anchor", tmp_path / "snap.db.anchor")
    _log(db, audit_key, 3, "b")
    pub.publish()
    for suf in ("", "-wal", "-shm", ".anchor"):
        if os.path.exists(str(db) + suf):
            os.remove(str(db) + suf)
    shutil.copy(tmp_path / "snap.db", db)
    shutil.copy(tmp_path / "snap.db.anchor", str(db) + ".anchor")
    res = _verify(db, sink, anchor_key, audit_key)
    assert not res["valid"] and _has(res, "rollback:")


@needs_git
def test_git_sink_unreachable_remote_fails_closed(tmp_path, audit_key, anchor_key):
    db = tmp_path / "audit.db"
    _log(db, audit_key, 1)
    sink = aa.GitRefAnchorSink(str(tmp_path / "does-not-exist.git"), REF)
    with pytest.raises(aa.AnchorUnavailable):
        sink.read_all()
    assert _has(_verify(db, sink, anchor_key, audit_key), "anchor_store_unreachable:git:")


def test_git_sink_timeout_fails_closed(tmp_path, audit_key, anchor_key):
    hang = tmp_path / "hanging-git"
    hang.write_text("#!/bin/sh\nexec sleep 30\n")  # exec: no orphan holding the pipe
    hang.chmod(hang.stat().st_mode | stat.S_IXUSR)
    db = tmp_path / "audit.db"
    _log(db, audit_key, 1)
    sink = aa.GitRefAnchorSink("https://anchor.invalid/x.git", REF, timeout=0.5, git=str(hang))
    t0 = time.time()
    res = _verify(db, sink, anchor_key, audit_key)
    assert time.time() - t0 < 10
    assert not res["valid"] and _has(res, "anchor_store_unreachable:git:timeout")


def test_git_missing_binary_fails_closed(tmp_path, audit_key, anchor_key):
    db = tmp_path / "audit.db"
    _log(db, audit_key, 1)
    sink = aa.GitRefAnchorSink("x", REF, git=str(tmp_path / "no-such-git"))
    assert _has(_verify(db, sink, anchor_key, audit_key), "anchor_store_unreachable:git:oserror")


# --- #46: mixed v1 (legacy) / v2 chains (per-row handling in verify_chain) ----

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


def _mixed(tmp_path, audit_key, anchor_key):
    db = tmp_path / "audit.db"
    _legacy_v1_db(str(db), audit_key, 3)
    sink = aa.LocalAppendOnlyFileSink(str(tmp_path / "a.jsonl"))
    _log(db, audit_key, 0)  # open once: migrates legacy rows to hash_schema=1
    pub = _publisher(db, sink, anchor_key, audit_key)
    pub.publish()
    _log(db, audit_key, 3)
    pub.publish()
    c = sqlite3.connect(db)
    assert [r[0] for r in c.execute("SELECT hash_schema FROM audit_log ORDER BY timestamp, rowid")] == [1, 1, 1, 2, 2, 2]
    c.close()
    return db, sink


def _sql(db, q):
    c = sqlite3.connect(db)
    c.execute(q)
    c.commit()
    c.close()


def test_mixed_v1_v2_chain_passes(tmp_path, audit_key, anchor_key):
    db, sink = _mixed(tmp_path, audit_key, anchor_key)
    res = _verify(db, sink, anchor_key, audit_key)
    assert res["valid"] and res["row_count"] == 6 and res["anchors_checked"] == 2, res


@pytest.mark.parametrize("stmt", [
    "UPDATE audit_log SET decision='BLOCK' WHERE rowid=2",
    "UPDATE audit_log SET result='forged' WHERE rowid=1",
    "UPDATE audit_log SET hash_schema=2 WHERE rowid=3",
])
def test_tampered_v1_row_in_mixed_chain_fails(stmt, tmp_path, audit_key, anchor_key):
    db, sink = _mixed(tmp_path, audit_key, anchor_key)
    _sql(db, stmt)
    res = _verify(db, sink, anchor_key, audit_key)
    assert not res["valid"] and _has(res, "rows_invalid:"), res


def test_v1_row_metadata_edit_is_accepted_residual(tmp_path, audit_key, anchor_key):
    db, sink = _mixed(tmp_path, audit_key, anchor_key)
    _sql(db, "UPDATE audit_log SET metadata='{\"m\":99}' WHERE rowid=1")
    assert _verify(db, sink, anchor_key, audit_key)["valid"]

"""Verifier-side monotonic state (anchor_state) and the audit_anchor.py CLI/cron
entry points.

The scenarios here all end in a world where EVERY local file is internally
consistent but old or forked (anchor store, audit DB, #35 anchor): without the
state file the verifier says valid; with it, it fails. Each such test first
asserts the "valid without state" half, so it fails if the state check is removed.
"""
from __future__ import annotations

import json
import os
import shutil
import sqlite3
import stat
import subprocess
import sys
from pathlib import Path

import pytest

import certified_governance_unified as cg
from governed_stack import audit_anchor as aa
from governed_stack.anchor_key import AnchorPublicKey, AnchorSigningKey
from governed_stack.anchor_state import (
    AnchorStateError,
    AnchorStateStore,
    VerifiedCheckpoint,
    make_checkpoint,
)
from governed_stack.key_providers import LocalPEMKeyProvider
from governed_stack.remote_signer import PublicKeyOnlyProvider

ROOT = Path(__file__).resolve().parents[1]
needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
REF = "refs/heads/audit-anchor/prod"


@pytest.fixture(scope="module")
def audit_key():
    return LocalPEMKeyProvider()


@pytest.fixture(scope="module")
def anchor_key():
    return AnchorSigningKey.generate()


class Clock:
    def __init__(self, t: float = 1_800_000_000.0):
        self.t = t

    def __call__(self) -> float:
        self.t += 1.0
        return self.t


def _log(db: Path, key, n: int, tag: str = "a") -> None:
    st = cg.AuditStorage(str(db), cg.CryptoEngine(provider=key))
    for i in range(n):
        st.log_decision({"action": "ping", "tag": tag, "n": i}, "ALLOW", "ok", 1.0, 0.0, 0.0, [])
    st.close()


def _publisher(db, sink, anchor_key, audit_key):
    return aa.AnchorPublisher(str(db), sink, anchor_key, PublicKeyOnlyProvider(audit_key.public_pem),
                              chain_id="c1", clock=Clock())


def _verify(db, sink, anchor_key, audit_key, state=None, **kw):
    return aa.verify_with_sink(
        str(db), sink, anchor_verifier=AnchorPublicKey(anchor_key.public_pem),
        audit_verifier=PublicKeyOnlyProvider(audit_key.public_pem), chain_id="c1",
        state=state, **kw)


def _has(res, prefix):
    return any(r.startswith(prefix) for r in res["reasons"])


def _swap_db(db: Path, src: Path) -> None:
    for suf in ("", "-wal", "-shm", ".anchor"):
        if os.path.exists(str(db) + suf):
            os.remove(str(db) + suf)
    shutil.copy(src, db)
    if os.path.exists(str(src) + ".anchor"):
        shutil.copy(str(src) + ".anchor", str(db) + ".anchor")


def _store(tmp_path, init=False):
    return AnchorStateStore(str(tmp_path / "vstate" / "state.json"), allow_create=init)


@pytest.fixture()
def world(tmp_path, audit_key, anchor_key):
    """3 rows anchored, verified once with state (initialised), then a backup of
    everything, then 3 more rows anchored and verified again (state advances)."""
    db = tmp_path / "audit.db"
    _log(db, audit_key, 3)
    sink = aa.LocalAppendOnlyFileSink(str(tmp_path / "anchors.jsonl"))
    pub = _publisher(db, sink, anchor_key, audit_key)
    pub.publish()
    old = tmp_path / "old"
    old.mkdir()
    shutil.copy(db, old / "audit.db")
    shutil.copy(str(db) + ".anchor", old / "audit.db.anchor")
    shutil.copy(tmp_path / "anchors.jsonl", old / "anchors.jsonl")
    _log(db, audit_key, 3, "b")
    pub.publish()
    res = _verify(db, sink, anchor_key, audit_key, state=_store(tmp_path, init=True))
    assert res["valid"] and res["state_check"] == "initialised", res
    return db, sink, old


# --- first run / initialisation -------------------------------------------


def test_missing_state_file_fails_closed_unless_init(tmp_path, audit_key, anchor_key):
    db = tmp_path / "audit.db"
    _log(db, audit_key, 2)
    sink = aa.LocalAppendOnlyFileSink(str(tmp_path / "a.jsonl"))
    _publisher(db, sink, anchor_key, audit_key).publish()
    assert _verify(db, sink, anchor_key, audit_key)["state_check"] == "not_configured"
    st = _store(tmp_path)
    res = _verify(db, sink, anchor_key, audit_key, state=st)
    assert not res["valid"] and _has(res, "state_missing") and res["state_check"] == "failed"
    assert not os.path.exists(st.path)  # a failed run creates nothing
    st_init = _store(tmp_path, init=True)
    res = _verify(db, sink, anchor_key, audit_key, state=st_init)
    assert res["valid"] and res["state_check"] == "initialised"
    assert stat.S_IMODE(os.stat(st.path).st_mode) == 0o600
    # Deleting the file later is NOT a reset: it fails again.
    os.remove(st.path)
    assert _has(_verify(db, sink, anchor_key, audit_key, state=st), "state_missing")


def test_state_advances_and_never_goes_backwards(tmp_path, audit_key, anchor_key):
    db = tmp_path / "audit.db"
    _log(db, audit_key, 2)
    sink = aa.LocalAppendOnlyFileSink(str(tmp_path / "a.jsonl"))
    pub = _publisher(db, sink, anchor_key, audit_key)
    pub.publish()
    st = _store(tmp_path, init=True)
    assert _verify(db, sink, anchor_key, audit_key, state=st)["state_check"] == "initialised"
    _log(db, audit_key, 2, "b")
    pub.publish()
    res = _verify(db, sink, anchor_key, audit_key, state=st)
    assert res["valid"] and res["state_check"] == "ok"
    assert st.load().row_count == 4 and st.load().anchors_checked == 2
    # A concurrent verifier that only saw the older state must not lower the file.
    older = make_checkpoint(chain_id="c1", hashes=["a" * 64] * 2, anchor_digests=["b" * 64],
                            rekor_log_index=None)
    st.commit(older)
    assert st.load().row_count == 4


def test_commit_refuses_fork_and_chain_mismatch(tmp_path):
    st = _store(tmp_path, init=True)
    st.commit(make_checkpoint(chain_id="c1", hashes=["a" * 64, "b" * 64], anchor_digests=["c" * 64],
                              rekor_log_index=None))
    with pytest.raises(AnchorStateError, match="fork_on_commit"):
        st.commit(make_checkpoint(chain_id="c1", hashes=["a" * 64, "d" * 64], anchor_digests=["c" * 64],
                                  rekor_log_index=None))
    with pytest.raises(AnchorStateError, match="chain_id_mismatch_on_commit"):
        st.commit(make_checkpoint(chain_id="other", hashes=["a" * 64] * 3, anchor_digests=["c" * 64],
                                  rekor_log_index=None))


# --- the rollbacks this exists for -----------------------------------------


def test_anchor_store_and_db_rolled_back_together(world, tmp_path, audit_key, anchor_key):
    db, sink, old = world
    # Attacker restores the old DB, its #35 anchor AND the old anchor store.
    _swap_db(db, old / "audit.db")
    shutil.copy(old / "anchors.jsonl", tmp_path / "anchors.jsonl")
    # Everything is self-consistent and old: no per-run check can see it...
    assert _verify(db, sink, anchor_key, audit_key)["valid"]
    # ...the verifier's own memory can.
    res = _verify(db, sink, anchor_key, audit_key, state=_store(tmp_path))
    assert not res["valid"]
    assert _has(res, "state_rollback:rows_fewer:3<6") and _has(res, "state_rollback:anchors_fewer:1<2")
    assert res["state_check"] == "failed"


@needs_git
def test_git_anchor_branch_force_pushed_back(tmp_path, audit_key, anchor_key):
    remote = tmp_path / "anchor.git"
    subprocess.run(["git", "init", "-q", "--bare", str(remote)], check=True)
    sink = aa.GitRefAnchorSink(str(remote), REF)
    db = tmp_path / "audit.db"
    _log(db, audit_key, 3)
    pub = _publisher(db, sink, anchor_key, audit_key)
    pub.publish()
    old = tmp_path / "old"
    old.mkdir()
    shutil.copy(db, old / "audit.db")
    shutil.copy(str(db) + ".anchor", old / "audit.db.anchor")
    shutil.copytree(remote, tmp_path / "remote-backup.git")
    _log(db, audit_key, 3, "b")
    pub.publish()
    assert _verify(db, sink, anchor_key, audit_key, state=_store(tmp_path, init=True))["valid"]
    # The operator-controlled remote (no branch protection) is rewound with the DB.
    shutil.rmtree(remote)
    shutil.copytree(tmp_path / "remote-backup.git", remote)
    _swap_db(db, old / "audit.db")
    assert _verify(db, sink, anchor_key, audit_key)["valid"]
    res = _verify(db, sink, anchor_key, audit_key, state=_store(tmp_path))
    assert not res["valid"] and _has(res, "state_rollback:rows_fewer")


def test_fork_with_valid_anchors_from_a_compromised_anchor_key(world, tmp_path, audit_key, anchor_key):
    db, _sink, _old = world
    # Same length, different history, anchored by a sink that is internally valid.
    (tmp_path / "fork").mkdir()
    fork_db = tmp_path / "fork" / "audit.db"  # the #35 anchor is bound to the file name
    _log(fork_db, audit_key, 3, "evil")
    fork_sink = aa.LocalAppendOnlyFileSink(str(tmp_path / "fork-anchors.jsonl"))
    fork_pub = _publisher(fork_db, fork_sink, anchor_key, audit_key)
    fork_pub.publish()
    _log(fork_db, audit_key, 3, "evil2")
    fork_pub.publish()
    _swap_db(db, fork_db)
    assert _verify(db, fork_sink, anchor_key, audit_key)["valid"]
    res = _verify(db, fork_sink, anchor_key, audit_key, state=_store(tmp_path))
    assert not res["valid"] and _has(res, "state_fork:head_not_in_chain")


def test_state_unchanged_after_a_failed_run(world, tmp_path, audit_key, anchor_key):
    db, sink, _old = world
    st = _store(tmp_path)
    before = Path(st.path).read_bytes()
    c = sqlite3.connect(db)
    c.execute("UPDATE audit_log SET metadata='{\"forged\":true}' WHERE rowid=2")
    c.commit()
    c.close()
    res = _verify(db, sink, anchor_key, audit_key, state=st)
    assert not res["valid"] and _has(res, "rows_invalid") and res["state_check"] == "not_updated"
    assert Path(st.path).read_bytes() == before


def test_unreachable_store_fails_closed_and_leaves_state(world, tmp_path, audit_key, anchor_key):
    db, _sink, _old = world
    st = _store(tmp_path)
    before = Path(st.path).read_bytes()
    dead = aa.GitRefAnchorSink(str(tmp_path / "nope.git"), REF)
    res = _verify(db, dead, anchor_key, audit_key, state=st)
    assert not res["valid"] and _has(res, "anchor_store_unreachable") and res["state_check"] == "not_updated"
    assert Path(st.path).read_bytes() == before


# --- an untrustworthy state file is a failure -------------------------------


def _bad_files(good: bytes):
    doc = json.loads(good)
    yield "not_json", b"{nope"
    yield "bad_fields", json.dumps({"v": 1}).encode()
    yield "checksum_mismatch", json.dumps({**doc, "row_count": 1}).encode()
    yield "unknown_version", json.dumps({**doc, "v": 2}).encode()
    yield "bad_fields", json.dumps({**doc, "extra": 1}).encode()


def test_corrupt_state_fails_closed(world, tmp_path, audit_key, anchor_key):
    db, sink, _old = world
    st = _store(tmp_path)
    good = Path(st.path).read_bytes()
    for why, raw in _bad_files(good):
        Path(st.path).write_bytes(raw)
        os.chmod(st.path, 0o600)
        res = _verify(db, sink, anchor_key, audit_key, state=st)
        assert not res["valid"] and _has(res, f"state_corrupt:{why}"), (why, res["reasons"])
    Path(st.path).write_bytes(good)
    os.chmod(st.path, 0o600)
    assert _verify(db, sink, anchor_key, audit_key, state=st)["valid"]


def test_group_or_world_writable_state_fails_closed(world, tmp_path, audit_key, anchor_key):
    db, sink, _old = world
    st = _store(tmp_path)
    os.chmod(st.path, 0o660)
    res = _verify(db, sink, anchor_key, audit_key, state=st)
    assert not res["valid"] and _has(res, "state_corrupt:writable_by_group_or_others")


def test_state_path_that_is_a_directory_fails_closed(tmp_path, audit_key, anchor_key):
    db = tmp_path / "audit.db"
    _log(db, audit_key, 1)
    sink = aa.LocalAppendOnlyFileSink(str(tmp_path / "a.jsonl"))
    _publisher(db, sink, anchor_key, audit_key).publish()
    d = tmp_path / "statedir"
    d.mkdir()
    res = _verify(db, sink, anchor_key, audit_key, state=AnchorStateStore(str(d), allow_create=True))
    assert not res["valid"] and _has(res, "state_corrupt:not_a_regular_file")


def test_state_for_another_chain_fails_closed(world, tmp_path, audit_key, anchor_key):
    db, sink, _old = world
    res = aa.verify_with_sink(
        str(db), sink, anchor_verifier=AnchorPublicKey(anchor_key.public_pem),
        audit_verifier=PublicKeyOnlyProvider(audit_key.public_pem), chain_id="c1",
        state=_store(tmp_path))
    assert res["valid"]
    other = AnchorStateStore(_store(tmp_path).path)
    saved = other.load()
    assert saved is not None
    assert other.problems(saved, chain_id="c2", hashes=[], anchor_digests=[],
                          rekor_log_index=None) == [f"state_chain_id_mismatch:c1!=c2"]


def test_rekor_index_going_down_or_vanishing_fails():
    st = AnchorStateStore("/nonexistent/x")
    saved = VerifiedCheckpoint("c1", 1, "a" * 64, 1, "b" * 64, 100, 1.0)
    kw = dict(chain_id="c1", hashes=["a" * 64], anchor_digests=["b" * 64])
    assert st.problems(saved, rekor_log_index=100, **kw) == []
    assert st.problems(saved, rekor_log_index=101, **kw) == []
    assert st.problems(saved, rekor_log_index=99, **kw) == ["state_rollback:rekor_index_lower:99<100"]
    assert st.problems(saved, rekor_log_index=None, **kw) == ["state_rollback:rekor_index_lower:None<100"]


# --- CLI / cron entry point -------------------------------------------------


def _cli(*args, env_extra=None):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GOVERNANCE_ANCHOR")}
    env.update(env_extra or {})
    return subprocess.run([sys.executable, str(ROOT / "scripts" / "audit_anchor.py"), *args],
                          capture_output=True, text=True, cwd=ROOT, env=env)


@pytest.fixture()
def cli_env(tmp_path, audit_key):
    k = AnchorSigningKey.generate()
    (tmp_path / "anchor.pem").write_bytes(k.private_pem())
    (tmp_path / "anchor_pub.pem").write_bytes(k.public_pem)
    (tmp_path / "audit_pub.pem").write_bytes(audit_key.public_pem)
    db = tmp_path / "audit.db"
    _log(db, audit_key, 3)
    return db, {"GOVERNANCE_ANCHOR_SIGNING_KEY_FILE": str(tmp_path / "anchor.pem")}


def _cli_args(tmp_path, db, remote):
    common = ["--db", str(db), "--sink-git", str(remote), "--git-ref", REF,
              "--audit-pubkey", str(tmp_path / "audit_pub.pem")]
    ver = ["verify", *common, "--anchor-pubkey", str(tmp_path / "anchor_pub.pem"),
           "--state-file", str(tmp_path / "v" / "state.json")]
    return common, ver


@needs_git
def test_cli_git_sink_publish_verify_state_and_rollback(tmp_path, cli_env, audit_key):
    db, env = cli_env
    remote = tmp_path / "anchor.git"
    subprocess.run(["git", "init", "-q", "--bare", str(remote)], check=True)
    common, ver = _cli_args(tmp_path, db, remote)
    r = _cli("publish", *common, env_extra=env)
    assert r.returncode == 0, r.stdout + r.stderr
    r = _cli(*ver, "--json")  # no --init-state: fail closed
    assert r.returncode == 1 and "state_missing" in r.stdout
    r = _cli(*ver, "--init-state", "--json")
    assert r.returncode == 0 and '"state_check": "initialised"' in r.stdout, r.stdout + r.stderr
    old = tmp_path / "old"
    old.mkdir()
    shutil.copy(db, old / "audit.db")
    shutil.copy(str(db) + ".anchor", old / "audit.db.anchor")
    shutil.copytree(remote, tmp_path / "bak.git")
    _log(db, audit_key, 2, "b")
    assert _cli("publish", *common, env_extra=env).returncode == 0
    r = _cli(*ver)
    assert r.returncode == 0 and "OK" in r.stdout, r.stdout + r.stderr
    # Roll back the git remote and the DB together.
    shutil.rmtree(remote)
    shutil.copytree(tmp_path / "bak.git", remote)
    _swap_db(db, old / "audit.db")
    no_state = [a for a in ver[:-2]]  # same command without --state-file
    r = _cli(*no_state)
    assert r.returncode == 0, "without state the rolled-back world looks valid: " + r.stdout
    r = _cli(*ver, "--json")
    assert r.returncode == 1 and "state_rollback:rows_fewer" in r.stdout, r.stdout + r.stderr


@needs_git
def test_cli_unreachable_remote_fails_closed_for_publish_and_verify(tmp_path, cli_env):
    db, env = cli_env
    common, ver = _cli_args(tmp_path, db, tmp_path / "does-not-exist.git")
    r = _cli("publish", *common, env_extra=env)
    assert r.returncode == 1 and "FAIL" in r.stdout, r.stdout + r.stderr
    r = _cli(*ver, "--init-state", "--json")
    assert r.returncode == 1 and "anchor_store_unreachable" in r.stdout
    assert not (tmp_path / "v" / "state.json").exists()


def test_cli_usage_errors_exit_2(tmp_path, cli_env):
    db, _ = cli_env
    base = ["--db", str(db), "--audit-pubkey", str(tmp_path / "audit_pub.pem")]
    assert _cli("publish", *base, "--sink-git", "x").returncode == 2  # no --git-ref
    r = _cli("verify", *base, "--sink-file", str(tmp_path / "a.jsonl"),
             "--anchor-pubkey", str(tmp_path / "anchor_pub.pem"), "--init-state")
    assert r.returncode == 2  # --init-state without --state-file


def test_cli_state_with_file_sink_and_deleted_state_is_not_a_reset(tmp_path, cli_env):
    db, env = cli_env
    sinkf = tmp_path / "a.jsonl"
    common = ["--db", str(db), "--sink-file", str(sinkf), "--audit-pubkey", str(tmp_path / "audit_pub.pem")]
    ver = ["verify", *common, "--anchor-pubkey", str(tmp_path / "anchor_pub.pem"),
           "--state-file", str(tmp_path / "state.json")]
    assert _cli("publish", *common, env_extra=env).returncode == 0
    assert _cli(*ver, "--init-state").returncode == 0
    assert _cli(*ver).returncode == 0
    os.remove(tmp_path / "state.json")
    r = _cli(*ver)
    assert r.returncode == 1 and "state_missing" in r.stdout


# --- scheduling templates ---------------------------------------------------

DEPLOY = ROOT / "deploy" / "audit-anchor"


def test_scheduling_templates_do_not_swallow_failures_and_use_state():
    for name in ("audit-anchor-publish.service", "audit-anchor-verify.service"):
        text = (DEPLOY / name).read_text()
        assert "OnFailure=" in text
        assert "ExecStart=/" in text and "ExecStart=-" not in text
        assert "|| true" not in text
    verify = (DEPLOY / "audit-anchor-verify.service").read_text()
    assert "--state-file" in verify and "--rekor-fetch-reference" in verify
    exec_lines = " ".join(ln for ln in verify.splitlines() if not ln.startswith("#"))
    assert "--offline" not in exec_lines and "--init-state" not in exec_lines
    cron = (DEPLOY / "crontab.example").read_text()
    assert "|| true" not in cron and "--state-file" in cron
    for t in ("audit-anchor-publish.timer", "audit-anchor-verify.timer"):
        assert "OnUnitActiveSec=" in (DEPLOY / t).read_text()


# --- mutation cases for this change ------------------------------------------


def test_every_anchor_state_mutation_case_applies_exactly_once():
    sys.path.insert(0, str(ROOT / "scripts"))
    import mutation_check as mc
    from mutation_cases_anchor_state import CASES

    ids = [c["id"] for c in CASES]
    assert len(ids) == len(set(ids)) and len(ids) >= 13
    assert {c["id"] for c in CASES} <= {c.id for c in mc.load_cases()}
    for c in map(lambda d: mc.Case(**d), CASES):
        text = (ROOT / c.file).read_text(encoding="utf-8")
        assert mc.apply(text, c.patches, c.id) != text, c.id
        assert c.tests, c.id

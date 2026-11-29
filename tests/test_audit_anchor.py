"""Off-box audit anchoring: publisher, verifier and remote-signer seam.

Tamper scenarios an agent with box access (audit DB + local audit key) can
attempt: rewrite + re-sign history, edit a row, truncate, roll back, fork,
append forged rows, forge / delete anchors, take the anchor store offline.
Each must make the verifier fail closed with an explicit reason."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import urllib.error
from pathlib import Path

import pytest

import certified_governance_unified as cg
from governed_stack import audit_anchor as aa
from governed_stack.anchor_key import AnchorPublicKey, AnchorSigningKey, RemoteAnchorSigner
from governed_stack.key_providers import LocalPEMKeyProvider, resolve_signing_key_provider
from governed_stack.remote_signer import (
    HttpsRemoteSignerTransport,
    PublicKeyOnlyProvider,
    RemoteSignerError,
    RemoteSignerKeyProvider,
)

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def audit_key():
    return LocalPEMKeyProvider()  # the agent-box key (attacker has it)


@pytest.fixture(scope="module")
def anchor_key():
    return AnchorSigningKey.generate()  # dedicated ECDSA P-256 anchor key


@pytest.fixture(scope="module")
def other_key():
    return LocalPEMKeyProvider()


def _storage(path: Path, key) -> cg.AuditStorage:
    return cg.AuditStorage(str(path), cg.CryptoEngine(provider=key))


def _log(st: cg.AuditStorage, n: int, tag: str = "a") -> None:
    for i in range(n):
        st.log_decision({"action": "ping", "tag": tag, "n": i}, "ALLOW", "ok", 1.0, 0.0, 0.0, [])


def _db(tmp_path: Path, key, n: int, name: str = "audit.db", tag: str = "a") -> Path:
    p = tmp_path / name
    st = _storage(p, key)
    _log(st, n, tag)
    st.close()
    return p


class Clock:
    def __init__(self, t: float = 1_800_000_000.0):
        self.t = t

    def __call__(self) -> float:
        self.t += 1.0
        return self.t


def _pub(key) -> PublicKeyOnlyProvider:
    return PublicKeyOnlyProvider(key.public_pem)


def _publisher(db: Path, sink, anchor_key, audit_key, clock=None):
    return aa.AnchorPublisher(
        str(db), sink, anchor_key, _pub(audit_key), chain_id="c1", clock=clock or Clock()
    )


def _verify(db: Path, sink, anchor_key, audit_key, **kw):
    return aa.verify_with_sink(
        str(db), sink, anchor_verifier=AnchorPublicKey(anchor_key.public_pem),
        audit_verifier=_pub(audit_key),
        chain_id="c1", **kw
    )


def _has(res, prefix: str) -> bool:
    return any(r.startswith(prefix) for r in res["reasons"])


def _replace_db(dst: Path, src: Path) -> None:
    """Attacker swaps in another DB *and* its local #35 anchor file."""
    for suf in ("", "-wal", "-shm", ".anchor"):
        if Path(str(dst) + suf).exists():
            os.remove(str(dst) + suf)
    shutil.copy(src, dst)
    if Path(str(src) + ".anchor").exists():
        shutil.copy(str(src) + ".anchor", str(dst) + ".anchor")


@pytest.fixture()
def anchored(tmp_path, audit_key, anchor_key):
    db = _db(tmp_path, audit_key, 5)
    sink = aa.LocalAppendOnlyFileSink(str(tmp_path / "anchors.jsonl"))
    rec = _publisher(db, sink, anchor_key, audit_key).publish()
    assert rec is not None and rec["row_count"] == 5
    return db, sink


# --- happy path ------------------------------------------------------------


def test_happy_path(anchored, audit_key, anchor_key):
    db, sink = anchored
    res = _verify(db, sink, anchor_key, audit_key)
    assert res["valid"], res
    assert res["row_count"] == 5 and res["anchors_checked"] == 1
    assert res["unanchored_rows"] == 0 and res["anchor_key_is_audit_key"] is False


def test_multiple_checkpoints_link(tmp_path, audit_key, anchor_key):
    db = _db(tmp_path, audit_key, 2)
    sink = aa.LocalAppendOnlyFileSink(str(tmp_path / "a.jsonl"))
    pub = _publisher(db, sink, anchor_key, audit_key)
    pub.publish()
    st = _storage(db, audit_key)
    _log(st, 3, "b")
    st.close()
    pub.publish()
    assert pub.publish() is None  # head already anchored
    recs = sink.read_all()
    assert [r["row_count"] for r in recs] == [2, 5]
    assert recs[1]["prev_anchor_sha256"] == aa.anchor_digest(recs[0])
    assert _verify(db, sink, anchor_key, audit_key)["valid"]


def test_verifier_does_not_write_live_db(anchored, audit_key, anchor_key):
    db, sink = anchored
    before = sorted(os.listdir(db.parent)), hashlib.sha256(db.read_bytes()).hexdigest()
    _verify(db, sink, anchor_key, audit_key)
    after = sorted(os.listdir(db.parent)), hashlib.sha256(db.read_bytes()).hexdigest()
    assert before == after


# --- tamper: rewrite / edit / re-sign --------------------------------------


def test_rewrite_and_resign_history_caught_by_anchor(anchored, tmp_path, audit_key, anchor_key):
    db, sink = anchored
    # Agent rebuilds the whole chain with row 2 changed, re-signed with the
    # local audit key, and a fresh local #35 anchor. Locally it is "valid".
    forged = tmp_path / "forged" / "audit.db"
    forged.parent.mkdir()
    st = _storage(forged, audit_key)
    for i in range(5):
        dec = "BLOCK" if i == 2 else "ALLOW"
        st.log_decision({"action": "ping", "tag": "a", "n": i}, dec, "ok", 1.0, 0.0, 0.0, [])
    assert st.verify_chain()["valid"]  # local check alone passes
    st.close()
    _replace_db(db, forged)
    res = _verify(db, sink, anchor_key, audit_key)
    assert not res["valid"] and _has(res, "anchor_head_mismatch:0@5"), res
    assert not _has(res, "rows_invalid")


def test_edit_row_without_rehash(anchored, audit_key, anchor_key):
    db, sink = anchored
    c = sqlite3.connect(db)
    c.execute("UPDATE audit_log SET decision='BLOCK' WHERE rowid=2")
    c.commit()
    c.close()
    res = _verify(db, sink, anchor_key, audit_key)
    assert not res["valid"] and _has(res, "rows_invalid:1"), res


def test_resigned_with_attacker_key_fails_rows(anchored, tmp_path, other_key, audit_key, anchor_key):
    db, sink = anchored
    forged = tmp_path / "f2" / "audit.db"
    forged.parent.mkdir()
    st = _storage(forged, other_key)
    _log(st, 5)
    st.close()
    _replace_db(db, forged)
    res = _verify(db, sink, anchor_key, audit_key)
    assert not res["valid"] and _has(res, "rows_invalid:5")


# --- truncation / rollback / fork / append ---------------------------------


def test_truncated_tail(anchored, audit_key, anchor_key):
    db, sink = anchored
    c = sqlite3.connect(db)
    c.execute("DELETE FROM audit_log WHERE rowid IN (SELECT rowid FROM audit_log ORDER BY rowid DESC LIMIT 2)")
    c.commit()
    c.close()
    res = _verify(db, sink, anchor_key, audit_key)
    assert not res["valid"] and _has(res, "truncated_past_anchor:0:3<5"), res
    assert not _has(res, "rows_invalid")  # remaining prefix still verifies


def test_rollback_to_older_anchored_copy(tmp_path, audit_key, anchor_key):
    db = _db(tmp_path, audit_key, 3)
    sink = aa.LocalAppendOnlyFileSink(str(tmp_path / "a.jsonl"))
    pub = _publisher(db, sink, anchor_key, audit_key)
    pub.publish()
    old = tmp_path / "old.db"
    shutil.copy(db, old)
    shutil.copy(str(db) + ".anchor", str(old) + ".anchor")
    st = _storage(db, audit_key)
    _log(st, 2, "b")
    st.close()
    pub.publish()
    _replace_db(db, old)
    res = _verify(db, sink, anchor_key, audit_key)
    assert not res["valid"]
    assert _has(res, "rollback:local_head_is_anchor_0") and _has(res, "truncated_past_anchor:1:3<5")


def test_fork_shared_prefix_then_divergent(tmp_path, audit_key, anchor_key):
    db = _db(tmp_path, audit_key, 3)
    sink = aa.LocalAppendOnlyFileSink(str(tmp_path / "a.jsonl"))
    pub = _publisher(db, sink, anchor_key, audit_key)
    pub.publish()
    prefix = tmp_path / "prefix.db"
    shutil.copy(db, prefix)
    shutil.copy(str(db) + ".anchor", str(prefix) + ".anchor")
    st = _storage(db, audit_key)
    _log(st, 2, "real")
    st.close()
    pub.publish()
    # Second chain grown from the same anchored prefix.
    _replace_db(db, prefix)
    st = _storage(db, audit_key)
    _log(st, 3, "fork")
    st.close()
    res = _verify(db, sink, anchor_key, audit_key, max_unanchored_rows=10)
    assert not res["valid"] and _has(res, "fork_after_anchor:1@5"), res


def test_divergent_anchors_in_store_fork(anchored, audit_key, anchor_key):
    db, sink = anchored
    first = sink.read_all()[0]
    # Two validly signed anchors with the same parent (needs the anchor key:
    # models a compromised / misused publisher).
    for head in ("a" * 64, "b" * 64):
        rec = dict(first, row_count=5, chain_head_hash=head, timestamp=first["timestamp"] + 1,
                   prev_anchor_sha256=aa.anchor_digest(first))
        rec.pop("signature")
        rec["signature"] = base64.b64encode(anchor_key.sign(aa.anchor_payload(rec))).decode()
        sink.publish(rec)
    res = _verify(db, sink, anchor_key, audit_key)
    assert not res["valid"] and _has(res, "anchor_fork:1/2"), res
    assert _has(res, "anchor_fork:same_row_count")


def test_appended_forged_rows_after_anchor(anchored, audit_key, anchor_key):
    db, sink = anchored
    st = _storage(db, audit_key)
    _log(st, 2, "forged")
    st.close()
    res = _verify(db, sink, anchor_key, audit_key)
    assert not res["valid"] and _has(res, "unanchored_rows:2>0")
    # Documented limit: rows after the last anchor are only bounded, not proven.
    assert _verify(db, sink, anchor_key, audit_key, max_unanchored_rows=2)["valid"]


# --- anchors: missing / forged / deleted / stale ----------------------------


def test_missing_anchors_fail_closed(tmp_path, audit_key, anchor_key):
    db = _db(tmp_path, audit_key, 3)
    sink = aa.LocalAppendOnlyFileSink(str(tmp_path / "none.jsonl"))
    res = _verify(db, sink, anchor_key, audit_key)
    assert not res["valid"] and _has(res, "missing_anchors:0<1")


def test_anchor_forged_with_audit_key_rejected(anchored, audit_key, anchor_key):
    db, sink = anchored
    first = sink.read_all()[0]
    rec = dict(first, prev_anchor_sha256=aa.anchor_digest(first), timestamp=first["timestamp"] + 5)
    rec.pop("signature")
    rec["signature"] = base64.b64encode(audit_key.sign(aa.anchor_payload(rec))).decode()
    sink.publish(rec)
    res = _verify(db, sink, anchor_key, audit_key)
    assert not res["valid"] and _has(res, "anchor_bad_signature:1")


def test_deleted_middle_anchor_breaks_link(tmp_path, audit_key, anchor_key):
    db = _db(tmp_path, audit_key, 1)
    path = tmp_path / "a.jsonl"
    sink = aa.LocalAppendOnlyFileSink(str(path))
    pub = _publisher(db, sink, anchor_key, audit_key)
    for _ in range(2):
        pub.publish()
        st = _storage(db, audit_key)
        _log(st, 1, "x")
        st.close()
    pub.publish()
    lines = path.read_text().splitlines()
    path.write_text(lines[0] + "\n" + lines[2] + "\n")
    res = _verify(db, sink, anchor_key, audit_key)
    assert not res["valid"] and _has(res, "anchor_link_broken:1")


def test_stale_anchor(anchored, audit_key, anchor_key):
    db, sink = anchored
    ts = sink.read_all()[-1]["timestamp"]
    assert _verify(db, sink, anchor_key, audit_key, max_anchor_age_s=60, now=ts + 30)["valid"]
    res = _verify(db, sink, anchor_key, audit_key, max_anchor_age_s=60, now=ts + 3600)
    assert not res["valid"] and _has(res, "anchor_stale")


def test_missing_db_fails(tmp_path, audit_key, anchor_key, anchored):
    _, sink = anchored
    res = _verify(tmp_path / "nope.db", sink, anchor_key, audit_key)
    assert not res["valid"] and _has(res, "verifier_error:AnchorError")


# --- anchor store unreachable: never a quiet pass ---------------------------


class _DownOpener:
    def open(self, req, timeout=None):
        raise urllib.error.URLError("connection refused")


def test_https_store_unreachable_fails_closed(anchored, audit_key, anchor_key):
    db, _ = anchored
    sink = aa.HttpsPostSink("https://anchors.invalid/p", list_url="https://anchors.invalid/l",
                            opener=_DownOpener())
    res = _verify(db, sink, anchor_key, audit_key)
    assert res["valid"] is False and res["reasons"] == ["anchor_store_unreachable:URLError"]


def test_store_without_read_path_fails_closed(anchored, audit_key, anchor_key):
    db, _ = anchored
    sink = aa.HttpsPostSink("https://anchors.invalid/p", opener=_DownOpener())
    res = _verify(db, sink, anchor_key, audit_key)
    assert not res["valid"] and _has(res, "anchor_store_unreachable:AnchorError")


def test_corrupt_store_fails_closed(anchored, audit_key, anchor_key):
    db, sink = anchored
    with open(sink.path, "a") as fh:
        fh.write("{not json\n")
    res = _verify(db, sink, anchor_key, audit_key)
    assert not res["valid"] and _has(res, "anchor_store_unreachable:AnchorError")


def test_publish_fails_when_store_unreachable(tmp_path, audit_key, anchor_key):
    db = _db(tmp_path, audit_key, 2)
    sink = aa.HttpsPostSink("https://anchors.invalid/p", list_url="https://anchors.invalid/l",
                            opener=_DownOpener())
    with pytest.raises(urllib.error.URLError):
        _publisher(db, sink, anchor_key, audit_key).publish()


# --- publisher refuses to heal ---------------------------------------------


def test_publisher_refuses_to_anchor_rewritten_chain(anchored, tmp_path, audit_key, anchor_key):
    db, sink = anchored
    forged = tmp_path / "f3" / "audit.db"
    forged.parent.mkdir()
    st = _storage(forged, audit_key)
    _log(st, 6, "rewritten")
    st.close()
    _replace_db(db, forged)
    with pytest.raises(aa.AnchorRefused, match="local_chain_diverges_from_sink"):
        _publisher(db, sink, anchor_key, audit_key).publish()
    assert len(sink.read_all()) == 1


def test_publisher_refuses_invalid_chain(anchored, audit_key, anchor_key):
    db, sink = anchored
    c = sqlite3.connect(db)
    c.execute("UPDATE audit_log SET result='edited' WHERE rowid=1")
    c.commit()
    c.close()
    with pytest.raises(aa.AnchorRefused, match="local_chain_invalid"):
        _publisher(db, sink, anchor_key, audit_key).publish()


def test_maybe_publish_thresholds(tmp_path, audit_key, anchor_key):
    db = _db(tmp_path, audit_key, 1)
    sink = aa.LocalAppendOnlyFileSink(str(tmp_path / "a.jsonl"))
    clock = Clock()
    pub = _publisher(db, sink, anchor_key, audit_key, clock)
    assert pub.maybe_publish(min_new_rows=10) is not None  # first anchor always
    st = _storage(db, audit_key)
    _log(st, 2)
    st.close()
    assert pub.maybe_publish(min_new_rows=3) is None
    assert pub.maybe_publish(min_new_rows=3, max_interval_s=0.5) is not None
    assert [r["row_count"] for r in sink.read_all()] == [1, 3]


# --- remote signer seam ----------------------------------------------------


def _remote_from(local) -> RemoteSignerKeyProvider:
    def sign_fn(data: bytes, scheme: str) -> bytes:
        return local.sign(data) if scheme == "rsa-pss-sha256" else local.sign_pkcs1(data)

    return RemoteSignerKeyProvider(local.public_pem, sign_fn)


def test_remote_signer_drives_audit_and_anchor(tmp_path, other_key, anchor_key):
    remote_audit = _remote_from(other_key)
    assert remote_audit.private_pem is None
    st = cg.AuditStorage(str(tmp_path / "r.db"), cg.CryptoEngine(provider=remote_audit))
    _log(st, 3)
    assert st.verify_chain()["valid"]
    st.close()
    crypto = cg.CryptoEngine(provider=remote_audit)
    assert crypto.encode_jwt({"sub": "x"}).count(".") == 2
    sink = aa.LocalAppendOnlyFileSink(str(tmp_path / "a.jsonl"))
    remote_anchor = RemoteAnchorSigner(anchor_key.public_pem, anchor_key.sign_digest)
    aa.AnchorPublisher(str(tmp_path / "r.db"), sink, remote_anchor,
                       _pub(other_key), chain_id="c1").publish()
    assert _verify(tmp_path / "r.db", sink, anchor_key, other_key)["valid"]


def test_remote_anchor_signer_fails_closed(anchor_key):
    other = AnchorSigningKey.generate()
    with pytest.raises(Exception, match="does_not_verify"):
        RemoteAnchorSigner(anchor_key.public_pem, other.sign_digest).sign(b"x")

    def down(d):
        raise ConnectionError("down")

    with pytest.raises(Exception, match="unavailable"):
        RemoteAnchorSigner(anchor_key.public_pem, down).sign(b"x")


def test_remote_signer_fails_closed(other_key, audit_key):
    anchor_key = audit_key  # RSA seam (audit-key remote signer), not the anchor key
    wrong = RemoteSignerKeyProvider(anchor_key.public_pem, lambda d, s: other_key.sign(d))
    with pytest.raises(RemoteSignerError, match="does_not_verify"):
        wrong.sign(b"x")

    def down(d, s):
        raise ConnectionError("down")

    with pytest.raises(RemoteSignerError, match="unavailable"):
        RemoteSignerKeyProvider(anchor_key.public_pem, down).sign(b"x")
    with pytest.raises(RemoteSignerError, match="bad_reply"):
        RemoteSignerKeyProvider(anchor_key.public_pem, lambda d, s: b"").sign(b"x")
    with pytest.raises(RemoteSignerError):
        PublicKeyOnlyProvider(anchor_key.public_pem).sign(b"x")


class _Resp(io.BytesIO):
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class _SignerOpener:
    def __init__(self, key):
        self.key, self.reqs = key, []

    def open(self, req, timeout=None):
        self.reqs.append(req)
        doc = json.loads(req.data)
        sig = self.key.sign(base64.b64decode(doc["data_b64"]))
        return _Resp(json.dumps({"signature_b64": base64.b64encode(sig).decode()}).encode())


def test_https_remote_signer_transport_shape(other_key):
    anchor_key = other_key  # RSA audit-key seam
    with pytest.raises(ValueError):
        HttpsRemoteSignerTransport("http://signer.invalid")
    opener = _SignerOpener(anchor_key)
    t = HttpsRemoteSignerTransport("https://signer.invalid/sign", key_id="k1",
                                   auth_header="Bearer t", opener=opener)
    prov = RemoteSignerKeyProvider(anchor_key.public_pem, t)
    assert prov.verify(b"hello", prov.sign(b"hello"))
    req = opener.reqs[0]
    assert req.get_method() == "POST" and req.get_header("Authorization") == "Bearer t"


def test_default_provider_resolution_unchanged(monkeypatch):
    monkeypatch.delenv("GOVERNANCE_SIGNING_KEY_PEM", raising=False)
    monkeypatch.delenv("GOVERNANCE_SIGNING_KEY_PATH", raising=False)
    assert isinstance(resolve_signing_key_provider(require_persisted_key=False), LocalPEMKeyProvider)


# --- S3 Object Lock skeleton (fake client; no live AWS) ---------------------


class _FakeS3:
    def __init__(self):
        self.objs, self.puts = {}, []

    def put_object(self, **kw):
        self.puts.append(kw)
        if kw["Key"] in self.objs and kw.get("IfNoneMatch") == "*":
            raise RuntimeError("PreconditionFailed")
        vid = f"v{len(self.puts)}"
        self.objs[kw["Key"]] = (vid, kw["Body"])
        return {"VersionId": vid}

    def list_object_versions(self, **kw):
        return {"Versions": [{"Key": k, "VersionId": v[0]} for k, v in sorted(self.objs.items())],
                "IsTruncated": False}

    def get_object(self, Bucket, Key, VersionId):
        return {"Body": io.BytesIO(self.objs[Key][1])}


def test_s3_object_lock_sink_with_fake_client(tmp_path, audit_key, anchor_key):
    fake = _FakeS3()
    sink = aa.S3ObjectLockSink("bucket", client=fake, retention_days=30)
    db = _db(tmp_path, audit_key, 2)
    _publisher(db, sink, anchor_key, audit_key).publish()
    put = fake.puts[0]
    assert put["ObjectLockMode"] == "COMPLIANCE" and put["IfNoneMatch"] == "*"
    assert put["ChecksumAlgorithm"] == "SHA256" and "ObjectLockRetainUntilDate" in put
    assert _verify(db, sink, anchor_key, audit_key)["valid"]
    with pytest.raises(ValueError):
        aa.S3ObjectLockSink("b", client=fake, mode="NONE")


# --- script exit codes -----------------------------------------------------


def _script(*args, env_extra=None):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GOVERNANCE_ANCHOR")}
    env.update(env_extra or {})
    return subprocess.run([sys.executable, str(ROOT / "scripts" / "audit_anchor.py"), *args],
                          capture_output=True, text=True, cwd=ROOT, env=env)


def test_script_publish_verify_and_tamper(tmp_path, audit_key):
    db = _db(tmp_path, audit_key, 3)
    k = AnchorSigningKey.generate()
    akey = tmp_path / "anchor.pem"
    akey.write_bytes(k.private_pem())
    apub, dpub = tmp_path / "anchor_pub.pem", tmp_path / "audit_pub.pem"
    apub.write_bytes(k.public_pem)
    dpub.write_bytes(audit_key.public_pem)
    sinkf = tmp_path / "a.jsonl"
    common = ["--db", str(db), "--sink-file", str(sinkf), "--audit-pubkey", str(dpub)]
    r = _script("publish", *common, env_extra={"GOVERNANCE_ANCHOR_SIGNING_KEY_FILE": str(akey)})
    assert r.returncode == 0, r.stdout + r.stderr
    r = _script("verify", *common, "--anchor-pubkey", str(apub))
    assert r.returncode == 0 and "OK" in r.stdout, r.stdout + r.stderr
    c = sqlite3.connect(db)
    c.execute("DELETE FROM audit_log WHERE rowid=(SELECT MAX(rowid) FROM audit_log)")
    c.commit()
    c.close()
    r = _script("verify", *common, "--anchor-pubkey", str(apub), "--json")
    assert r.returncode == 1 and "truncated_past_anchor" in r.stdout
    assert _script("verify").returncode == 2


# --- hash v2 (#39): metadata / policy_reasons are covered --------------------


@pytest.mark.parametrize("col,val", [("metadata", '{"forged":true}'), ("policy_reasons", '["x"]')])
def test_v2_metadata_and_policy_reasons_edits_fail(anchored, audit_key, anchor_key, col, val):
    db, sink = anchored
    c = sqlite3.connect(db)
    c.execute(f"UPDATE audit_log SET {col}=? WHERE rowid=2", (val,))
    c.commit()
    c.close()
    res = _verify(db, sink, anchor_key, audit_key)
    assert not res["valid"] and _has(res, "rows_invalid:1"), res

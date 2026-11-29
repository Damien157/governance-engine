"""Rekor-anchored audit chain: digest-only submission, offline receipt
verification (incl. a real receipt from the public Rekor instance), Rekor
logIndex as the off-box rollback reference, key separation, unanchored-tail
and write-guard fail-closed behaviour. No network: a fake Rekor builds real
RFC 6962 Merkle trees, signed checkpoints and signed entry timestamps."""
from __future__ import annotations

import base64
import copy
import hashlib
import io
import json
import os
import shutil
import sqlite3
import tempfile
import unittest
import urllib.error
from pathlib import Path

import certified_governance_unified as cg
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from governed_stack import audit_anchor as aa
from governed_stack.anchor_key import (
    AnchorPublicKey,
    AnchorSigningKey,
    KeySeparationError,
    key_separation_problems,
)
from governed_stack.key_providers import LocalPEMKeyProvider
from governed_stack.rekor_anchor import (
    RekorClient,
    RekorError,
    build_hashedrekord,
    load_pinned_rekor_key,
    receipt_from_response,
    root_from_inclusion_proof,
    verify_receipt,
)
from governed_stack.remote_signer import PublicKeyOnlyProvider

FIX = Path(__file__).resolve().parent / "fixtures" / "rekor_live"


# --- fake Rekor ---------------------------------------------------------------


def _h(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def _mth(leaves):
    n = len(leaves)
    if n == 1:
        return leaves[0]
    k = 1
    while k * 2 < n:
        k *= 2
    return _h(b"\x01" + _mth(leaves[:k]) + _mth(leaves[k:]))


def _path(m, leaves):
    n = len(leaves)
    if n == 1:
        return []
    k = 1
    while k * 2 < n:
        k *= 2
    if m < k:
        return _path(m, leaves[:k]) + [_mth(leaves[k:])]
    return _path(m - k, leaves[k:]) + [_mth(leaves[:k])]


class _Resp(io.BytesIO):
    def __init__(self, data: bytes, status: int):
        super().__init__(data)
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class FakeRekor:
    """Minimal Rekor v1 API: entries, index/retrieve, get entry."""

    def __init__(self, base_index: int = 1000):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.pub_pem = self.key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        der = self.key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        self.log_id = _h(der).hex()
        self.hint = _h(der)[:4]
        self.leaves, self.entries, self.by_key = [], {}, {}
        self.base, self.t, self.down, self.requests = base_index, 1_800_000_000, False, []

    def _sign(self, msg: bytes) -> bytes:
        return self.key.sign(msg, ec.ECDSA(hashes.SHA256()))

    def _entry(self, uuid):
        body, idx, it = self.entries[uuid]
        size = idx + 1  # proof against the tree as of integration
        leaves = self.leaves[:size]
        root = _mth(leaves)
        text = f"fake.rekor - 42\n{size}\n{base64.b64encode(root).decode()}\n"
        note = text + "\n\u2014 fake.rekor " + base64.b64encode(self.hint + self._sign(text.encode())).decode() + "\n"
        b64 = base64.b64encode(body).decode()
        set_payload = json.dumps({"body": b64, "integratedTime": it, "logID": self.log_id,
                                  "logIndex": self.base + idx}, sort_keys=True, separators=(",", ":"))
        return {uuid: {
            "body": b64, "integratedTime": it, "logID": self.log_id, "logIndex": self.base + idx,
            "verification": {
                "inclusionProof": {"logIndex": idx, "rootHash": root.hex(), "treeSize": size,
                                   "hashes": [p.hex() for p in _path(idx, leaves)], "checkpoint": note},
                "signedEntryTimestamp": base64.b64encode(self._sign(set_payload.encode())).decode(),
            }}}

    def open(self, req, timeout=None):
        if self.down:
            raise urllib.error.URLError("rekor down")
        path = req.full_url.split("rekor.test", 1)[1]
        doc = json.loads(req.data) if req.data else None
        self.requests.append((req.get_method(), path, doc))
        if req.get_method() == "POST" and path == "/api/v1/log/entries":
            body = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()
            leaf = _h(b"\x00" + body)
            idx = len(self.leaves)
            self.leaves.append(leaf)
            self.t += 10
            uuid = "0123456789abcdef" + leaf.hex()
            self.entries[uuid] = (body, idx, self.t)
            pk = doc["spec"]["signature"]["publicKey"]["content"]
            self.by_key.setdefault(pk, []).append(uuid)
            return _Resp(json.dumps(self._entry(uuid)).encode(), 201)
        if path == "/api/v1/index/retrieve":
            return _Resp(json.dumps(self.by_key.get(doc["publicKey"]["content"], [])).encode(), 200)
        if path.startswith("/api/v1/log/entries/"):
            return _Resp(json.dumps(self._entry(path.rsplit("/", 1)[1])).encode(), 200)
        return _Resp(b"{}", 404)


# --- fixtures / helpers -----------------------------------------------------


@pytest.fixture(scope="module")
def audit_key():
    return LocalPEMKeyProvider()


@pytest.fixture(scope="module")
def anchor_key():
    return AnchorSigningKey.generate()


@pytest.fixture()
def rekor():
    return FakeRekor()


def _client(rekor):
    return RekorClient("https://rekor.test", opener=rekor)


def _db(tmp: Path, key, n: int) -> Path:
    p = tmp / "audit.db"
    st = cg.AuditStorage(str(p), cg.CryptoEngine(provider=key))
    _log(st, n)
    st.close()
    return p


def _log(st, n, tag="a"):
    for i in range(n):
        st.log_decision({"action": "ping", "tag": tag, "n": i}, "ALLOW", "ok", 1.0, 0.0, 0.0, [])


def _append(db: Path, key, n: int, tag="b"):
    st = cg.AuditStorage(str(db), cg.CryptoEngine(provider=key))
    _log(st, n, tag)
    st.close()


def _sink(tmp, rekor, anchor_key, sub="receipts"):
    return aa.RekorAnchorSink(_client(rekor), str(tmp / sub), anchor_key, rekor.pub_pem)


def _pub(key):
    return PublicKeyOnlyProvider(key.public_pem)


def _publisher(db, sink, anchor_key, audit_key):
    return aa.AnchorPublisher(str(db), sink, anchor_key, _pub(audit_key), chain_id="c1")


def _verify(db, sink, anchor_key, audit_key, rekor, reference="latest", **kw):
    if reference == "latest":
        reference = _client(rekor).latest_receipt_for_key(anchor_key.public_pem)
    return aa.verify_with_sink(
        str(db), sink, anchor_verifier=AnchorPublicKey(anchor_key.public_pem),
        audit_verifier=_pub(audit_key), chain_id="c1",
        rekor=aa.RekorCheck(rekor_public_pem=rekor.pub_pem, reference_receipt=reference), **kw)


def _has(res, prefix):
    return any(r.startswith(prefix) for r in res["reasons"])


# --- the real receipt from rekor.sigstore.dev (recorded once by the smoke script)


def _live():
    receipt = json.loads((FIX / "receipt.json").read_text())
    akey = AnchorPublicKey((FIX / "anchor_pub.pem").read_bytes())
    head = (FIX / "head.txt").read_text().strip()
    return receipt, akey, head


def test_live_rekor_receipt_verifies_offline_against_pinned_key():
    receipt, akey, head = _live()
    reasons, digest = verify_receipt(receipt, anchor_key=akey,
                                     rekor_public_pem=load_pinned_rekor_key(), expected_digest=head)
    assert reasons == [] and digest == head
    assert receipt["logID"] == "c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d"


@pytest.mark.parametrize("mutate,expect", [
    (lambda r: r["inclusionProof"]["hashes"].__setitem__(0, "00" * 32), "inclusion_root_mismatch"),
    (lambda r: r.__setitem__("integratedTime", r["integratedTime"] + 1), "set_bad_signature"),
    (lambda r: r.__setitem__("logIndex", r["logIndex"] - 1), "set_bad_signature"),
    (lambda r: r["inclusionProof"].__setitem__(
        "checkpoint", r["inclusionProof"]["checkpoint"].replace("\n", "\nX", 1)), "checkpoint_"),
    (lambda r: r.__setitem__("uuid", r["uuid"][:-1] + ("0" if r["uuid"][-1] != "0" else "1")),
     "uuid_leaf_mismatch"),
])
def test_live_receipt_tampering_detected(mutate, expect):
    receipt, akey, head = _live()
    r = copy.deepcopy(receipt)
    mutate(r)
    reasons, _ = verify_receipt(r, anchor_key=akey, rekor_public_pem=load_pinned_rekor_key(),
                                expected_digest=head)
    assert any(x.startswith(expect) for x in reasons), reasons


def test_live_receipt_wrong_digest_or_keys():
    receipt, akey, head = _live()
    pinned = load_pinned_rekor_key()
    assert "entry_digest_mismatch" in verify_receipt(receipt, anchor_key=akey, rekor_public_pem=pinned,
                                                     expected_digest="ab" * 32)[0]
    other = AnchorPublicKey(AnchorSigningKey.generate().public_pem)
    bad = verify_receipt(receipt, anchor_key=other, rekor_public_pem=pinned, expected_digest=head)[0]
    assert "entry_wrong_anchor_key" in bad and "entry_bad_signature" in bad
    bad = verify_receipt(receipt, anchor_key=akey, rekor_public_pem=FakeRekor().pub_pem,
                         expected_digest=head)[0]
    assert "wrong_log_id" in bad and "set_bad_signature" in bad


def test_live_submitted_entry_is_exactly_the_digest():
    entry = json.loads((FIX / "submitted_entry.json").read_text())
    head = (FIX / "head.txt").read_text().strip()
    assert entry["spec"]["data"] == {"hash": {"algorithm": "sha256", "value": head}}
    assert set(entry["spec"]) == {"data", "signature"}
    assert set(entry["spec"]["signature"]) == {"content", "publicKey"}


def test_merkle_proof_rejects_bad_index():
    with pytest.raises(ValueError):
        root_from_inclusion_proof(5, 5, b"\x00" * 32, [])


# --- digest-only submission -----------------------------------------------------


def test_submitted_payload_is_exactly_the_chain_head_digest(tmp_path, rekor, anchor_key, audit_key):
    db = _db(tmp_path, audit_key, 3)
    rec = _publisher(db, _sink(tmp_path, rekor, anchor_key), anchor_key, audit_key).publish()
    (method, path, doc), = [r for r in rekor.requests if r[1] == "/api/v1/log/entries"]
    assert doc["spec"]["data"] == {"hash": {"algorithm": "sha256", "value": rec["chain_head_hash"]}}
    assert set(doc) == {"apiVersion", "kind", "spec"} and set(doc["spec"]) == {"data", "signature"}
    assert set(doc["spec"]["signature"]) == {"content", "publicKey"}
    assert base64.b64decode(doc["spec"]["signature"]["publicKey"]["content"]) == anchor_key.public_pem
    stripped = copy.deepcopy(doc)
    stripped["spec"]["signature"] = {"content": "", "publicKey": {"content": ""}}
    text = json.dumps(stripped)
    for leaked in ("c1", "audit.db", "row_count", "ping", "metadata", "policy", "chain_id",
                   "timestamp", str(rec["row_count"]) + ","):
        assert leaked not in text
    # the only non-key, non-signature value is the head digest itself
    assert json.loads(text)["spec"]["data"]["hash"]["value"] == rec["chain_head_hash"]


def test_build_entry_rejects_non_digest(anchor_key):
    with pytest.raises(ValueError):
        build_hashedrekord("not-a-digest", anchor_key)


# --- end to end with the fake Rekor ---------------------------------------------


def test_rekor_happy_path_and_offline(tmp_path, rekor, anchor_key, audit_key):
    db = _db(tmp_path, audit_key, 3)
    sink = _sink(tmp_path, rekor, anchor_key)
    pub = _publisher(db, sink, anchor_key, audit_key)
    pub.publish()
    _append(db, audit_key, 2)
    pub.publish()
    ref = _client(rekor).latest_receipt_for_key(anchor_key.public_pem)
    files = sorted(os.listdir(tmp_path / "receipts"))
    assert len(files) == 2
    saved = json.loads((tmp_path / "receipts" / files[-1]).read_text())
    assert {"uuid", "logIndex", "integratedTime", "inclusionProof", "signedEntryTimestamp"} <= set(saved["rekor"])
    rekor.down = True  # verifier is offline: no lookups
    res = _verify(db, sink, anchor_key, audit_key, rekor, reference=ref)
    assert res["valid"], res


def test_rollback_old_db_and_old_receipt_cache_fails(tmp_path, rekor, anchor_key, audit_key):
    db = _db(tmp_path, audit_key, 3)
    sink = _sink(tmp_path, rekor, anchor_key)
    pub = _publisher(db, sink, anchor_key, audit_key)
    pub.publish()
    bak = tmp_path / "bak"
    bak.mkdir()
    shutil.copy(db, bak / "audit.db")
    shutil.copy(str(db) + ".anchor", bak / "audit.db.anchor")
    shutil.copytree(tmp_path / "receipts", bak / "receipts")
    _append(db, audit_key, 2)
    pub.publish()
    # Attacker restores the old DB, its #35 anchor AND the old local receipt cache.
    for suf in ("", "-wal", "-shm", ".anchor"):
        if os.path.exists(str(db) + suf):
            os.remove(str(db) + suf)
    shutil.copy(bak / "audit.db", db)
    shutil.copy(bak / "audit.db.anchor", str(db) + ".anchor")
    shutil.rmtree(tmp_path / "receipts")
    shutil.copytree(bak / "receipts", tmp_path / "receipts")
    # Locally everything is self-consistent...
    st = cg.AuditStorage(str(db), cg.CryptoEngine(provider=audit_key))
    assert st.verify_chain()["valid"]
    st.close()
    loose = aa.verify_with_sink(
        str(db), sink, anchor_verifier=AnchorPublicKey(anchor_key.public_pem),
        audit_verifier=_pub(audit_key), chain_id="c1",
        rekor=aa.RekorCheck(rekor_public_pem=rekor.pub_pem, require_reference=False))
    assert loose["valid"]  # ...which is why the local cache is never the reference
    # ...but Rekor's logIndex is off-box and only grows.
    res = _verify(db, sink, anchor_key, audit_key, rekor)
    assert not res["valid"]
    assert _has(res, "rollback:rekor_reference_ahead") and _has(res, "rollback:reference_head_not_in_local_chain")


def test_missing_reference_fails_closed(tmp_path, rekor, anchor_key, audit_key):
    db = _db(tmp_path, audit_key, 2)
    sink = _sink(tmp_path, rekor, anchor_key)
    _publisher(db, sink, anchor_key, audit_key).publish()
    res = _verify(db, sink, anchor_key, audit_key, rekor, reference=None)
    assert not res["valid"] and res["reasons"] == ["rekor_reference_missing"]


def test_reference_fetch_unreachable_raises(rekor, anchor_key):
    rekor.down = True
    with pytest.raises(RekorError, match="rekor_unreachable"):
        _client(rekor).latest_receipt_for_key(anchor_key.public_pem)


def test_forged_reference_rejected(tmp_path, rekor, anchor_key, audit_key):
    db = _db(tmp_path, audit_key, 2)
    sink = _sink(tmp_path, rekor, anchor_key)
    _publisher(db, sink, anchor_key, audit_key).publish()
    ref = _client(rekor).latest_receipt_for_key(anchor_key.public_pem)
    ref["logIndex"] += 5  # pretend it is newer: SET no longer verifies
    res = _verify(db, sink, anchor_key, audit_key, rekor, reference=ref)
    assert not res["valid"] and _has(res, "rekor_reference_invalid:set_bad_signature")


def test_receipt_missing_or_swapped(tmp_path, rekor, anchor_key, audit_key):
    db = _db(tmp_path, audit_key, 2)
    sink = _sink(tmp_path, rekor, anchor_key)
    pub = _publisher(db, sink, anchor_key, audit_key)
    pub.publish()
    _append(db, audit_key, 1)
    pub.publish()
    files = sorted((tmp_path / "receipts").iterdir())
    a, b = (json.loads(f.read_text()) for f in files)
    a["rekor"], b["rekor"] = b["rekor"], None
    files[0].write_text(json.dumps(a))
    files[1].write_text(json.dumps({k: v for k, v in b.items() if k != "rekor"}))
    res = _verify(db, sink, anchor_key, audit_key, rekor)
    assert _has(res, "rekor_receipt_invalid:0:entry_digest_mismatch")
    assert _has(res, "rekor_receipt_missing:1") and not res["valid"]


def test_publish_when_rekor_down_saves_nothing(tmp_path, rekor, anchor_key, audit_key):
    db = _db(tmp_path, audit_key, 2)
    rekor.down = True
    with pytest.raises(RekorError):
        _publisher(db, _sink(tmp_path, rekor, anchor_key), anchor_key, audit_key).publish()
    assert not (tmp_path / "receipts").exists()


def test_publish_rejects_receipt_that_does_not_verify(tmp_path, rekor, anchor_key, audit_key):
    db = _db(tmp_path, audit_key, 2)
    sink = aa.RekorAnchorSink(_client(rekor), str(tmp_path / "r"), anchor_key, FakeRekor().pub_pem)
    with pytest.raises(aa.AnchorError, match="rekor_receipt_invalid"):
        _publisher(db, sink, anchor_key, audit_key).publish()
    assert not (tmp_path / "r").exists()


def test_receipt_from_response_shape():
    with pytest.raises(RekorError):
        receipt_from_response({"a": 1, "b": 2})


# --- unanchored tail / deletion after the last checkpoint --------------------


def test_unanchored_tail_since_last_checkpoint(tmp_path, rekor, anchor_key, audit_key):
    db = _db(tmp_path, audit_key, 3)
    sink = _sink(tmp_path, rekor, anchor_key)
    _publisher(db, sink, anchor_key, audit_key).publish()
    _append(db, audit_key, 2)
    res = _verify(db, sink, anchor_key, audit_key, rekor)
    assert not res["valid"] and _has(res, "unanchored_rows:2>0")
    assert _verify(db, sink, anchor_key, audit_key, rekor, max_unanchored_rows=2)["valid"]


def test_rows_deleted_after_last_checkpoint_detected(tmp_path, rekor, anchor_key, audit_key):
    db = _db(tmp_path, audit_key, 3)
    sink = _sink(tmp_path, rekor, anchor_key)
    _publisher(db, sink, anchor_key, audit_key).publish()
    _append(db, audit_key, 3)  # #35 local anchor now at 6, off-box at 3
    c = sqlite3.connect(db)
    c.execute("DELETE FROM audit_log WHERE rowid IN (SELECT rowid FROM audit_log ORDER BY rowid DESC LIMIT 2)")
    c.commit()
    c.close()
    res = _verify(db, sink, anchor_key, audit_key, rekor, max_unanchored_rows=10)
    assert not res["valid"] and _has(res, "local_anchor:truncated:4<6"), res


def test_deletion_after_checkpoint_with_reanchored_local_file_bounded(tmp_path, rekor, anchor_key, audit_key):
    # Holder of the audit key deletes unanchored rows and re-bootstraps the
    # #35 file: only max_unanchored_rows bounds this (documented residual).
    db = _db(tmp_path, audit_key, 3)
    sink = _sink(tmp_path, rekor, anchor_key)
    _publisher(db, sink, anchor_key, audit_key).publish()
    _append(db, audit_key, 3)
    c = sqlite3.connect(db)
    c.execute("DELETE FROM audit_log WHERE rowid IN (SELECT rowid FROM audit_log ORDER BY rowid DESC LIMIT 2)")
    c.commit()
    c.close()
    os.remove(str(db) + ".anchor")
    cg.AuditStorage(str(db), cg.CryptoEngine(provider=audit_key)).close()
    res = _verify(db, sink, anchor_key, audit_key, rekor)
    assert not res["valid"] and _has(res, "unanchored_rows:1>0")


# --- key separation (hard failure) -------------------------------------------


def test_shared_audit_and_anchor_key_is_hard_failure(tmp_path, audit_key):
    db = _db(tmp_path, audit_key, 2)
    sink = aa.LocalAppendOnlyFileSink(str(tmp_path / "a.jsonl"))
    with pytest.raises(KeySeparationError, match="anchor_is_audit_key"):
        aa.AnchorPublisher(str(db), sink, audit_key, _pub(audit_key), chain_id="c1")
    # Even if anchors were produced with the audit key, the verifier refuses.
    res = aa.verify_against_anchors(str(db), [], anchor_verifier=_pub(audit_key),
                                    audit_verifier=_pub(audit_key), chain_id="c1")
    assert not res["valid"] and "shared_key:anchor_is_audit_key" in res["reasons"]
    assert res["anchor_key_is_audit_key"] is True


def test_shared_anchor_and_error_digest_key_is_hard_failure(tmp_path, anchor_key, audit_key, monkeypatch):
    f = tmp_path / "shared.pem"
    f.write_bytes(anchor_key.private_pem())
    monkeypatch.setenv("GOVERNANCE_ANCHOR_SIGNING_KEY_FILE", str(f))
    monkeypatch.setenv("GOVERNANCE_ERROR_DIGEST_KEY_FILE", str(f))
    db = _db(tmp_path, audit_key, 1)
    with pytest.raises(KeySeparationError, match="anchor_is_error_digest_key"):
        aa.AnchorPublisher(str(db), aa.LocalAppendOnlyFileSink(str(tmp_path / "a")), anchor_key,
                           _pub(audit_key), chain_id="c1")
    g = tmp_path / "copy.pem"
    g.write_bytes(anchor_key.private_pem())  # same bytes, different path
    assert "shared_key:anchor_is_error_digest_key" in key_separation_problems(
        anchor_key.public_pem, None,
        env={"GOVERNANCE_ANCHOR_SIGNING_KEY_FILE": str(f), "GOVERNANCE_ERROR_DIGEST_KEY_FILE": str(g)})
    assert "shared_key:anchor_is_error_digest_key" in key_separation_problems(
        anchor_key.public_pem, None, anchor_secret=anchor_key.secret_der,
        error_digest_key=anchor_key.secret_der, env={})
    assert "shared_key:anchor_is_audit_key" in key_separation_problems(
        anchor_key.public_pem, None,
        env={"GOVERNANCE_ANCHOR_SIGNING_KEY": "x" * 40, "GOVERNANCE_SIGNING_KEY_PEM": "x" * 40})


def test_distinct_keys_pass(anchor_key, audit_key):
    assert key_separation_problems(anchor_key.public_pem, audit_key.public_pem,
                                   anchor_secret=anchor_key.secret_der,
                                   error_digest_key=os.urandom(32), env={}) == []


def test_anchor_key_from_env(anchor_key, tmp_path):
    pem = anchor_key.private_pem().decode()
    k = AnchorSigningKey.from_env({"GOVERNANCE_ANCHOR_SIGNING_KEY": pem.replace("\n", "\\n")})
    assert k.public_pem == anchor_key.public_pem
    with pytest.raises(Exception):
        AnchorSigningKey.from_env({})
    with pytest.raises(Exception, match="P-256"):
        AnchorSigningKey(LocalPEMKeyProvider().private_pem)  # RSA refused


# --- write guard + stack ------------------------------------------------------


def test_write_guard_blocks_past_max_and_when_unreadable(tmp_path, rekor, anchor_key, audit_key):
    db = _db(tmp_path, audit_key, 2)
    sink = _sink(tmp_path, rekor, anchor_key)
    _publisher(db, sink, anchor_key, audit_key).publish()
    guard = aa.AnchorWriteGuard(str(db), sink, max_unanchored_rows=2, chain_id="c1")
    assert guard.check() == ("ALLOW", "anchor_ok")
    rekor.down = True  # publishes now fail, rows keep coming
    _append(db, audit_key, 3)
    assert guard.check() == ("BLOCK", "unanchored_rows:3>2")
    (tmp_path / "receipts" / "zz.json").write_text("{bad")
    assert guard.check()[0] == "BLOCK" and guard.check()[1].startswith("anchor_store_unreachable")


CONTROL = {"action": "control", "payload": {"text": "step"}, "u_nom": 5.0}


class TestStackAnchorGuard(unittest.IsolatedAsyncioTestCase):
    async def test_guard_tightens_to_block_and_records_it(self):
        from governed_stack import GovernedStack

        d = tempfile.mkdtemp()
        crypto = cg.CryptoEngine(private_key_path=None)
        s = GovernedStack(config={"db_path": os.path.join(d, "a.db"),
                                  "signing_key_path": os.path.join(d, "k.pem"), "log_level": 40},
                          crypto=crypto)
        storage = s.engine.storage
        self.addCleanup(storage.close)
        orig = s.haven2.step

        def step(**kw):
            r = orig(**kw)
            try:
                r.open = True
            except Exception:
                object.__setattr__(r, "open", True)
            return r

        s.haven2.step = step

        async def fake(intent, token, **kw):
            eid = storage.log_decision(intent=intent, decision="ALLOW", result="ops",
                                       verification_score=0.9, risk_signal=0.0, anomaly_signal=0.0,
                                       policy_reasons=[], enqueue_review=False)
            return {"status": "ok", "result": {"decision": "ALLOW", "policy_reasons": [],
                                               "entry_id": eid, "risk_signal": 0.0, "logged": True}}

        s.engine.execute_governed_action = fake
        base = await s.govern(dict(CONTROL), s.issue_token("alice", "user"))
        if base["decision"] != "ALLOW":
            self.skipTest("baseline control step not ALLOW in this environment")
        sink = aa.LocalAppendOnlyFileSink(os.path.join(d, "none.jsonl"))
        s.anchor_write_guard = aa.AnchorWriteGuard(storage.db_path, sink, max_unanchored_rows=0)
        env = await s.govern(dict(CONTROL), s.issue_token("alice", "user"))
        self.assertEqual(env["decision"], "BLOCK")
        self.assertIn("audit_anchor_lag", env["reasons"])
        self.assertIn("final_entry_id", env["audit"])
        self.assertTrue(storage.verify_chain()["valid"])

        class Boom:
            def check(self):
                raise RuntimeError("x")

        s.anchor_write_guard = Boom()
        env = await s.govern(dict(CONTROL), s.issue_token("alice", "user"))
        self.assertEqual(env["decision"], "BLOCK")

"""Rekor receipts: offline verification against Sigstore's real log and the
engine's fake Rekor, plus the Merkle maths against a brute-force tree."""
from __future__ import annotations

import base64
import copy
import hashlib
import importlib.util
import json
import random
from pathlib import Path

import pytest
from conftest import ROOT_DIR, World, build
from cryptography.hazmat.primitives import serialization
from haven_uev import RekorKey
from haven_uev.rekor import inclusion_root, leaf_hash, node_hash, verify_receipt
from haven_uev.trust import TrustInputError

LIVE = ROOT_DIR / "tests" / "fixtures" / "rekor_live"
SIGSTORE_KEY = ROOT_DIR / "config" / "rekor" / "rekor.sigstore.dev.pub"


def _pub(path: Path):
    return serialization.load_pem_public_key(path.read_bytes())


@pytest.fixture(scope="module")
def live():
    return (json.loads((LIVE / "receipt.json").read_text()), (LIVE / "head.txt").read_text().strip(),
            _pub(LIVE / "anchor_pub.pub"), _pub(SIGSTORE_KEY))


# --- the real Sigstore log -------------------------------------------------------------

def test_real_rekor_receipt_verifies(live):
    rec, head, ak, rk = live
    assert verify_receipt(rec, anchor_key=ak, rekor_key=rk, expected_head=head) == []


def _flip_hex(s: str) -> str:
    return ("0" if s[0] != "0" else "1") + s[1:]


@pytest.mark.parametrize("mutate,expect", [
    (lambda r: r.__setitem__("logIndex", r["logIndex"] + 1), "set_bad_signature"),
    (lambda r: r.__setitem__("integratedTime", r["integratedTime"] - 60), "set_bad_signature"),
    (lambda r: r.__setitem__("uuid", r["uuid"][:-1] + "0"), "uuid_not_this_entry"),
    (lambda r: r.__setitem__("logID", _flip_hex(r["logID"])), "wrong_log"),
    (lambda r: r["inclusionProof"].__setitem__("rootHash", _flip_hex(r["inclusionProof"]["rootHash"])),
     "inclusion_root_mismatch"),
    (lambda r: r["inclusionProof"]["hashes"].__setitem__(3, _flip_hex(r["inclusionProof"]["hashes"][3])),
     "inclusion_root_mismatch"),
    (lambda r: r["inclusionProof"]["hashes"].pop(), "inclusion_invalid:proof_wrong_length"),
    (lambda r: r["inclusionProof"].__setitem__("treeSize", r["inclusionProof"]["treeSize"] + 1),
     "checkpoint_not_this_tree"),
    (lambda r: r["inclusionProof"].__setitem__(
        "checkpoint", r["inclusionProof"]["checkpoint"].replace("\n", "\n ", 1)), "checkpoint_invalid"),
    (lambda r: r.__setitem__("signedEntryTimestamp", base64.b64encode(b"x" * 70).decode()),
     "set_bad_signature"),
    (lambda r: r.pop("uuid"), "receipt_malformed"),
    (lambda r: r.__setitem__("extra", 1), "receipt_malformed"),
    (lambda r: r.__setitem__("body", "!!"), "entry_unreadable"),
])
def test_tampered_real_receipt_is_rejected(live, mutate, expect):
    rec, head, ak, rk = live
    bad = copy.deepcopy(rec)
    mutate(bad)
    problems = verify_receipt(bad, anchor_key=ak, rekor_key=rk, expected_head=head)
    assert any(p.startswith(expect) for p in problems), problems


def test_real_receipt_for_another_head(live):
    rec, head, ak, rk = live
    assert "entry_not_this_head" in verify_receipt(rec, anchor_key=ak, rekor_key=rk,
                                                    expected_head="a" * 64)


def test_real_receipt_wrong_keys(live):
    from cryptography.hazmat.primitives.asymmetric import ec
    rec, head, ak, rk = live
    other = ec.generate_private_key(ec.SECP256R1()).public_key()
    p = verify_receipt(rec, anchor_key=other, rekor_key=rk, expected_head=head)
    assert "entry_not_anchor_key" in p and "entry_bad_signature" in p
    p = verify_receipt(rec, anchor_key=ak, rekor_key=other, expected_head=head)
    assert {"wrong_log", "set_bad_signature"} <= set(p)


def test_entry_body_swapped_for_another_entry(live):
    """A different (validly encoded) entry body breaks the leaf, uuid and SET."""
    rec, head, ak, rk = live
    body = json.loads(base64.b64decode(rec["body"]))
    body["spec"]["data"]["hash"]["value"] = "b" * 64
    bad = dict(rec, body=base64.b64encode(json.dumps(body).encode()).decode())
    p = verify_receipt(bad, anchor_key=ak, rekor_key=rk, expected_head=None)
    assert {"uuid_not_this_entry", "entry_bad_signature", "set_bad_signature"} <= set(p)


# --- Merkle maths, against a brute-force tree (RFC 9162 2.1.1 / 2.1.3.1) -------------------

def _mth(leaves):
    if len(leaves) == 1:
        return leaves[0]
    k = 1 << ((len(leaves) - 1).bit_length() - 1)
    return node_hash(_mth(leaves[:k]), _mth(leaves[k:]))


def _path(m, leaves):
    if len(leaves) == 1:
        return []
    k = 1 << ((len(leaves) - 1).bit_length() - 1)
    if m < k:
        return _path(m, leaves[:k]) + [_mth(leaves[k:])]
    return _path(m - k, leaves[k:]) + [_mth(leaves[:k])]


def test_inclusion_root_matches_a_brute_force_tree():
    for n in range(1, 70):
        leaves = [leaf_hash(f"leaf-{i}".encode()) for i in range(n)]
        root = _mth(leaves)
        for m in range(n):
            assert inclusion_root(m, n, leaves[m], _path(m, leaves)) == root, (m, n)


def test_inclusion_root_large_random_trees():
    rnd = random.Random(7)
    for _ in range(30):
        n = rnd.randint(70, 3000)
        leaves = [hashlib.sha256(rnd.randbytes(8)).digest() for _ in range(n)]
        m = rnd.randrange(n)
        assert inclusion_root(m, n, leaves[m], _path(m, leaves)) == _mth(leaves)


@pytest.mark.parametrize("idx,size", [(-1, 4), (4, 4), (0, 0)])
def test_inclusion_root_rejects_bad_positions(idx, size):
    with pytest.raises(ValueError):
        inclusion_root(idx, size, b"\0" * 32, [])


def test_inclusion_root_rejects_wrong_proof_length():
    leaves = [leaf_hash(bytes([i])) for i in range(9)]
    path = _path(5, leaves)
    for bad in (path[:-1], path + [path[0]]):
        with pytest.raises(ValueError):
            inclusion_root(5, 9, leaves[5], bad)


# --- in UEV-02, with the engine's Rekor anchor sink --------------------------------------------

def _engine_rekor_module():
    spec = importlib.util.spec_from_file_location(
        "_engine_rekor_tests", ROOT_DIR / "tests" / "test_audit_anchor_rekor.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture()
def rworld(tmp_path):
    """Evidence anchored through the engine's RekorAnchorSink and a fake Rekor."""
    import governed_stack.audit_anchor as aa
    from governed_stack.rekor_anchor import RekorClient
    fake = _engine_rekor_module().FakeRekor()
    w = build(tmp_path)
    sink = aa.RekorAnchorSink(RekorClient("https://rekor.test", opener=fake),
                              str(tmp_path / "receipts"), w.anchor_key, fake.pub_pem)
    aa.AnchorPublisher(w.db, sink, w.anchor_key, w.eng.crypto.provider, chain_id="test-chain").publish()
    anchors = [json.loads(p.read_text()) for p in sorted((tmp_path / "receipts").glob("*.json"))]
    assert anchors and all("rekor" in a for a in anchors)
    w.rekor_fake, w.rekor_anchors = fake, anchors
    return w


def test_uev02_verifies_rekor_receipts(rworld):
    _, c = rworld.assess(anchors=rworld.rekor_anchors,
                         rekor_keys=[RekorKey.from_pem(rworld.rekor_fake.pub_pem)], require_rekor=True)
    assert c["UEV-02"]["status"] == "PASS", c["UEV-02"]
    assert c["UEV-02"]["stats"]["rekor_verified"] == len(rworld.rekor_anchors)


def test_uev02_wrong_rekor_key_fails(rworld):
    from cryptography.hazmat.primitives.asymmetric import ec
    other = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    _, c = rworld.assess(anchors=rworld.rekor_anchors, rekor_keys=[RekorKey.from_pem(other)])
    assert "REKOR_RECEIPT_INVALID" in c["UEV-02"]["codes"]


def test_uev02_key_rotation_accepts_either_rekor_key(rworld):
    from cryptography.hazmat.primitives.asymmetric import ec
    other = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    _, c = rworld.assess(anchors=rworld.rekor_anchors, rekor_keys=[
        RekorKey.from_pem(other), RekorKey.from_pem(rworld.rekor_fake.pub_pem)])
    assert c["UEV-02"]["status"] == "PASS"


def test_uev02_tampered_receipt_fails(rworld):
    a = copy.deepcopy(rworld.rekor_anchors[-1])
    a["rekor"]["integratedTime"] += 1
    _, c = rworld.assess(anchors=[a], rekor_keys=[RekorKey.from_pem(rworld.rekor_fake.pub_pem)])
    assert "REKOR_RECEIPT_INVALID" in c["UEV-02"]["codes"]


def test_uev02_receipt_moved_to_another_checkpoint_fails(rworld):
    """A genuine receipt for one head, attached to a checkpoint of another."""
    import governed_stack.audit_anchor as aa
    from governed_stack.rekor_anchor import RekorClient
    first = rworld.rekor_anchors[-1]
    rworld.engine_run()
    sink = aa.RekorAnchorSink(RekorClient("https://rekor.test", opener=rworld.rekor_fake),
                              str(rworld.dir / "receipts"), rworld.anchor_key, rworld.rekor_fake.pub_pem)
    aa.AnchorPublisher(rworld.db, sink, rworld.anchor_key, rworld.eng.crypto.provider,
                       chain_id="test-chain").publish()
    second = [json.loads(p.read_text()) for p in sorted((rworld.dir / "receipts").glob("*.json"))][-1]
    assert second["row_count"] > first["row_count"]
    swapped = dict(second, rekor=first["rekor"])
    _, c = rworld.assess(anchors=[swapped], rekor_keys=[RekorKey.from_pem(rworld.rekor_fake.pub_pem)])
    bad = [f for f in c["UEV-02"]["findings"] if f["code"] == "REKOR_RECEIPT_INVALID"]
    assert bad and "entry_not_this_head" in bad[0]["problems"]


def test_uev02_rekor_order_regression_fails(rworld):
    """Two valid checkpoints whose Rekor entries are in the wrong order: the
    later chain head was logged earlier than the earlier one."""
    import governed_stack.audit_anchor as aa
    from governed_stack.rekor_anchor import RekorClient, build_hashedrekord, receipt_from_response
    first = rworld.rekor_anchors[-1]
    rworld.engine_run()
    client = RekorClient("https://rekor.test", opener=rworld.rekor_fake)
    sink = aa.RekorAnchorSink(client, str(rworld.dir / "receipts"), rworld.anchor_key,
                              rworld.rekor_fake.pub_pem)
    aa.AnchorPublisher(rworld.db, sink, rworld.anchor_key, rworld.eng.crypto.provider,
                       chain_id="test-chain").publish()
    second = [json.loads(p.read_text()) for p in sorted((rworld.dir / "receipts").glob("*.json"))][-1]
    # Re-log the FIRST head now, so its newest receipt has a higher index.
    resp = rworld.rekor_fake.open(type("R", (), {
        "full_url": "https://rekor.test/api/v1/log/entries", "get_method": lambda self: "POST",
        "data": json.dumps(build_hashedrekord(first["chain_head_hash"], rworld.anchor_key)).encode()})())
    relogged = dict(first, rekor=receipt_from_response(json.loads(resp.read())))
    assert relogged["rekor"]["logIndex"] > second["rekor"]["logIndex"]
    _, c = rworld.assess(anchors=[relogged, second], anchor_mode="prefix", max_unanchored_rows=5,
                         rekor_keys=[RekorKey.from_pem(rworld.rekor_fake.pub_pem)])
    assert "REKOR_ORDER_REGRESSED" in c["UEV-02"]["codes"]


def test_require_rekor_without_receipts_or_key_is_not_a_pass(rworld):
    _, c = rworld.assess(require_rekor=True)                # file-sink anchors: no receipts
    assert c["UEV-02"]["status"] == "INDETERMINATE"
    _, c = rworld.assess(anchors=rworld.rekor_anchors, require_rekor=True)   # no Rekor key
    assert c["UEV-02"]["status"] == "INDETERMINATE"
    _, c = rworld.assess(anchors=rworld.rekor_anchors)      # not required, no key: notes only
    assert c["UEV-02"]["status"] == "PASS"
    assert any("Rekor" in n for n in c["UEV-02"]["notes"])


def test_bad_rekor_key_inputs(world: World):
    with pytest.raises(TrustInputError):
        RekorKey.from_pem(world.eng.crypto.public_pem)    # RSA
    with pytest.raises(TrustInputError):
        world.trust(require_rekor="yes")


def test_checkpoint_signed_by_someone_else_is_rejected(live):
    """Same tree text and Rekor's key hint, but signed by another key: only a
    signature check can tell."""
    from cryptography.hazmat.primitives import hashes as _h
    from cryptography.hazmat.primitives.asymmetric import ec
    rec, head, ak, rk = live
    note = rec["inclusionProof"]["checkpoint"]
    text = note.partition("\n\n")[0] + "\n"
    der = rk.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    hint = hashlib.sha256(der).digest()[:4]
    forger = ec.generate_private_key(ec.SECP256R1())
    sig = forger.sign(text.encode(), ec.ECDSA(_h.SHA256()))
    forged = text + "\n— rekor.sigstore.dev " + base64.b64encode(hint + sig).decode() + "\n"
    bad = copy.deepcopy(rec)
    bad["inclusionProof"]["checkpoint"] = forged
    problems = verify_receipt(bad, anchor_key=ak, rekor_key=rk, expected_head=head)
    assert "checkpoint_invalid:checkpoint_bad_signature" in problems

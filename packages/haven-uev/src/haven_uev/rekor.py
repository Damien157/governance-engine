"""Offline verification of Sigstore Rekor receipts on anchor records.

An external anchor record may carry ``rekor``: the receipt Rekor returned when
the anchor's chain-head hash was logged as a ``hashedrekord`` entry. A valid
receipt shows a third party (the public Rekor log) recorded that exact head,
signed by the anchor key, at ``integratedTime``: the operator can't produce
one later by holding the anchor key alone.

Checked, offline, against a Rekor public key you supply (pin it from the
Sigstore TUF trusted root):

* the entry is a hashedrekord v0.0.1 over sha256 == the anchor's
  ``chain_head_hash``, carrying the anchor's own public key and a valid ECDSA
  signature by it over that digest;
* the log id is the Rekor key's id, and the uuid ends with the entry's leaf
  hash;
* the RFC 9162 inclusion proof leads from the leaf to ``rootHash``;
* Rekor's signed checkpoint (signed tree head) commits to that tree size and
  root;
* the signed entry timestamp covers body, integratedTime, logID and logIndex.

Not checked: that this receipt is Rekor's latest for the key (rollback needs a
fresh query, which an offline verifier can't make: supply your newest
checkpoint), and consistency between different tree heads.

Separately implemented from governed_stack.rekor_anchor (not imported). The
inclusion proof uses the inner/border decomposition of the audit path rather
than RFC 9162's loop; both compute the same root (tested against a brute-force
Merkle tree).
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
from typing import Any, Dict, List, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

RECEIPT_FIELDS = ("uuid", "body", "integratedTime", "logID", "logIndex",
                  "inclusionProof", "signedEntryTimestamp")
PROOF_FIELDS = ("logIndex", "rootHash", "treeSize", "hashes", "checkpoint")
_HEX = set("0123456789abcdef")
EM_DASH = "—"


def _sha(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def _der(pub: Any) -> bytes:
    return pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def _hex64(v: Any) -> bool:
    return isinstance(v, str) and len(v) == 64 and set(v) <= _HEX


def _int(v: Any) -> Optional[int]:
    return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else None


def leaf_hash(entry: bytes) -> bytes:
    return _sha(b"\x00" + entry)


def node_hash(left: bytes, right: bytes) -> bytes:
    return _sha(b"\x01" + left + right)


def inclusion_root(index: int, size: int, leaf: bytes, path: List[bytes]) -> bytes:
    """Root implied by an audit path (RFC 9162 2.1.3), computed by splitting
    the path into the 'inner' part (below the point where index and the last
    leaf diverge) and the 'border' part (left siblings above it)."""
    if not 0 <= index < size:
        raise ValueError("index_out_of_range")
    inner = (index ^ (size - 1)).bit_length()
    border = bin(index >> inner).count("1")
    if len(path) != inner + border:
        raise ValueError("proof_wrong_length")
    h = leaf
    for i in range(inner):
        h = node_hash(path[i], h) if (index >> i) & 1 else node_hash(h, path[i])
    for p in path[inner:]:
        h = node_hash(p, h)
    return h


def _ecdsa(pub: ec.EllipticCurvePublicKey, sig: bytes, msg: bytes, prehashed: bool = False) -> bool:
    try:
        algo = ec.ECDSA(utils.Prehashed(hashes.SHA256())) if prehashed else ec.ECDSA(hashes.SHA256())
        pub.verify(sig, msg, algo)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def checkpoint_tree(note: str, rekor_pub: ec.EllipticCurvePublicKey) -> Tuple[int, bytes]:
    """(tree size, root) from a checkpoint note signed by this Rekor key.
    Format: origin / size / b64(root) / [extensions], blank line, then
    signature lines '<em dash> <name> <b64(4-byte key hint || sig)>'."""
    if not isinstance(note, str) or "\n\n" not in note:
        raise ValueError("checkpoint_unsigned")
    body, _, sig_block = note.partition("\n\n")
    body += "\n"
    lines = body.split("\n")
    if len(lines) < 4 or not lines[1].isdigit():
        raise ValueError("checkpoint_malformed")
    size = int(lines[1])
    root = base64.b64decode(lines[2], validate=True)
    if len(root) != 32:
        raise ValueError("checkpoint_malformed")
    hint = _sha(_der(rekor_pub))[:4]
    for line in sig_block.split("\n"):
        parts = line.split(" ")
        if len(parts) != 3 or parts[0] != EM_DASH:
            continue
        try:
            raw = base64.b64decode(parts[2], validate=True)
        except (binascii.Error, ValueError):
            continue
        if raw[:4] == hint and _ecdsa(rekor_pub, raw[4:], body.encode()):
            return size, root
    raise ValueError("checkpoint_bad_signature")


def verify_receipt(receipt: Any, *, anchor_key: ec.EllipticCurvePublicKey,
                   rekor_key: ec.EllipticCurvePublicKey,
                   expected_head: Optional[str]) -> List[str]:
    """Problems with one receipt; empty means it verifies."""
    # Every required field must be present; unknown fields are ignored (as
    # governed_stack.rekor_anchor does). Nothing is read from an unknown field,
    # and the signed ones (body, integratedTime, logID, logIndex under the SET,
    # the proof under the checkpoint) are each verified below.
    if not isinstance(receipt, dict) or not set(RECEIPT_FIELDS) <= set(receipt):
        return ["receipt_malformed"]
    p = receipt.get("inclusionProof")
    if not isinstance(p, dict) or not set(PROOF_FIELDS) <= set(p):
        return ["receipt_malformed"]
    problems: List[str] = []
    try:
        body = base64.b64decode(receipt["body"], validate=True)
        entry = json.loads(body)
        spec = entry["spec"]
        if entry.get("kind") != "hashedrekord" or entry.get("apiVersion") != "0.0.1":
            problems.append("entry_not_hashedrekord")
        h = spec["data"]["hash"]
        digest = h.get("value")
        if h.get("algorithm") != "sha256" or not _hex64(digest):
            return problems + ["entry_bad_digest"]
        if expected_head is not None and digest != expected_head:
            problems.append("entry_not_this_head")
        pem = base64.b64decode(spec["signature"]["publicKey"]["content"], validate=True)
        try:
            entry_key = serialization.load_pem_public_key(pem)
            same = _der(entry_key) == _der(anchor_key)
        except ValueError:
            same = False
        if not same:
            problems.append("entry_not_anchor_key")
        sig = base64.b64decode(spec["signature"]["content"], validate=True)
        if not _ecdsa(anchor_key, sig, bytes.fromhex(digest), prehashed=True):
            problems.append("entry_bad_signature")
    except (binascii.Error, ValueError, KeyError, TypeError, AttributeError):
        return problems + ["entry_unreadable"]

    if receipt["logID"] != _sha(_der(rekor_key)).hex():
        problems.append("wrong_log")
    leaf = leaf_hash(body)
    if not isinstance(receipt["uuid"], str) or not receipt["uuid"].endswith(leaf.hex()):
        problems.append("uuid_not_this_entry")

    idx, size = _int(p["logIndex"]), _int(p["treeSize"])
    root_hex = p["rootHash"]
    if idx is None or size is None or not _hex64(root_hex) or not isinstance(p["hashes"], list) \
            or not all(_hex64(x) for x in p["hashes"]) or _int(receipt["logIndex"]) is None \
            or _int(receipt["integratedTime"]) is None:
        return problems + ["proof_malformed"]
    try:
        root = inclusion_root(idx, size, leaf, [bytes.fromhex(x) for x in p["hashes"]])
        if root.hex() != root_hex:
            problems.append("inclusion_root_mismatch")
    except ValueError as exc:
        problems.append(f"inclusion_invalid:{exc}")
    try:
        cp_size, cp_root = checkpoint_tree(p["checkpoint"], rekor_key)
        if cp_size != size or cp_root.hex() != root_hex:
            problems.append("checkpoint_not_this_tree")
    except (ValueError, binascii.Error) as exc:
        problems.append(f"checkpoint_invalid:{exc}")
    set_msg = json.dumps({"body": receipt["body"], "integratedTime": receipt["integratedTime"],
                          "logID": receipt["logID"], "logIndex": receipt["logIndex"]},
                         sort_keys=True, separators=(",", ":")).encode()
    try:
        set_sig = base64.b64decode(receipt["signedEntryTimestamp"], validate=True)
    except (binascii.Error, ValueError, TypeError):
        set_sig = b""
    if not _ecdsa(rekor_key, set_sig, set_msg):
        problems.append("set_bad_signature")
    return problems


def describe(receipt: Dict[str, Any]) -> Dict[str, Any]:
    return {"logIndex": receipt.get("logIndex"), "integratedTime": receipt.get("integratedTime")}

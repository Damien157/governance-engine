"""Sigstore Rekor as the public, append-only anchor log for the chain head.

What goes to Rekor: a ``hashedrekord`` v0.0.1 entry whose ``data.hash`` is
**exactly the chain-head hash** (``sha256``, hex), plus the anchor key's ECDSA
signature over that digest and the anchor *public* key. No row content,
metadata, policy reasons, chain ids, row counts or other identifiers are sent.

What comes back and is saved locally (a *receipt*): ``uuid``, ``logIndex``,
``integratedTime``, ``logID``, the canonical entry ``body``, the RFC 6962
inclusion proof (``hashes``, ``rootHash``, ``treeSize``, proof ``logIndex``)
with Rekor's **signed checkpoint** (signed tree head), and the
``signedEntryTimestamp``.

``verify_receipt`` checks a receipt fully **offline** against a pinned Rekor
public key: entry content (digest, anchor key, signature), leaf hash vs uuid,
Merkle inclusion up to ``rootHash``, the signed checkpoint (tree size + root),
and the signed entry timestamp (binds ``integratedTime`` / ``logIndex``).

Rekor's public key is pinned in ``config/rekor/rekor.sigstore.dev.pub``
(sha256(DER) = log ID ``c0d23d6a...801d``). Fetched from
``https://rekor.sigstore.dev/api/v1/log/publicKey`` on 2026-11-29 and matching
the published Sigstore log ID; production should take it from the Sigstore TUF
trusted root and rotate with it.

Rollback reference: Rekor ``logIndex`` / tree size only increase and live off
the agent's host. ``RekorClient.latest_receipt_for_key`` fetches the newest
entry for the anchor key at verify time; only that fresh query counts as a
rollback reference. Local receipt files (and any receipt handed over as a
file) are a cache of proofs, never the rollback reference.

Index kinds: a Rekor entry's top-level ``logIndex`` is **global** (it keeps
growing across shards); ``verification.inclusionProof.logIndex`` is the index
**within one shard's tree** and is used only for the Merkle proof. Rollback
comparisons use the global index on both sides (``global_log_index``).

The HTTP client is stdlib only (https, no redirects, timeouts). Unit tests use
a fake Rekor; ``scripts/rekor_anchor_smoke.py`` is the manual live check.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .anchor_key import AnchorPublicKey

REKOR_PUBLIC_URL = "https://rekor.sigstore.dev"
PINNED_REKOR_KEY_PATH = os.path.join(
    os.path.dirname(__file__), "..", "..", "config", "rekor", "rekor.sigstore.dev.pub"
)
_HEX64 = re.compile(r"\A[0-9a-f]{64}\Z")


class RekorError(RuntimeError):
    """Rekor unreachable, refused the entry, or returned something unusable."""


def load_pinned_rekor_key(path: Optional[str] = None) -> bytes:
    with open(path or PINNED_REKOR_KEY_PATH, "rb") as fh:
        return fh.read()


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _sha(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


# ---------------------------------------------------------------------------
# Entry construction (digest only)
# ---------------------------------------------------------------------------


def build_hashedrekord(head_hex: str, signer: Any) -> Dict[str, Any]:
    """hashedrekord over the chain-head digest. ``signer`` needs
    ``sign_digest(32 bytes)`` and ``public_pem`` (an anchor key)."""
    if not isinstance(head_hex, str) or not _HEX64.match(head_hex):
        raise ValueError("head must be 64 lowercase hex chars")
    sig = signer.sign_digest(bytes.fromhex(head_hex))
    return {
        "apiVersion": "0.0.1",
        "kind": "hashedrekord",
        "spec": {
            "data": {"hash": {"algorithm": "sha256", "value": head_hex}},
            "signature": {
                "content": _b64(sig),
                "publicKey": {"content": _b64(signer.public_pem)},
            },
        },
    }


# ---------------------------------------------------------------------------
# Receipts
# ---------------------------------------------------------------------------

_RECEIPT_KEYS = ("uuid", "body", "integratedTime", "logID", "logIndex",
                 "inclusionProof", "signedEntryTimestamp")


def parse_log_index(value: Any) -> Optional[int]:
    """Strict, fail-closed parse of a Rekor ``logIndex``: a non-negative int.

    Returns None (never raises) for a missing value, None, bool (``int(True)``
    is 1), str, float or any other type, and for negative values."""
    if isinstance(value, bool):
        return None
    if not isinstance(value, int):
        return None
    if value < 0:
        return None
    return int(value)


def global_log_index(receipt: Any) -> Optional[int]:
    """The receipt's **global** Rekor ``logIndex`` (top level), never the
    shard-local ``inclusionProof.logIndex``. None if missing or unparseable."""
    if not isinstance(receipt, dict):
        return None
    return parse_log_index(receipt.get("logIndex"))


def _strict_index(value: Any) -> int:
    idx = parse_log_index(value)
    if idx is None:
        raise ValueError("bad_log_index")
    return idx


def receipt_from_response(doc: Any) -> Dict[str, Any]:
    """Normalise Rekor's ``{uuid: LogEntry}`` response into a receipt."""
    if not isinstance(doc, dict) or len(doc) != 1:
        raise RekorError("rekor_bad_response:shape")
    uuid, e = next(iter(doc.items()))
    try:
        v = e["verification"]
        p = v["inclusionProof"]
        return {
            "uuid": str(uuid),
            "body": str(e["body"]),
            "integratedTime": int(e["integratedTime"]),
            "logID": str(e["logID"]),
            "logIndex": _strict_index(e["logIndex"]),  # global
            "inclusionProof": {
                "logIndex": _strict_index(p["logIndex"]),  # shard-local
                "rootHash": str(p["rootHash"]),
                "treeSize": int(p["treeSize"]),
                "hashes": [str(h) for h in p["hashes"]],
                "checkpoint": str(p["checkpoint"]),
            },
            "signedEntryTimestamp": str(v["signedEntryTimestamp"]),
        }
    except (KeyError, TypeError, ValueError) as ex:
        raise RekorError(f"rekor_bad_response:{type(ex).__name__}") from ex


def receipt_tree_size(receipt: Dict[str, Any]) -> int:
    return int(receipt["inclusionProof"]["treeSize"])


# ---------------------------------------------------------------------------
# Offline verification
# ---------------------------------------------------------------------------


def _leaf_hash(body: bytes) -> bytes:
    return _sha(b"\x00" + body)


def _node(left: bytes, right: bytes) -> bytes:
    return _sha(b"\x01" + left + right)


def root_from_inclusion_proof(index: int, size: int, leaf: bytes, proof: List[bytes]) -> bytes:
    """RFC 9162 section 2.1.3.2 inclusion-proof verification."""
    if index < 0 or size <= 0 or index >= size:
        raise ValueError("index_out_of_range")
    fn, sn, r = index, size - 1, leaf
    for p in proof:
        if sn == 0:
            raise ValueError("proof_too_long")
        if fn & 1 or fn == sn:
            r = _node(p, r)
            while not (fn & 1) and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = _node(r, p)
        fn >>= 1
        sn >>= 1
    if sn != 0:
        raise ValueError("proof_too_short")
    return r


def _ecdsa_ok(pub: ec.EllipticCurvePublicKey, sig: bytes, msg: bytes) -> bool:
    try:
        pub.verify(sig, msg, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def verify_checkpoint(note: str, rekor_pub: ec.EllipticCurvePublicKey) -> Tuple[int, bytes]:
    """Verify Rekor's signed checkpoint note; return ``(tree_size, root)``.

    Note: ``<origin>\\n<size>\\n<b64 root>\\n[ext lines]\\n\\n— <name> <b64(keyhint4||sig)>\\n``.
    """
    sep = note.find("\n\n")
    if sep < 0:
        raise ValueError("checkpoint_unsigned")
    text, sigs = note[: sep + 1], note[sep + 2:]
    lines = text.split("\n")
    if len(lines) < 4:
        raise ValueError("checkpoint_malformed")
    size, root = int(lines[1]), base64.b64decode(lines[2], validate=True)
    der = rekor_pub.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    hint = _sha(der)[:4]
    for line in sigs.splitlines():
        if not line.startswith("\u2014 "):
            continue
        parts = line.split(" ")
        if len(parts) != 3:
            continue
        raw = base64.b64decode(parts[2], validate=True)
        if raw[:4] == hint and _ecdsa_ok(rekor_pub, raw[4:], text.encode()):
            return size, root
    raise ValueError("checkpoint_bad_signature")


def _set_payload(r: Dict[str, Any]) -> bytes:
    return json.dumps(
        {
            "body": r["body"],
            "integratedTime": int(r["integratedTime"]),
            "logID": r["logID"],
            "logIndex": int(r["logIndex"]),
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode()


def verify_receipt(
    receipt: Any,
    *,
    anchor_key: AnchorPublicKey,
    rekor_public_pem: bytes,
    expected_digest: Optional[str],
) -> Tuple[List[str], Optional[str]]:
    """Offline check of one receipt. Returns ``(reasons, digest_in_entry)``;
    empty reasons means valid. ``expected_digest=None`` accepts whatever digest
    the (verified) entry holds, for reference receipts."""
    try:
        rekor_pub = serialization.load_pem_public_key(rekor_public_pem)
        if not isinstance(rekor_pub, ec.EllipticCurvePublicKey):
            return ["rekor_key_not_ecdsa"], None
        if not isinstance(receipt, dict) or any(k not in receipt for k in _RECEIPT_KEYS):
            return ["receipt_malformed"], None
        reasons: List[str] = []
        body = base64.b64decode(receipt["body"], validate=True)
        entry = json.loads(body)
        spec = entry["spec"]
        if entry.get("kind") != "hashedrekord" or entry.get("apiVersion") != "0.0.1":
            reasons.append("entry_not_hashedrekord")
        h = spec["data"]["hash"]
        digest = str(h["value"])
        if h.get("algorithm") != "sha256" or not _HEX64.match(digest):
            reasons.append("entry_bad_digest")
        if expected_digest is not None and digest != expected_digest:
            reasons.append("entry_digest_mismatch")
        entry_pub = base64.b64decode(spec["signature"]["publicKey"]["content"], validate=True)
        try:
            same_key = AnchorPublicKey(entry_pub).public_pem == anchor_key.public_pem
        except Exception:
            same_key = False
        if not same_key:
            reasons.append("entry_wrong_anchor_key")
        sig = base64.b64decode(spec["signature"]["content"], validate=True)
        if not _HEX64.match(digest) or not anchor_key.verify_digest(bytes.fromhex(digest), sig):
            reasons.append("entry_bad_signature")

        der = rekor_pub.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        if receipt["logID"] != _sha(der).hex():
            reasons.append("wrong_log_id")
        leaf = _leaf_hash(body)
        if str(receipt["uuid"])[-64:] != leaf.hex():
            reasons.append("uuid_leaf_mismatch")
        p = receipt["inclusionProof"]
        try:
            root = root_from_inclusion_proof(
                int(p["logIndex"]), int(p["treeSize"]), leaf,
                [bytes.fromhex(x) for x in p["hashes"]],
            )
            if root.hex() != p["rootHash"]:
                reasons.append("inclusion_root_mismatch")
        except ValueError as ex:
            reasons.append(f"inclusion_invalid:{ex}")
            root = b""
        try:
            size, cp_root = verify_checkpoint(p["checkpoint"], rekor_pub)
            if size != int(p["treeSize"]) or cp_root.hex() != p["rootHash"]:
                reasons.append("checkpoint_mismatch")
        except (ValueError, binascii.Error) as ex:
            reasons.append(f"checkpoint_invalid:{ex}")
        set_sig = base64.b64decode(receipt["signedEntryTimestamp"], validate=True)
        if not _ecdsa_ok(rekor_pub, set_sig, _set_payload(receipt)):
            reasons.append("set_bad_signature")
        return reasons, digest
    except Exception as ex:
        return [f"receipt_unverifiable:{type(ex).__name__}"], None


# ---------------------------------------------------------------------------
# Client (online; only the publisher and the reference fetch use it)
# ---------------------------------------------------------------------------


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        raise RekorError(f"redirect_refused:{code}")


class RekorClient:
    def __init__(
        self,
        base_url: str = REKOR_PUBLIC_URL,
        *,
        timeout_s: float = 20.0,
        opener: Optional[Any] = None,
    ):
        if not base_url.startswith("https://"):
            raise ValueError("rekor url must be https://")
        self.base_url = base_url.rstrip("/")
        self.timeout_s = timeout_s
        self._opener = opener or urllib.request.build_opener(_NoRedirect())

    def _call(self, method: str, path: str, doc: Any = None) -> Any:
        data = None if doc is None else json.dumps(doc).encode()
        req = urllib.request.Request(
            self.base_url + path,
            data=data,
            method=method,
            headers={"Content-Type": "application/json", "Accept": "application/json"},
        )
        try:
            with self._opener.open(req, timeout=self.timeout_s) as resp:
                status = getattr(resp, "status", 200)
                raw = resp.read(8 * 1024 * 1024)
        except RekorError:
            raise
        except Exception as e:
            raise RekorError(f"rekor_unreachable:{type(e).__name__}") from e
        if status not in (200, 201):
            raise RekorError(f"rekor_http_{status}")
        try:
            return json.loads(raw)
        except ValueError as e:
            raise RekorError("rekor_bad_response:json") from e

    def submit(self, entry: Dict[str, Any]) -> Dict[str, Any]:
        return receipt_from_response(self._call("POST", "/api/v1/log/entries", entry))

    def get_entry(self, uuid: str) -> Dict[str, Any]:
        if not re.fullmatch(r"[0-9a-f]{64,80}", uuid):
            raise ValueError("bad uuid")
        return receipt_from_response(self._call("GET", f"/api/v1/log/entries/{uuid}"))

    def search_by_public_key(self, public_pem: bytes) -> List[str]:
        doc = self._call(
            "POST",
            "/api/v1/index/retrieve",
            {"publicKey": {"format": "x509", "content": _b64(public_pem)}},
        )
        if not isinstance(doc, list):
            raise RekorError("rekor_bad_response:index")
        return [str(u) for u in doc]

    def latest_receipt_for_key(self, public_pem: bytes) -> Optional[Dict[str, Any]]:
        """Newest entry (highest **global** logIndex) for the anchor key: the
        off-box rollback reference. None if the key has no entries.

        Uses Rekor's search index (``/api/v1/index/retrieve``), then fetches
        every returned entry; the verifier still checks the chosen entry
        against the pinned Rekor key."""
        best: Optional[Dict[str, Any]] = None
        for u in self.search_by_public_key(public_pem):
            r = self.get_entry(u)
            if best is None or r["logIndex"] > best["logIndex"]:
                best = r
        return best


__all__ = [
    "REKOR_PUBLIC_URL",
    "RekorError",
    "RekorClient",
    "build_hashedrekord",
    "global_log_index",
    "parse_log_index",
    "receipt_from_response",
    "receipt_tree_size",
    "root_from_inclusion_proof",
    "verify_checkpoint",
    "verify_receipt",
    "load_pinned_rekor_key",
]

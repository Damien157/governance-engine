"""Off-box anchoring for govkit's risk-commitment chain.

The commitment chain is hash-linked and signed, but a hash chain cannot show
that its newest records were deleted, and the database and engine key both
live on the agent's host. This module anchors the chain head off the box
with the repo's existing anchoring framework (governed_stack.audit_anchor):
the same signed checkpoint records, the same sinks (Rekor, git ref, S3
Object Lock), the same sequence validation, divergence check and Rekor
receipt / rollback checks. Only the chain snapshot differs: it comes from
govkit's commitment table instead of the engine's audit_log.

Keys: the anchor key is ECDSA P-256 (governed_stack.anchor_key) and MUST be
separate from the engine key (checked, hard failure). It SHOULD also be
separate from the audit-log anchor key: the Rekor rollback check asks Rekor
for the newest entry signed by the anchor key, so two chains sharing one
anchor key would each look like a rollback of the other. Pass the audit
anchor key's public PEM in `other_anchor_pems` to have that refused.

chain_id: "govkit_risk_commitments:<db file name>" by default, so these
anchors can sit in the same sink as audit-log anchors without being mixed up
(every record is signed over its chain_id).

Requires the governance-engine repo's src/ on sys.path.
"""
from __future__ import annotations

import base64
import os
import time
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Sequence

from governed_stack import audit_anchor as aa
from governed_stack.anchor_key import key_separation_problems

CHAIN_ID_PREFIX = "govkit_risk_commitments:"


class CommitmentChainAnchor:
    """Publish and verify off-box anchors of a govkit commitment chain.

    store: a govkit RiskCommitmentStore (engine.commitments).
    engine_verify: verify(message, sig) for the engine key, used to check
        every commitment record before anchoring or comparing.
    engine_public_pem: the engine key's public PEM (key separation check).
    anchor_key: an anchor signer (AnchorSigningKey / RemoteAnchorSigner) for
        publish, or a verify-only AnchorPublicKey for verify.
    """

    def __init__(self, store: Any, engine_verify: Callable[[bytes, bytes], bool],
                 engine_public_pem: bytes, sink: aa.AnchorSink, anchor_key: Any, *,
                 chain_id: str, other_anchor_pems: Sequence[bytes] = (),
                 clock: Callable[[], float] = time.time) -> None:
        if not chain_id:
            raise ValueError("chain_id is required")
        problems = key_separation_problems(anchor_key.public_pem, engine_public_pem, env={})
        problems += [f"shared_key:other_anchor_key:{i}" for i, pem in enumerate(other_anchor_pems)
                     if _same_key(pem, anchor_key.public_pem)]
        if problems:
            raise aa.AnchorRefused("key_separation:" + ",".join(problems))
        self.store = store
        self.engine_verify = engine_verify
        self.engine_public_pem = engine_public_pem
        self.sink = sink
        self.anchor_key = anchor_key
        self.chain_id = chain_id
        self._clock = clock

    # ------------------------------------------------------------ snapshot
    def snapshot(self) -> Dict[str, Any]:
        """Verify the whole chain (hashes, links, signatures, openings) and
        return its ordered record hashes."""
        res = self.store.verify_chain(self.engine_verify)
        hashes = self.store.record_hashes()
        ok = bool(res.get("valid")) and len(hashes) == res.get("records")
        return {"ok": ok, "hashes": hashes, "chain_result": res}

    # ------------------------------------------------------------ publish
    def publish(self, *, heartbeat: bool = False) -> Optional[Dict[str, Any]]:
        """Anchor the current head. Refuses (AnchorRefused) to anchor a chain
        that does not verify, or that no longer contains every published
        anchor's head at its position, so a rewritten or truncated chain can
        never be "healed" by anchoring it. Returns None if the head is already
        anchored and heartbeat is False."""
        snap = self.snapshot()
        if not snap["ok"]:
            raise aa.AnchorRefused(f"local_chain_invalid:{snap['chain_result'].get('reason')}")
        mine, reasons = aa.validate_anchor_sequence(self.sink.read_all(), self.anchor_key, self.chain_id)
        if reasons:
            raise aa.AnchorRefused("sink_anchors_invalid:" + ",".join(reasons))
        diverged = aa.compare_chain_to_anchors(snap["hashes"], mine)
        if diverged:
            raise aa.AnchorRefused("local_chain_diverges_from_sink:" + ",".join(diverged))
        n = len(snap["hashes"])
        last = mine[-1] if mine else None
        if last is not None and last["row_count"] == n and not heartbeat:
            return None
        now = float(self._clock())
        if last is not None and now < float(last["timestamp"]):
            raise aa.AnchorRefused("clock_before_last_anchor")
        record: Dict[str, Any] = {
            "v": aa.ANCHOR_VERSION,
            "kind": aa.ANCHOR_KIND,
            "chain_id": self.chain_id,
            "row_count": n,
            "chain_head_hash": snap["hashes"][-1] if n else aa.GENESIS_HASH,
            "timestamp": now,
            "timestamp_iso": datetime.fromtimestamp(now, timezone.utc).isoformat(),
            "prev_anchor_sha256": aa.anchor_digest(last) if last else aa.GENESIS_HASH,
            "key_id": str(getattr(self.anchor_key, "key_id", "") or ""),
        }
        payload = aa.anchor_payload(record)
        sig = self.anchor_key.sign(payload)
        if not self.anchor_key.verify(payload, sig):
            raise aa.AnchorRefused("anchor_self_verify_failed")
        record["signature"] = base64.b64encode(sig).decode()
        self.sink.publish(record)
        return record

    # ------------------------------------------------------------ verify
    def verify(self, *, max_unanchored_rows: int = 0, min_anchors: int = 1,
               max_anchor_age_s: Optional[float] = None, now: Optional[float] = None,
               rekor: Optional[aa.RekorCheck] = None) -> Dict[str, Any]:
        """Compare the local commitment chain with the published anchors.
        Fail closed: valid only if the anchors verify, link and advance without
        forking; every commitment record verifies; every anchored head sits at
        its position (rewrites, inserts, forks); no anchor is past the end of
        the chain (deleted newest records, rollback); at most
        max_unanchored_rows records after the last anchor; and with `rekor`,
        every anchor's receipt verifies and a fresh Rekor query shows nothing
        newer. An unreadable sink is a failure, never a pass."""
        out = aa._result(self.chain_id, self.anchor_key)
        reasons: List[str] = out["reasons"]
        try:
            try:
                anchors = self.sink.read_all()
            except Exception as e:
                reasons.append(f"anchor_store_unreachable:{type(e).__name__}")
                return self._finish(out)
            shared = key_separation_problems(self.anchor_key.public_pem, self.engine_public_pem, env={})
            out["anchor_key_is_audit_key"] = bool(shared)
            reasons.extend(shared)
            mine, seq = aa.validate_anchor_sequence(anchors, self.anchor_key, self.chain_id)
            reasons.extend(seq)
            out["anchors_checked"] = len(mine)
            if len(mine) < max(1, min_anchors):
                reasons.append(f"missing_anchors:{len(mine)}<{max(1, min_anchors)}")
            snap = self.snapshot()
            out["row_count"] = len(snap["hashes"])
            if not snap["ok"]:
                reasons.append(f"commitment_chain_invalid:{snap['chain_result'].get('reason')}")
            reasons.extend(aa.compare_chain_to_anchors(snap["hashes"], mine))
            if rekor is not None:
                reasons.extend(aa._check_rekor(mine, snap["hashes"], self.anchor_key, rekor, out))
            if mine:
                last = mine[-1]
                tail = len(snap["hashes"]) - int(last["row_count"])
                out["last_anchor_row_count"] = last["row_count"]
                out["unanchored_rows"] = max(0, tail)
                if tail > max_unanchored_rows:
                    reasons.append(f"unanchored_rows:{tail}>{max_unanchored_rows}")
                if max_anchor_age_s is not None:
                    age = float(time.time() if now is None else now) - float(last["timestamp"])
                    if age > max_anchor_age_s:
                        reasons.append(f"anchor_stale:{int(age)}s>{int(max_anchor_age_s)}s")
        except Exception as e:
            reasons.append(f"verifier_error:{type(e).__name__}")
        return self._finish(out)

    @staticmethod
    def _finish(out: Dict[str, Any]) -> Dict[str, Any]:
        out["reasons"] = list(dict.fromkeys(out["reasons"]))
        out["valid"] = not out["reasons"]
        return out


def default_chain_id(db_path: Optional[str]) -> str:
    return CHAIN_ID_PREFIX + (os.path.basename(str(db_path)) if db_path else ":memory:")


def _same_key(pem_a: bytes, pem_b: bytes) -> bool:
    from cryptography.hazmat.primitives import serialization
    try:
        der = lambda p: serialization.load_pem_public_key(p).public_bytes(  # noqa: E731
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        return der(pem_a) == der(pem_b)
    except Exception:
        return False

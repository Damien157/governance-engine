"""Off-box anchoring for the signed audit hash chain.

Gap this addresses: the audit chain (``AuditStorage``) and its signing key live
on the agent's machine, so an agent with box access could rewrite rows, re-hash
the chain, re-sign it with the local key and rewrite the local #35 anchor.
Local verification would then pass.

This module publishes signed checkpoints ``{chain_id, row_count,
chain_head_hash, timestamp, prev_anchor_sha256, key_id, signature}`` to an
``AnchorSink`` and verifies the local chain against them. It is read-only on
the audit DB (it verifies a SQLite backup copy) and does not change
``AuditStorage``'s write path.

What it protects: history up to the last published anchor, *only if* the
anchor store is one the agent's host has NO write access to at all (WORM /
object lock in a separate account), and the anchor signing key is one the
agent cannot use. Rows after the last anchor are not protected;
``max_unanchored_rows`` bounds how many the verifier tolerates (default 0).

Row-hash coverage: anchors commit to ``entry_hash`` values, so they vouch for
exactly what the row hash covers. Until PR #39 (fix/audit-sign-metadata)
merges, the row hash does NOT cover ``metadata`` / ``policy_reasons``, so a
published chain head vouches for rows whose metadata / policy_reasons can be
edited without detection. After #39, new rows hash those columns and anchors
cover them with no change here. See docs/AUDIT_ANCHORING.md.

Sinks shipped:
- ``LocalAppendOnlyFileSink``: JSONL, O_APPEND. TESTS / DEMOS ONLY: not WORM.
- ``S3ObjectLockSink``: UNTESTED-LIVE skeleton (boto3 optional, imported
  lazily; unit tests use a fake client; no live AWS call has been made).
- ``HttpsPostSink``: UNTESTED-LIVE skeleton (stdlib urllib, https only,
  redirects refused; unit tests use a fake opener).
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import os
import shutil
import sqlite3
import tempfile
import time
import urllib.request
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .key_providers import SigningKeyProvider

GENESIS_HASH = "0" * 64
ANCHOR_VERSION = 1
ANCHOR_KIND = "audit_chain_anchor"
_ANCHOR_FIELDS = frozenset(
    {
        "v",
        "kind",
        "chain_id",
        "row_count",
        "chain_head_hash",
        "timestamp",
        "timestamp_iso",
        "prev_anchor_sha256",
        "key_id",
        "signature",
    }
)


class AnchorError(RuntimeError):
    """Anchor publish / read failed. Callers must treat this as fail-closed."""


class AnchorRefused(AnchorError):
    """Publisher refused to anchor (local chain invalid or diverged from sink)."""


def _c14n(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def anchor_payload(record: Dict[str, Any]) -> bytes:
    """Bytes the anchor signature covers: every field except ``signature``."""
    return _c14n({k: v for k, v in record.items() if k != "signature"})


def anchor_digest(record: Dict[str, Any]) -> str:
    """SHA-256 over the full canonical record (incl. signature); links anchors."""
    return hashlib.sha256(_c14n(record)).hexdigest()


def _is_hex64(v: Any) -> bool:
    return isinstance(v, str) and len(v) == 64 and all(c in "0123456789abcdef" for c in v)


# ---------------------------------------------------------------------------
# Local chain snapshot (read-only on the live DB)
# ---------------------------------------------------------------------------


@dataclass
class ChainSnapshot:
    hashes: List[str]
    rows_valid: bool
    broken_entries: List[str] = field(default_factory=list)
    link_breaks: List[int] = field(default_factory=list)

    @property
    def row_count(self) -> int:
        return len(self.hashes)

    @property
    def head(self) -> str:
        return self.hashes[-1] if self.hashes else GENESIS_HASH

    @property
    def ok(self) -> bool:
        return self.rows_valid and not self.link_breaks


def snapshot_chain(db_path: str, audit_verifier: SigningKeyProvider) -> ChainSnapshot:
    """Verify every row under ``audit_verifier`` (a pinned public key) and
    return the ordered entry hashes.

    Row hashing / signature checks are delegated to
    ``AuditStorage.verify_chain`` (single source of truth for the row body, so
    the #39 hash-schema change applies here unchanged), run on a SQLite backup
    copy with the local #35 anchor disabled. The live DB is opened read-only
    and never written.
    """
    if not db_path or not os.path.isfile(db_path):
        raise AnchorError("audit_db_missing")
    from certified_governance_unified import AuditStorage, CryptoEngine

    tmpdir = tempfile.mkdtemp(prefix="audit-anchor-")
    try:
        copy = os.path.join(tmpdir, "audit.db")
        src = sqlite3.connect(f"file:{os.path.abspath(db_path)}?mode=ro", uri=True)
        dst = sqlite3.connect(copy)
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()
        storage = AuditStorage(copy, CryptoEngine(provider=audit_verifier), anchor_path="")
        try:
            res = storage.verify_chain(_check_anchor=False)
            rows = storage.conn.execute(
                "SELECT prev_hash, entry_hash FROM audit_log ORDER BY timestamp ASC, rowid ASC"
            ).fetchall()
        finally:
            storage.close()
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)

    hashes = [str(r["entry_hash"]) for r in rows]
    link_breaks = []
    prev = GENESIS_HASH
    for i, r in enumerate(rows):
        if r["prev_hash"] != prev or not _is_hex64(r["entry_hash"]):
            link_breaks.append(i)
        prev = r["entry_hash"]
    if int(res.get("entries_checked", -1)) != len(rows):
        link_breaks.append(-1)
    return ChainSnapshot(
        hashes=hashes,
        rows_valid=not res["broken_entries"],
        broken_entries=list(res["broken_entries"]),
        link_breaks=link_breaks,
    )


# ---------------------------------------------------------------------------
# Sinks
# ---------------------------------------------------------------------------


class AnchorSink(ABC):
    """Where anchors go. Must be write-once for the agent's host."""

    #: Informational only; the verifier never trusts this flag.
    claims_worm: bool = False

    @abstractmethod
    def publish(self, record: Dict[str, Any]) -> str:
        """Durably store one signed anchor record; return a receipt string."""

    @abstractmethod
    def read_all(self) -> List[Dict[str, Any]]:
        """Every stored anchor, oldest first. Raise if unreadable."""


class LocalAppendOnlyFileSink(AnchorSink):
    """JSONL file opened O_APPEND. FOR TESTS / DEMOS ONLY: not WORM; any
    process that can write the file can rewrite or delete it."""

    claims_worm = False

    def __init__(self, path: str):
        self.path = path

    def publish(self, record: Dict[str, Any]) -> str:
        line = _c14n(record) + b"\n"
        os.makedirs(os.path.dirname(os.path.abspath(self.path)) or ".", exist_ok=True)
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            try:
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_EX)
            except ImportError:  # pragma: no cover - non-POSIX
                pass
            os.write(fd, line)
            os.fsync(fd)
        finally:
            os.close(fd)
        return f"file:{self.path}:{anchor_digest(record)}"

    def read_all(self) -> List[Dict[str, Any]]:
        if not os.path.exists(self.path):
            return []
        out: List[Dict[str, Any]] = []
        with open(self.path, "rb") as fh:
            for i, raw in enumerate(fh):
                if not raw.strip():
                    continue
                try:
                    doc = json.loads(raw)
                except Exception as e:
                    raise AnchorError(f"sink_malformed_line:{i}") from e
                if not isinstance(doc, dict):
                    raise AnchorError(f"sink_malformed_line:{i}")
                out.append(doc)
        return out


class S3ObjectLockSink(AnchorSink):
    """UNTESTED-LIVE skeleton: one object per anchor in a bucket with S3 Object
    Lock enabled. Each PUT sets ``ObjectLockMode`` (COMPLIANCE by default), a
    retain-until date, and ``IfNoneMatch='*'`` so an existing key is never
    overwritten. ``read_all`` lists *object versions* (not just current keys)
    so a delete marker cannot hide a locked anchor.

    boto3 is optional and imported only if no ``client`` is passed. No live
    AWS call has been made from this repo. The bucket's Object Lock config and
    the IAM policy (agent host: PutObject only, ideally a separate account)
    decide whether this is actually WORM.
    """

    claims_worm = True

    def __init__(
        self,
        bucket: str,
        *,
        prefix: str = "audit-anchors/",
        retention_days: int = 365 * 7,
        mode: str = "COMPLIANCE",
        client: Optional[Any] = None,
    ):
        if mode not in ("COMPLIANCE", "GOVERNANCE"):
            raise ValueError("mode must be COMPLIANCE or GOVERNANCE")
        if retention_days < 1:
            raise ValueError("retention_days must be >= 1")
        if client is None:
            try:
                import boto3  # type: ignore[import-not-found]
            except ImportError as e:
                raise AnchorError("boto3 not installed (optional dependency)") from e
            client = boto3.client("s3")
        self.bucket = bucket
        self.prefix = prefix
        self.retention_days = retention_days
        self.mode = mode
        self._s3 = client

    def _key(self, record: Dict[str, Any]) -> str:
        return (
            f"{self.prefix}{record['chain_id']}/"
            f"{int(record['row_count']):012d}-{anchor_digest(record)[:32]}.json"
        )

    def publish(self, record: Dict[str, Any]) -> str:
        key = self._key(record)
        retain = datetime.now(timezone.utc) + timedelta(days=self.retention_days)
        resp = self._s3.put_object(
            Bucket=self.bucket,
            Key=key,
            Body=_c14n(record),
            ContentType="application/json",
            ChecksumAlgorithm="SHA256",
            ObjectLockMode=self.mode,
            ObjectLockRetainUntilDate=retain,
            IfNoneMatch="*",
        )
        return f"s3://{self.bucket}/{key}#{(resp or {}).get('VersionId', '')}"

    def read_all(self) -> List[Dict[str, Any]]:
        docs: List[Dict[str, Any]] = []
        kwargs: Dict[str, Any] = {"Bucket": self.bucket, "Prefix": self.prefix}
        while True:
            page = self._s3.list_object_versions(**kwargs)
            for v in page.get("Versions", []):
                obj = self._s3.get_object(Bucket=self.bucket, Key=v["Key"], VersionId=v["VersionId"])
                try:
                    doc = json.loads(obj["Body"].read())
                except Exception as e:
                    raise AnchorError(f"sink_malformed_object:{v['Key']}") from e
                if not isinstance(doc, dict):
                    raise AnchorError(f"sink_malformed_object:{v['Key']}")
                docs.append(doc)
            if not page.get("IsTruncated"):
                break
            kwargs["KeyMarker"] = page.get("NextKeyMarker")
            kwargs["VersionIdMarker"] = page.get("NextVersionIdMarker")
        docs.sort(key=lambda d: (int(d.get("row_count", -1)), float(d.get("timestamp", 0))))
        return docs


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        raise AnchorError(f"redirect_refused:{code}")


class HttpsPostSink(AnchorSink):
    """UNTESTED-LIVE skeleton: POST each anchor as JSON to ``publish_url``; GET
    ``list_url`` for a JSON array of all anchors. https only, redirects refused.
    Without ``list_url`` ``read_all`` raises, so publish/verify fail closed.
    Whether the receiver is append-only is the receiver's property, not ours.
    """

    claims_worm = False

    def __init__(
        self,
        publish_url: str,
        *,
        list_url: Optional[str] = None,
        auth_header: Optional[str] = None,
        timeout_s: float = 10.0,
        opener: Optional[Any] = None,
    ):
        for u in (publish_url, list_url):
            if u is not None and not u.startswith("https://"):
                raise ValueError("anchor sink urls must be https://")
        self.publish_url = publish_url
        self.list_url = list_url
        self._auth = auth_header
        self.timeout_s = timeout_s
        self._opener = opener or urllib.request.build_opener(_NoRedirect())

    def _headers(self) -> Dict[str, str]:
        h = {"Content-Type": "application/json"}
        if self._auth:
            h["Authorization"] = self._auth
        return h

    def publish(self, record: Dict[str, Any]) -> str:
        req = urllib.request.Request(
            self.publish_url, data=_c14n(record), headers=self._headers(), method="POST"
        )
        with self._opener.open(req, timeout=self.timeout_s) as resp:
            status = getattr(resp, "status", 200)
            if status not in (200, 201):
                raise AnchorError(f"sink_http_{status}")
        return f"https:{self.publish_url}:{anchor_digest(record)}"

    def read_all(self) -> List[Dict[str, Any]]:
        if not self.list_url:
            raise AnchorError("sink_unreadable:no_list_url")
        req = urllib.request.Request(self.list_url, headers=self._headers(), method="GET")
        with self._opener.open(req, timeout=self.timeout_s) as resp:
            status = getattr(resp, "status", 200)
            if status != 200:
                raise AnchorError(f"sink_http_{status}")
            docs = json.loads(resp.read(16 * 1024 * 1024).decode())
        if not isinstance(docs, list) or not all(isinstance(d, dict) for d in docs):
            raise AnchorError("sink_malformed_list")
        return docs


# ---------------------------------------------------------------------------
# Anchor sequence validation + compare (shared by publisher and verifier)
# ---------------------------------------------------------------------------


def validate_anchor_sequence(
    anchors: Sequence[Dict[str, Any]],
    anchor_verifier: SigningKeyProvider,
    chain_id: str,
) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Check signatures, linkage and monotonicity of this chain's anchors.

    Records for other chain_ids are skipped (each is signed over its own
    chain_id, so it cannot stand in for this chain). Returns
    ``(valid_records_in_order, reasons)``; any reason means fail closed.
    """
    reasons: List[str] = []
    mine: List[Dict[str, Any]] = []
    seen_parents: Dict[str, int] = {}
    prev_digest = GENESIS_HASH
    prev: Optional[Dict[str, Any]] = None
    for i, rec in enumerate(anchors):
        if not isinstance(rec, dict) or set(rec) != _ANCHOR_FIELDS:
            reasons.append(f"anchor_malformed:{i}")
            continue
        if rec["chain_id"] != chain_id:
            continue
        rc, ts = rec["row_count"], rec["timestamp"]
        if (
            rec["v"] != ANCHOR_VERSION
            or rec["kind"] != ANCHOR_KIND
            or type(rc) is not int
            or rc < 0
            or not isinstance(ts, (int, float))
            or isinstance(ts, bool)
            or not math.isfinite(float(ts))
            or not _is_hex64(rec["chain_head_hash"])
            or not _is_hex64(rec["prev_anchor_sha256"])
            or not isinstance(rec["signature"], str)
            or (rc == 0 and rec["chain_head_hash"] != GENESIS_HASH)
        ):
            reasons.append(f"anchor_malformed:{i}")
            continue
        try:
            sig = base64.b64decode(rec["signature"], validate=True)
            sig_ok = anchor_verifier.verify(anchor_payload(rec), sig)
        except Exception:
            sig_ok = False
        if not sig_ok:
            reasons.append(f"anchor_bad_signature:{i}")
            continue
        parent = rec["prev_anchor_sha256"]
        if parent in seen_parents:
            # Two validly signed anchors claim the same parent: divergent histories.
            reasons.append(f"anchor_fork:{seen_parents[parent]}/{i}")
        seen_parents[parent] = i
        if parent != prev_digest:
            reasons.append(f"anchor_link_broken:{i}")
        if prev is not None:
            if rc < prev["row_count"] or float(ts) < float(prev["timestamp"]):
                reasons.append(f"anchor_regressed:{i}")
            elif rc == prev["row_count"] and rec["chain_head_hash"] != prev["chain_head_hash"]:
                reasons.append(f"anchor_fork:same_row_count:{i}")
        mine.append(rec)
        prev_digest = anchor_digest(rec)
        prev = rec
    return mine, reasons


def compare_chain_to_anchors(
    hashes: Sequence[str], anchors: Sequence[Dict[str, Any]]
) -> List[str]:
    """Core compare: every anchor's head must sit at its row position in the
    local chain. A rewritten or re-signed row at or before an anchor changes
    every later entry_hash, so the anchored head no longer matches."""
    reasons: List[str] = []
    n = len(hashes)
    head = hashes[-1] if hashes else GENESIS_HASH
    matched_any = False
    for i, a in enumerate(anchors):
        rc = int(a["row_count"])
        if rc == 0:
            continue
        if n < rc:
            reasons.append(f"truncated_past_anchor:{i}:{n}<{rc}")
        elif hashes[rc - 1] != a["chain_head_hash"]:
            reasons.append(f"anchor_head_mismatch:{i}@{rc}")
            if matched_any:
                # Shares an anchored prefix with the published chain, then
                # diverges: a second chain grown from the same history.
                reasons.append(f"fork_after_anchor:{i}@{rc}")
        else:
            matched_any = True
    if anchors and n < int(anchors[-1]["row_count"]):
        older = [
            i
            for i, a in enumerate(anchors)
            if int(a["row_count"]) == n and a["chain_head_hash"] == head
        ]
        if older:
            # Local head equals an older anchored head: DB restored / rolled back.
            reasons.append(f"rollback:local_head_is_anchor_{older[-1]}")
    return reasons


# ---------------------------------------------------------------------------
# Publisher
# ---------------------------------------------------------------------------


class AnchorPublisher:
    """Publishes signed checkpoints of the local chain head to a sink.

    Run from a scheduler (cron / sidecar timer) or call ``maybe_publish`` at
    checkpoints. Refuses (``AnchorRefused``) to anchor a chain that does not
    verify under the pinned audit key, or that no longer contains every
    published anchor's head at its position, so a rewritten / truncated log
    can never be "healed" by anchoring the new history.

    ``anchor_signer`` should be a ``RemoteSignerKeyProvider`` (key off the
    agent's box). A local provider works for tests but defeats the purpose.
    """

    def __init__(
        self,
        db_path: str,
        sink: AnchorSink,
        anchor_signer: SigningKeyProvider,
        audit_verifier: SigningKeyProvider,
        *,
        chain_id: Optional[str] = None,
        clock: Callable[[], float] = time.time,
    ):
        self.db_path = db_path
        self.sink = sink
        self.signer = anchor_signer
        self.audit_verifier = audit_verifier
        self.chain_id = chain_id or os.path.basename(str(db_path))
        self._clock = clock

    def _existing(self) -> List[Dict[str, Any]]:
        mine, reasons = validate_anchor_sequence(self.sink.read_all(), self.signer, self.chain_id)
        if reasons:
            raise AnchorRefused("sink_anchors_invalid:" + ",".join(reasons))
        return mine

    def publish(self, *, heartbeat: bool = False) -> Optional[Dict[str, Any]]:
        """Anchor the current head. Returns the record, or None if the head is
        already anchored and ``heartbeat`` is False."""
        snap = snapshot_chain(self.db_path, self.audit_verifier)
        if not snap.ok:
            raise AnchorRefused(
                f"local_chain_invalid:broken={len(snap.broken_entries)}"
                f",link_breaks={len(snap.link_breaks)}"
            )
        existing = self._existing()
        diverged = compare_chain_to_anchors(snap.hashes, existing)
        if diverged:
            raise AnchorRefused("local_chain_diverges_from_sink:" + ",".join(diverged))
        last = existing[-1] if existing else None
        if last is not None and last["row_count"] == snap.row_count and not heartbeat:
            return None
        now = float(self._clock())
        if last is not None and now < float(last["timestamp"]):
            raise AnchorRefused("clock_before_last_anchor")
        record: Dict[str, Any] = {
            "v": ANCHOR_VERSION,
            "kind": ANCHOR_KIND,
            "chain_id": self.chain_id,
            "row_count": snap.row_count,
            "chain_head_hash": snap.head,
            "timestamp": now,
            "timestamp_iso": datetime.fromtimestamp(now, timezone.utc).isoformat(),
            "prev_anchor_sha256": anchor_digest(last) if last else GENESIS_HASH,
            "key_id": str(self.signer.key_id or ""),
        }
        payload = anchor_payload(record)
        sig = self.signer.sign(payload)
        if not self.signer.verify(payload, sig):
            raise AnchorRefused("anchor_self_verify_failed")
        record["signature"] = base64.b64encode(sig).decode()
        self.sink.publish(record)
        return record

    def maybe_publish(
        self, *, min_new_rows: int = 1, max_interval_s: Optional[float] = None
    ) -> Optional[Dict[str, Any]]:
        """Checkpoint helper: publish when >= ``min_new_rows`` rows are
        unanchored, or when ``max_interval_s`` has passed since the last
        anchor and at least one row is unanchored."""
        existing = self._existing()
        last_rc = existing[-1]["row_count"] if existing else 0
        last_ts = float(existing[-1]["timestamp"]) if existing else 0.0
        snap = snapshot_chain(self.db_path, self.audit_verifier)
        new_rows = snap.row_count - last_rc
        due = new_rows >= max(1, min_new_rows) or (
            max_interval_s is not None
            and new_rows > 0
            and float(self._clock()) - last_ts >= max_interval_s
        )
        if not existing:
            due = True  # first anchor always published ("no anchors" never means fine)
        return self.publish() if due else None


# ---------------------------------------------------------------------------
# Verifier
# ---------------------------------------------------------------------------


def _result(cid: str, anchor_verifier: Any) -> Dict[str, Any]:
    return {
        "valid": False,
        "reasons": [],
        "chain_id": cid,
        "row_count": None,
        "anchors_checked": 0,
        "last_anchor_row_count": None,
        "unanchored_rows": None,
        "anchor_key_id": getattr(anchor_verifier, "key_id", None),
        "anchor_key_is_audit_key": None,
    }


def verify_against_anchors(
    db_path: str,
    anchors: Sequence[Dict[str, Any]],
    *,
    anchor_verifier: SigningKeyProvider,
    audit_verifier: SigningKeyProvider,
    chain_id: Optional[str] = None,
    max_unanchored_rows: int = 0,
    max_anchor_age_s: Optional[float] = None,
    min_anchors: int = 1,
    now: Optional[float] = None,
) -> Dict[str, Any]:
    """Compare the local audit chain against published anchors. Fail closed.

    ``valid`` is True only if: the anchors verify under the pinned
    ``anchor_verifier`` and link / advance without forking; every row verifies
    under the pinned ``audit_verifier``; every anchored head sits at its row
    position (catches rewritten, re-signed, inserted rows and forks); no
    anchor is past the end of the chain (truncation / rollback); there are
    >= ``min_anchors`` anchors; at most ``max_unanchored_rows`` rows follow
    the last anchor; and, if set, the last anchor is no older than
    ``max_anchor_age_s``. Any exception becomes ``verifier_error:<Type>``.
    """
    cid = chain_id or os.path.basename(str(db_path))
    out = _result(cid, anchor_verifier)
    reasons: List[str] = out["reasons"]
    try:
        out["anchor_key_is_audit_key"] = anchor_verifier.public_pem == audit_verifier.public_pem
        mine, seq_reasons = validate_anchor_sequence(anchors, anchor_verifier, cid)
        reasons.extend(seq_reasons)
        out["anchors_checked"] = len(mine)
        need = max(1, min_anchors)
        if len(mine) < need:
            reasons.append(f"missing_anchors:{len(mine)}<{need}")

        snap = snapshot_chain(db_path, audit_verifier)
        out["row_count"] = snap.row_count
        if not snap.rows_valid:
            reasons.append(f"rows_invalid:{len(snap.broken_entries)}")
        if snap.link_breaks:
            reasons.append(f"chain_link_broken:{snap.link_breaks[0]}")

        reasons.extend(compare_chain_to_anchors(snap.hashes, mine))

        if mine:
            last = mine[-1]
            out["last_anchor_row_count"] = last["row_count"]
            tail = snap.row_count - int(last["row_count"])
            out["unanchored_rows"] = max(0, tail)
            if tail > max_unanchored_rows:
                reasons.append(f"unanchored_rows:{tail}>{max_unanchored_rows}")
            if max_anchor_age_s is not None:
                t = float(time.time() if now is None else now)
                age = t - float(last["timestamp"])
                if age > max_anchor_age_s:
                    reasons.append(f"anchor_stale:{int(age)}s>{int(max_anchor_age_s)}s")
    except Exception as e:
        reasons.append(f"verifier_error:{type(e).__name__}")
    out["valid"] = not reasons
    return out


def verify_with_sink(db_path: str, sink: AnchorSink, **kwargs: Any) -> Dict[str, Any]:
    """``verify_against_anchors`` reading from ``sink``. If the anchor store
    cannot be read (network down, auth error, malformed listing) the result is
    ``valid=False`` with ``anchor_store_unreachable:<Type>``: never a quiet pass."""
    try:
        anchors = sink.read_all()
    except Exception as e:
        cid = kwargs.get("chain_id") or os.path.basename(str(db_path))
        out = _result(cid, kwargs.get("anchor_verifier"))
        out["reasons"].append(f"anchor_store_unreachable:{type(e).__name__}")
        return out
    return verify_against_anchors(db_path, anchors, **kwargs)


__all__ = [
    "AnchorError",
    "AnchorRefused",
    "AnchorSink",
    "LocalAppendOnlyFileSink",
    "S3ObjectLockSink",
    "HttpsPostSink",
    "AnchorPublisher",
    "ChainSnapshot",
    "snapshot_chain",
    "anchor_payload",
    "anchor_digest",
    "validate_anchor_sequence",
    "compare_chain_to_anchors",
    "verify_against_anchors",
    "verify_with_sink",
]

"""Verifier-side high-water mark for the off-box anchor check.

The verifier remembers the newest state it has fully verified and refuses to
go backwards (``verify_against_anchors(..., state=AnchorStateStore(path))``).
It catches a rollback that no single run can see on its own, notably:

* the anchor *store* itself being rolled back (a force-pushed git branch, a
  truncated JSONL sink, an older receipt cache) together with the audit DB and
  its #35 anchor: every file is then self-consistent and old;
* ``--offline`` Rekor checks, which cannot query Rekor.

It is **defence in depth, not the rollback reference**. The reference is still
a fresh Rekor query (docs/AUDIT_ANCHORING.md). A state file an attacker can
write can simply be rewound or deleted, so it only counts when it lives on the
*verifier's* host, where the agent has no write access. ``rollback_check`` is
never upgraded because a state file exists; the result carries a separate
``state_check``.

Fail closed: a missing file (unless the caller opted in to creating it), an
unreadable or corrupt file, an unknown version, a chain-id mismatch and a
file writable by group/others are all failures. The file is only ever
advanced, and only after a fully valid verification.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import tempfile
import time
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Optional, Sequence

try:  # POSIX; the lock is best effort elsewhere
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore[assignment]

STATE_VERSION = 1
_FIELDS = frozenset(
    {
        "v", "chain_id", "row_count", "chain_head_hash", "anchors_checked",
        "last_anchor_digest", "rekor_log_index", "verified_at", "sha256",
    }
)


class AnchorStateError(RuntimeError):
    """The state file cannot be trusted (corrupt, unreadable, regressing)."""


@dataclass(frozen=True)
class VerifiedCheckpoint:
    chain_id: str
    row_count: int
    chain_head_hash: str
    anchors_checked: int
    last_anchor_digest: str
    rekor_log_index: Optional[int]
    verified_at: float


def _body(cp: VerifiedCheckpoint) -> Dict[str, Any]:
    d = asdict(cp)
    d["v"] = STATE_VERSION
    return d


def _digest(body: Dict[str, Any]) -> str:
    raw = json.dumps(body, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    return hashlib.sha256(raw).hexdigest()


def _is_int(v: Any) -> bool:
    return type(v) is int and v >= 0


def _is_hex64(v: Any) -> bool:
    return isinstance(v, str) and len(v) == 64 and all(c in "0123456789abcdef" for c in v)


def _parse(raw: bytes) -> VerifiedCheckpoint:
    try:
        doc = json.loads(raw)
    except Exception as e:
        raise AnchorStateError("not_json") from e
    if not isinstance(doc, dict) or set(doc) != _FIELDS:
        raise AnchorStateError("bad_fields")
    if doc["v"] != STATE_VERSION or type(doc["v"]) is not int:
        raise AnchorStateError(f"unknown_version:{doc['v']!r}")
    claimed = doc.pop("sha256")
    if claimed != _digest(doc):  # corruption check only, not tamper-proof
        raise AnchorStateError("checksum_mismatch")
    ts = doc["verified_at"]
    ok = (
        isinstance(doc["chain_id"], str) and doc["chain_id"] != ""
        and _is_int(doc["row_count"]) and _is_int(doc["anchors_checked"])
        and _is_hex64(doc["chain_head_hash"]) and _is_hex64(doc["last_anchor_digest"])
        and (doc["rekor_log_index"] is None or _is_int(doc["rekor_log_index"]))
        and isinstance(ts, (int, float)) and not isinstance(ts, bool)
    )
    if not ok:
        raise AnchorStateError("bad_values")
    return VerifiedCheckpoint(
        chain_id=doc["chain_id"], row_count=doc["row_count"],
        chain_head_hash=doc["chain_head_hash"], anchors_checked=doc["anchors_checked"],
        last_anchor_digest=doc["last_anchor_digest"], rekor_log_index=doc["rekor_log_index"],
        verified_at=float(ts),
    )


class AnchorStateStore:
    """One state file per verifier host and chain."""

    def __init__(self, path: str, *, allow_create: bool = False) -> None:
        self.path = os.path.abspath(str(path))
        #: first run only: a missing file is initialised instead of a failure.
        self.allow_create = allow_create

    # -- read ---------------------------------------------------------------

    def load(self) -> Optional[VerifiedCheckpoint]:
        """The saved checkpoint, ``None`` if the file does not exist.
        Raises ``AnchorStateError`` for anything untrustworthy."""
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            return None
        except OSError as e:
            raise AnchorStateError(f"unreadable:{type(e).__name__}") from e
        if not stat.S_ISREG(st.st_mode):
            raise AnchorStateError("not_a_regular_file")
        if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise AnchorStateError("writable_by_group_or_others")
        try:
            with open(self.path, "rb") as fh:
                raw = fh.read()
        except OSError as e:
            raise AnchorStateError(f"unreadable:{type(e).__name__}") from e
        return _parse(raw)

    # -- compare ------------------------------------------------------------

    def problems(
        self,
        saved: Optional[VerifiedCheckpoint],
        *,
        chain_id: str,
        hashes: Sequence[str],
        anchor_digests: Sequence[str],
        rekor_log_index: Optional[int],
    ) -> List[str]:
        """Reasons the current, otherwise valid, state goes backwards from
        ``saved`` or forks from it. Empty list: consistent."""
        if saved is None:
            return [] if self.allow_create else ["state_missing"]
        out: List[str] = []
        if saved.chain_id != chain_id:
            return [f"state_chain_id_mismatch:{saved.chain_id}!={chain_id}"]
        n = len(hashes)
        if n < saved.row_count:
            out.append(f"state_rollback:rows_fewer:{n}<{saved.row_count}")
        elif saved.row_count > 0 and hashes[saved.row_count - 1] != saved.chain_head_hash:
            out.append(f"state_fork:head_not_in_chain:{saved.row_count}")
        k = len(anchor_digests)
        if k < saved.anchors_checked:
            out.append(f"state_rollback:anchors_fewer:{k}<{saved.anchors_checked}")
        elif saved.anchors_checked > 0 and anchor_digests[saved.anchors_checked - 1] != saved.last_anchor_digest:
            out.append(f"state_fork:anchor_not_in_store:{saved.anchors_checked}")
        if saved.rekor_log_index is not None:
            if rekor_log_index is None or rekor_log_index < saved.rekor_log_index:
                out.append(f"state_rollback:rekor_index_lower:{rekor_log_index}<{saved.rekor_log_index}")
        return out

    # -- write --------------------------------------------------------------

    def commit(self, cp: VerifiedCheckpoint) -> None:
        """Atomically advance the file. Never lowers it: under a lock, a saved
        checkpoint that is already ahead is kept; one at the same row count
        with a different head is a fork and raises."""
        d = os.path.dirname(self.path) or "."
        os.makedirs(d, exist_ok=True)
        lock_fh = open(self.path + ".lock", "a+")  # noqa: SIM115
        try:
            if fcntl is not None:
                fcntl.flock(lock_fh, fcntl.LOCK_EX)
            cur = self.load()
            if cur is not None:
                if cur.chain_id != cp.chain_id:
                    raise AnchorStateError("chain_id_mismatch_on_commit")
                if cur.row_count == cp.row_count and cur.chain_head_hash != cp.chain_head_hash:
                    raise AnchorStateError("fork_on_commit")
                if (cur.row_count, cur.anchors_checked) > (cp.row_count, cp.anchors_checked):
                    return  # a concurrent verify already got further: keep it
            body = _body(cp)
            body["sha256"] = _digest(body)
            fd, tmp = tempfile.mkstemp(prefix=".anchor-state-", dir=d)
            try:
                with os.fdopen(fd, "wb") as fh:
                    fh.write(json.dumps(body, sort_keys=True, indent=2).encode() + b"\n")
                    fh.flush()
                    os.fsync(fh.fileno())
                os.chmod(tmp, 0o600)
                os.replace(tmp, self.path)
            except BaseException:
                if os.path.exists(tmp):
                    os.unlink(tmp)
                raise
        finally:
            lock_fh.close()


def make_checkpoint(
    *, chain_id: str, hashes: Sequence[str], anchor_digests: Sequence[str],
    rekor_log_index: Optional[int], now: Optional[float] = None,
) -> VerifiedCheckpoint:
    return VerifiedCheckpoint(
        chain_id=chain_id,
        row_count=len(hashes),
        chain_head_hash=hashes[-1] if hashes else "0" * 64,
        anchors_checked=len(anchor_digests),
        last_anchor_digest=anchor_digests[-1] if anchor_digests else "0" * 64,
        rekor_log_index=rekor_log_index,
        verified_at=float(time.time() if now is None else now),
    )


__all__ = [
    "AnchorStateError", "AnchorStateStore", "VerifiedCheckpoint", "make_checkpoint",
    "STATE_VERSION",
]

"""Off-box anchoring for the hash-chained audit log.

The audit log (``certified_governance_unified.AuditStorage``) is a SHA-256 hash
chain of RSA-signed rows, with a signed head anchor file beside the DB (#35).
Everything there lives on the agent's host, so anyone who controls that host
(and its signing key) can rewrite, roll back or truncate the log and re-sign
it. This module publishes **signed checkpoints** of the chain to a store the
agent's host is meant to have *no* write access to, and checks the local chain
against them.

Checkpoint (``Checkpoint``): ``{v, log_id, seq, tip_hash, running_hash,
created_at}``, canonical JSON, signed by a checkpoint key.

* ``seq`` is the number of rows covered (rows 0..seq-1, in ``verify_chain``
  order: ``timestamp ASC, rowid ASC``).
* ``tip_hash`` is the ``entry_hash`` of row ``seq-1``.
* ``running_hash`` folds every covered ``entry_hash`` from genesis:
  ``R_0 = "0"*64``, ``R_i = sha256("haven-audit-anchor/v1|" + R_{i-1} + "|" + h_i)``.

Roles are split on purpose:

* ``AnchorWriter.append_checkpoint`` is for the **publisher**, which must run
  somewhere that holds the anchor's write credential. The deployment has to
  keep that credential off the agent host; this code cannot enforce that.
* ``AnchorReader.fetch_checkpoints`` is all the agent host needs (read-only).

``AnchorVerifier`` fails (``ok=False``) on: a local hash/signature mismatch
(``hash_mismatch``), a failed local #35 head anchor (``local_anchor:*``), a fork
(``fork:index_<i>``, ``fork:running_hash@<seq>``,
``fork:conflicting_checkpoints@<seq>``), a rollback to an earlier anchored state
(``rollback:*``), a truncated tail (``truncated_tail:*``), an unreachable anchor
(``anchor_unreachable:*``), garbage from the anchor (``anchor_garbage:*``), and
an empty anchor while the log has rows (``anchor_empty``, unless
``allow_empty``). Any failure from the remote side fails closed; nothing passes
quietly.

Coverage note: a checkpoint commits to each row's ``entry_hash``. Whatever the
row hash does not cover (on main: ``metadata``, ``policy_reasons``, the score
columns and ``trace_id``) is not covered by the anchor either. See
docs/AUDIT_ANCHOR.md.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import logging
import math
import os
import re
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Protocol, Sequence

logger = logging.getLogger(__name__)

GENESIS_HASH = "0" * 64
CHECKPOINT_VERSION = 1
_RUNNING_DOMAIN = "haven-audit-anchor/v1"
_HEX64 = re.compile(r"\A[0-9a-f]{64}\Z")
_CHECKPOINT_FIELDS = frozenset({"v", "log_id", "seq", "tip_hash", "running_hash", "created_at"})

SignFn = Callable[[bytes], bytes]
VerifyFn = Callable[[bytes, bytes], bool]


class AnchorError(Exception):
    """Base class for anchor errors."""


class AnchorUnavailable(AnchorError):
    """The anchor store could not be reached or did not answer in time."""


class AnchorGarbage(AnchorError):
    """The anchor store answered with something that is not a valid checkpoint."""


class AnchorRefused(AnchorError):
    """The publisher refused to anchor a chain that does not verify."""


# ---------------------------------------------------------------------------
# Checkpoints
# ---------------------------------------------------------------------------


def running_hash(entry_hashes: Sequence[str], upto: Optional[int] = None) -> str:
    """Fold ``entry_hashes[:upto]`` into one running hash (genesis = 64 zeros)."""
    r = GENESIS_HASH
    for h in entry_hashes[: len(entry_hashes) if upto is None else upto]:
        r = hashlib.sha256(f"{_RUNNING_DOMAIN}|{r}|{h}".encode()).hexdigest()
    return r


def _canonical(obj: Dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


@dataclass(frozen=True)
class Checkpoint:
    log_id: str
    seq: int
    tip_hash: str
    running_hash: str
    created_at: float

    def body(self) -> Dict[str, Any]:
        return {
            "v": CHECKPOINT_VERSION,
            "log_id": self.log_id,
            "seq": int(self.seq),
            "tip_hash": self.tip_hash,
            "running_hash": self.running_hash,
            "created_at": float(self.created_at),
        }

    def payload(self) -> bytes:
        """The exact bytes that are signed."""
        return _canonical(self.body())

    def encode(self, sign: SignFn) -> bytes:
        sig = base64.b64encode(sign(self.payload())).decode("ascii")
        return _canonical({"checkpoint": self.body(), "signature": sig})

    @classmethod
    def decode(cls, data: Any, verify: VerifyFn, expected_log_id: str) -> "Checkpoint":
        """Parse and authenticate one published checkpoint.

        Raises ``AnchorGarbage`` for anything that is not a well-formed,
        correctly signed checkpoint for ``expected_log_id``.
        """
        if not isinstance(data, (bytes, bytearray)):
            raise AnchorGarbage("not_bytes")
        try:
            doc = json.loads(bytes(data).decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as e:
            raise AnchorGarbage(f"not_json:{type(e).__name__}") from e
        if not isinstance(doc, dict) or set(doc) != {"checkpoint", "signature"}:
            raise AnchorGarbage("bad_envelope")
        body, sig_b64 = doc["checkpoint"], doc["signature"]
        if not isinstance(body, dict) or set(body) != _CHECKPOINT_FIELDS:
            raise AnchorGarbage("bad_fields")
        if body["v"] != CHECKPOINT_VERSION or type(body["v"]) is not int:
            raise AnchorGarbage("bad_version")
        seq = body["seq"]
        if type(seq) is not int or seq < 1:
            raise AnchorGarbage("bad_seq")
        for k in ("tip_hash", "running_hash"):
            if not isinstance(body[k], str) or not _HEX64.match(body[k]):
                raise AnchorGarbage(f"bad_{k}")
        if not isinstance(body["log_id"], str) or not body["log_id"]:
            raise AnchorGarbage("bad_log_id")
        ca = body["created_at"]
        if type(ca) not in (int, float) or not math.isfinite(float(ca)):
            raise AnchorGarbage("bad_created_at")
        if not isinstance(sig_b64, str):
            raise AnchorGarbage("bad_signature")
        try:
            sig = base64.b64decode(sig_b64, validate=True)
        except (binascii.Error, ValueError) as e:
            raise AnchorGarbage("bad_signature") from e
        cp = cls(
            log_id=body["log_id"],
            seq=seq,
            tip_hash=body["tip_hash"],
            running_hash=body["running_hash"],
            created_at=float(ca),
        )
        try:
            ok = bool(verify(cp.payload(), sig))
        except Exception:
            ok = False
        if not ok:
            raise AnchorGarbage("bad_signature")
        # Checked after the signature so a forged log_id reads as forged.
        if cp.log_id != expected_log_id:
            raise AnchorGarbage("wrong_log_id")
        return cp


# ---------------------------------------------------------------------------
# Backend interface
# ---------------------------------------------------------------------------


class AnchorReader(Protocol):
    """Read side: the only part the agent host needs."""

    def fetch_checkpoints(self) -> List[bytes]:
        """All published checkpoints, oldest first. Raise AnchorUnavailable."""
        ...


class AnchorWriter(Protocol):
    """Write side: only the publisher, holding a credential the agent host
    must not have, may use this. Append-only: there is no replace/delete."""

    def append_checkpoint(self, data: bytes) -> None:
        """Append one encoded checkpoint. Raise AnchorUnavailable on failure."""
        ...


class InMemoryAnchorStore:
    """Local test double: an append-only list with separate reader/writer
    handles and failure injection. Not a security boundary."""

    def __init__(self) -> None:
        self._items: List[bytes] = []
        self._lock = threading.Lock()
        self.unreachable = False
        # When set, readers get this instead of the real items (garbage tests).
        self.forced_response: Optional[Any] = None

    def reader(self) -> "_InMemoryReader":
        return _InMemoryReader(self)

    def writer(self) -> "_InMemoryWriter":
        return _InMemoryWriter(self)

    def __len__(self) -> int:
        with self._lock:
            return len(self._items)


class _InMemoryReader:
    def __init__(self, store: InMemoryAnchorStore) -> None:
        self._store = store

    def fetch_checkpoints(self) -> List[bytes]:
        s = self._store
        if s.unreachable:
            raise AnchorUnavailable("in_memory:unreachable")
        if s.forced_response is not None:
            return s.forced_response
        with s._lock:
            return list(s._items)


class _InMemoryWriter:
    def __init__(self, store: InMemoryAnchorStore) -> None:
        self._store = store

    def append_checkpoint(self, data: bytes) -> None:
        s = self._store
        if s.unreachable:
            raise AnchorUnavailable("in_memory:unreachable")
        with s._lock:
            s._items.append(bytes(data))


class _GitRef:
    """Shared plumbing for the git-ref backend (one commit per checkpoint,
    first-parent history, file ``checkpoint.json`` in each commit's tree)."""

    FILE = "checkpoint.json"

    def __init__(self, remote: str, ref: str, timeout: float = 20.0, git: str = "git") -> None:
        # Branch refs only: git's receive.denyNonFastForwards applies to
        # refs/heads/* (a force push to e.g. refs/haven/* is accepted even
        # with it set), and GitHub branch rulesets also target branches.
        if not ref.startswith("refs/heads/"):
            raise ValueError("ref must be a branch ref, e.g. refs/heads/audit-anchor/<log>")
        self.remote = remote
        self.ref = ref
        self.timeout = float(timeout)
        self.git = git

    def _run(self, args: List[str], cwd: Optional[str] = None, stdin: Optional[bytes] = None) -> bytes:
        env = dict(os.environ)
        env.update(
            {
                "GIT_TERMINAL_PROMPT": "0",
                "GIT_AUTHOR_NAME": "haven-audit-anchor",
                "GIT_AUTHOR_EMAIL": "audit-anchor@invalid",
                "GIT_COMMITTER_NAME": "haven-audit-anchor",
                "GIT_COMMITTER_EMAIL": "audit-anchor@invalid",
            }
        )
        try:
            proc = subprocess.run(
                [self.git, *args],
                cwd=cwd,
                input=stdin,
                capture_output=True,
                timeout=self.timeout,
                env=env,
                check=False,
            )
        except subprocess.TimeoutExpired as e:
            raise AnchorUnavailable(f"git:timeout:{args[0]}") from e
        except OSError as e:
            raise AnchorUnavailable(f"git:oserror:{type(e).__name__}") from e
        if proc.returncode != 0:
            err = proc.stderr.decode("utf-8", "replace").strip().splitlines()
            raise AnchorUnavailable(f"git:{args[0]}:rc={proc.returncode}:{err[-1] if err else ''}")
        return proc.stdout

    def _remote_tip(self) -> Optional[str]:
        out = self._run(["ls-remote", "--", self.remote, self.ref]).decode().strip()
        if not out:
            return None
        lines = [ln for ln in out.splitlines() if ln.endswith("\t" + self.ref)]
        if len(lines) != 1:
            raise AnchorUnavailable("git:ls-remote:ambiguous")
        return lines[0].split("\t", 1)[0]

    def _fetch_into(self, repo: str) -> Optional[str]:
        self._run(["init", "-q", "--bare", repo])
        tip = self._remote_tip()
        if tip is None:
            return None
        self._run(["fetch", "-q", "--no-tags", "--", self.remote, f"+{self.ref}:refs/anchor/fetched"], cwd=repo)
        got = self._run(["rev-parse", "refs/anchor/fetched"], cwd=repo).decode().strip()
        if got != tip:
            raise AnchorUnavailable("git:ref_moved_during_fetch")
        return tip


class GitRefAnchorReader(_GitRef):
    """Read checkpoints from a git ref (read-only URL / credential)."""

    def fetch_checkpoints(self) -> List[bytes]:
        with tempfile.TemporaryDirectory(prefix="anchor-read-") as d:
            repo = os.path.join(d, "r.git")
            tip = self._fetch_into(repo)
            if tip is None:
                return []
            commits = self._run(["rev-list", "--reverse", "--first-parent", tip], cwd=repo).decode().split()
            out: List[bytes] = []
            for c in commits:
                try:
                    out.append(self._run(["cat-file", "blob", f"{c}:{self.FILE}"], cwd=repo))
                except AnchorUnavailable:
                    out.append(b"")  # commit without a checkpoint file -> garbage
            return out


class GitRefAnchorWriter(_GitRef):
    """Append a checkpoint as a new commit on the ref and push it WITHOUT force.

    The remote must refuse non-fast-forward updates and deletions of the ref
    and accept pushes only from the publisher's credential (e.g. a GitHub
    ruleset with "block force pushes" + "restrict deletions" + a bypass list
    holding only the witness deploy key, or ``receive.denyNonFastForwards`` /
    ``receive.denyDeletes`` on a self-hosted bare repo; git applies the
    first only to ``refs/heads/*``, hence the branch-ref requirement). This
    class cannot
    check any of that; a remote that allows force-push gives no guarantee.
    """

    def append_checkpoint(self, data: bytes) -> None:
        with tempfile.TemporaryDirectory(prefix="anchor-write-") as d:
            repo = os.path.join(d, "w.git")
            parent = self._fetch_into(repo)
            blob = self._run(["hash-object", "-w", "--stdin"], cwd=repo, stdin=bytes(data)).decode().strip()
            tree = self._run(["mktree"], cwd=repo, stdin=f"100644 blob {blob}\t{self.FILE}\n".encode()).decode().strip()
            args = ["commit-tree", tree, "-m", "audit anchor checkpoint"]
            if parent is not None:
                args += ["-p", parent]
            commit = self._run(args, cwd=repo).decode().strip()
            self._run(["push", "-q", "--", self.remote, f"{commit}:{self.ref}"], cwd=repo)


# ---------------------------------------------------------------------------
# Verifier and publisher
# ---------------------------------------------------------------------------


@dataclass
class AnchorReport:
    ok: bool
    failures: List[str]
    local_seq: int
    anchored_seq: int
    checkpoints_checked: int
    local_hashes: List[str] = field(default_factory=list, repr=False)


def _local_hashes(storage: Any) -> List[str]:
    rows = storage.conn.execute(
        "SELECT entry_hash FROM audit_log ORDER BY timestamp ASC, rowid ASC"
    ).fetchall()
    return [str(r[0]) for r in rows]


class AnchorVerifier:
    """Check a local ``AuditStorage`` against the published checkpoints.

    ``storage`` is duck-typed: it needs ``verify_chain()`` and ``conn``.
    """

    def __init__(
        self,
        reader: AnchorReader,
        verify_sig: VerifyFn,
        log_id: str,
        allow_empty: bool = False,
    ) -> None:
        self.reader = reader
        self.verify_sig = verify_sig
        self.log_id = log_id
        self.allow_empty = allow_empty

    def verify(self, storage: Any) -> AnchorReport:
        failures: List[str] = []

        # 1. Local snapshot first, then verify_chain: rows are append-only, so
        #    verify_chain sees at least every row in the snapshot.
        try:
            hashes = _local_hashes(storage)
        except Exception as e:
            return AnchorReport(False, [f"local_chain_unreadable:{type(e).__name__}"], 0, 0, 0)
        n = len(hashes)
        try:
            vc = storage.verify_chain()
            if vc.get("broken_entries"):
                failures.append(f"hash_mismatch:{len(vc['broken_entries'])}_broken_rows")
            if not vc.get("anchor_ok", True):
                failures.append(f"local_anchor:{vc.get('anchor_reason')}")
            if not vc.get("valid", False) and not failures:
                failures.append("local_chain_invalid")
        except Exception as e:
            failures.append(f"local_chain_unreadable:{type(e).__name__}")

        # 2. Remote checkpoints. Any error here fails closed.
        try:
            raw = self.reader.fetch_checkpoints()
        except Exception as e:
            failures.append(f"anchor_unreachable:{e}" if isinstance(e, AnchorUnavailable)
                            else f"anchor_unreachable:{type(e).__name__}")
            return AnchorReport(False, failures, n, 0, 0, hashes)
        if not isinstance(raw, list):
            failures.append("anchor_garbage:response_not_list")
            return AnchorReport(False, failures, n, 0, 0, hashes)
        cps: List[Checkpoint] = []
        for i, item in enumerate(raw):
            try:
                cps.append(Checkpoint.decode(item, self.verify_sig, self.log_id))
            except AnchorGarbage as e:
                failures.append(f"anchor_garbage:{i}:{e}")
                return AnchorReport(False, failures, n, 0, len(cps), hashes)

        if not cps:
            if n > 0 and not self.allow_empty:
                failures.append("anchor_empty")
            return AnchorReport(not failures, failures, n, 0, 0, hashes)

        # 3. The published sequence itself must be consistent.
        prev: Optional[Checkpoint] = None
        for cp in cps:
            if prev is not None:
                if cp.seq == prev.seq:
                    if (cp.tip_hash, cp.running_hash) != (prev.tip_hash, prev.running_hash):
                        failures.append(f"fork:conflicting_checkpoints@{cp.seq}")
                elif cp.seq < prev.seq:
                    failures.append(f"anchor_garbage:non_monotonic@{cp.seq}<{prev.seq}")
            prev = cp

        # 4. Every checkpoint the local chain reaches must be on the local chain.
        for cp in cps:
            if cp.seq > n:
                continue
            if hashes[cp.seq - 1] != cp.tip_hash:
                failures.append(f"fork:index_{cp.seq - 1}")
            elif running_hash(hashes, cp.seq) != cp.running_hash:
                failures.append(f"fork:running_hash@{cp.seq}")

        # 5. The local chain must not be behind the newest checkpoint.
        anchored = max(cp.seq for cp in cps)
        if anchored > n:
            if n == 0:
                failures.append(f"rollback:local_empty<{anchored}")
            elif any(cp.seq == n and cp.tip_hash == hashes[n - 1] for cp in cps):
                failures.append(f"rollback:restored_to_checkpoint_{n}<{anchored}")
            else:
                failures.append(f"truncated_tail:{n}<{anchored}")

        # Deduplicate, keep order.
        failures = list(dict.fromkeys(failures))
        return AnchorReport(not failures, failures, n, anchored, len(cps), hashes)


class AnchorPublisher:
    """Publish signed checkpoints of a local audit chain.

    Intended to run where the anchor's write credential lives (a witness
    host with a read-only replica of the DB), not on the agent host. It
    refuses to publish if the chain does not verify against what is already
    anchored, so it never anchors a forked, rolled-back or truncated chain.
    """

    def __init__(
        self,
        storage: Any,
        writer: AnchorWriter,
        reader: AnchorReader,
        sign: SignFn,
        verify_sig: VerifyFn,
        log_id: str,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.storage = storage
        self.writer = writer
        self.verifier = AnchorVerifier(reader, verify_sig, log_id, allow_empty=True)
        self.sign = sign
        self.log_id = log_id
        self.clock = clock

    def publish_once(self) -> Optional[Checkpoint]:
        rep = self.verifier.verify(self.storage)
        if not rep.ok:
            raise AnchorRefused(";".join(rep.failures))
        hashes = rep.local_hashes
        n = len(hashes)
        if n == 0 or n <= rep.anchored_seq:
            return None
        cp = Checkpoint(
            log_id=self.log_id,
            seq=n,
            tip_hash=hashes[-1],
            running_hash=running_hash(hashes),
            created_at=float(self.clock()),
        )
        self.writer.append_checkpoint(cp.encode(self.sign))
        return cp

    def run_periodic(
        self,
        interval_s: float,
        stop: threading.Event,
        on_error: Optional[Callable[[Exception], None]] = None,
    ) -> None:
        """Publish every ``interval_s`` seconds until ``stop`` is set.

        Errors (including AnchorRefused) are reported to ``on_error`` / the log
        and the loop keeps going; a refused publish is never retried as a
        "force" publish.
        """
        while not stop.is_set():
            try:
                self.publish_once()
            except Exception as e:
                if on_error is not None:
                    on_error(e)
                else:
                    logger.error("audit anchor publish failed: %s", e)
            stop.wait(interval_s)

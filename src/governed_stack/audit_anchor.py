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

Row-hash coverage: anchors commit to ``entry_hash``. New rows use hash body v2
(#39), which covers ``metadata`` and ``policy_reasons``; per-row v1/v2 handling
stays in ``AuditStorage.verify_chain`` (legacy v1 rows: those two columns are
not covered, an accepted residual).

Sinks, strongest first (see docs/AUDIT_ANCHORING.md):
1. ``S3ObjectLockSink``: COMPLIANCE-mode Object Lock in a separate account.
   The paid upgrade. UNTESTED-LIVE skeleton (fake client in tests).
2. ``RekorAnchorSink``: Sigstore Rekor public transparency log (primary, free).
   Only the chain-head digest is submitted; receipts are saved locally and
   verified offline (``rekor_anchor.verify_receipt``). Live smoke-tested once.
3. ``GitRefAnchorSink``: a protected git branch (ported from Universe's #46).
   Helps only if someone else holds the account and branch protection is on.
Plus ``LocalAppendOnlyFileSink`` (tests only, not WORM) and ``HttpsPostSink``
(UNTESTED-LIVE skeleton).

Verifier-side state (``anchor_state``): optional monotonic high-water mark
kept on the verifier's host. It catches a rolled-back anchor store (git
force-push, old JSONL or receipt cache) and rollbacks in ``--offline`` mode. It
is defence in depth, never the rollback reference, and is worthless if the
agent can write it.

Rollback reference: with Rekor, the verifier queries Rekor itself at verify
time (``RekorCheck.reference_source``, a ``RekorClient``) for the newest entry
signed by the anchor key. Local receipt files, and any receipt handed over as
a file, are a cache of proofs and are never trusted as the rollback reference:
without a fresh query the result says rollback detection was not performed
(``rollback:reference_not_fresh``). Offline mode cannot detect a rollback that
also deleted or rolled back the stored receipts.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import os
import shutil
import sqlite3
import subprocess
import tempfile
import time
import urllib.request
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .anchor_key import AnchorPublicKey, assert_key_separation, key_separation_problems
from .anchor_state import AnchorStateError, AnchorStateStore, make_checkpoint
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
    return _c14n({k: v for k, v in record.items() if k not in ("signature", "rekor")})


def anchor_digest(record: Dict[str, Any]) -> str:
    """SHA-256 over the canonical record incl. signature, excl. the attached
    Rekor receipt (self-authenticating, added after signing); links anchors."""
    return hashlib.sha256(_c14n({k: v for k, v in record.items() if k != "rekor"})).hexdigest()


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
    #: None if the #35 local head anchor was not checked; else "ok" or a reason.
    local_anchor: Optional[str] = None

    @property
    def row_count(self) -> int:
        return len(self.hashes)

    @property
    def head(self) -> str:
        return self.hashes[-1] if self.hashes else GENESIS_HASH

    @property
    def ok(self) -> bool:
        return self.rows_valid and not self.link_breaks


def snapshot_chain(
    db_path: str,
    audit_verifier: SigningKeyProvider,
    *,
    check_local_anchor: bool = False,
) -> ChainSnapshot:
    """Verify every row under ``audit_verifier`` (a pinned public key) and
    return the ordered entry hashes.

    Row hashing / signature checks are delegated to
    ``AuditStorage.verify_chain`` (single source of truth for the row body and
    its per-row v1/v2 handling), run on a SQLite backup copy. The live DB is
    opened read-only and never written.

    ``check_local_anchor``: also check the #35 signed head anchor
    (``<db>.anchor``, copied) against the chain. This is what catches rows
    deleted *after the last off-box checkpoint* by anyone who cannot re-sign
    the local anchor; a holder of the audit key can rewrite it, which is why
    unanchored rows are also bounded by ``max_unanchored_rows``.
    """
    if not db_path or not os.path.isfile(db_path):
        raise AnchorError("audit_db_missing")
    from certified_governance_unified import AuditStorage, CryptoEngine

    tmpdir = tempfile.mkdtemp(prefix="audit-anchor-")
    try:
        # Same basename: the #35 anchor payload binds the DB file name.
        copy = os.path.join(tmpdir, os.path.basename(str(db_path)))
        src = sqlite3.connect(f"file:{os.path.abspath(db_path)}?mode=ro", uri=True)
        dst = sqlite3.connect(copy)
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()
        anchor_copy = ""
        if check_local_anchor:
            anchor_copy = copy + ".anchor"
            live_anchor = str(db_path) + ".anchor"
            if os.path.isfile(live_anchor):
                shutil.copy(live_anchor, anchor_copy)
        storage = AuditStorage(copy, CryptoEngine(provider=audit_verifier), anchor_path=anchor_copy)
        try:
            res = storage.verify_chain(_check_anchor=check_local_anchor)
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
    local_anchor: Optional[str] = None
    if check_local_anchor:
        reason = str(res.get("anchor_reason", ""))
        if not res.get("anchor_ok", False):
            local_anchor = f"local_anchor:{reason}"
        elif reason == "anchor:none" and hashes:
            local_anchor = "local_anchor:missing"
        else:
            local_anchor = "ok"
    return ChainSnapshot(
        hashes=hashes,
        rows_valid=not res["broken_entries"],
        broken_entries=list(res["broken_entries"]),
        link_breaks=link_breaks,
        local_anchor=local_anchor,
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


class AnchorUnavailable(AnchorError):
    """The anchor store could not be reached or did not answer in time."""


# --- Git branch sink --------------------------------------------------------
# Ported from Universe's #46 (feat/audit-offbox-anchor, 3b888ef): one commit per
# anchor on a *branch* ref, pushed without force. Credit: Universe.


class _GitRef:
    """Shared plumbing: one commit per anchor, first-parent history, file
    ``checkpoint.json`` in each commit's tree."""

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
                [self.git, *args], cwd=cwd, input=stdin, capture_output=True,
                timeout=self.timeout, env=env, check=False,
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
    """Read anchors from a git branch ref (read-only URL / credential)."""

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
                    out.append(b"")  # commit without an anchor file -> malformed
            return out


class GitRefAnchorWriter(_GitRef):
    """Append an anchor as a new commit on the branch and push WITHOUT force.

    The remote must refuse non-fast-forward updates and deletions of the ref
    and accept pushes only from the publisher's credential (GitHub ruleset:
    block force pushes + restrict deletions, or ``receive.denyNonFastForwards``
    / ``receive.denyDeletes``). This class cannot check any of that; a remote
    that allows force-push, or an account the agent's operator controls,
    gives no guarantee.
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


class GitRefAnchorSink(AnchorSink):
    """``AnchorSink`` over a protected git branch (weakest real option).

    Helps only if someone other than the agent's operator holds the account
    and branch protection (no force push, no deletion) is on.
    """

    claims_worm = False

    def __init__(self, remote: str, ref: str, *, read_remote: Optional[str] = None,
                 timeout: float = 20.0, git: str = "git") -> None:
        self.writer = GitRefAnchorWriter(remote, ref, timeout, git)
        self.reader = GitRefAnchorReader(read_remote or remote, ref, timeout, git)

    def publish(self, record: Dict[str, Any]) -> str:
        self.writer.append_checkpoint(_c14n(record))
        return f"git:{self.writer.ref}:{anchor_digest(record)}"

    def read_all(self) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for i, raw in enumerate(self.reader.fetch_checkpoints()):
            try:
                doc = json.loads(raw)
            except Exception as e:
                raise AnchorError(f"sink_malformed_commit:{i}") from e
            if not isinstance(doc, dict):
                raise AnchorError(f"sink_malformed_commit:{i}")
            out.append(doc)
        return out


# --- Sigstore Rekor sink ----------------------------------------------------


class RekorAnchorSink(AnchorSink):
    """Primary free sink: Sigstore Rekor (public, append-only transparency log).

    ``publish`` submits a hashedrekord over **only** ``chain_head_hash``,
    verifies the returned receipt offline (fail closed if it does not verify)
    and saves ``{anchor record + "rekor": receipt}`` under ``receipts_dir``.
    ``read_all`` returns those saved receipts: an offline cache of proofs. It
    is NOT the rollback reference (the agent could roll the folder back); the
    verifier gets that from Rekor itself (``RekorCheck.reference_source``).
    """

    claims_worm = True

    def __init__(self, client: Any, receipts_dir: str, signer: Any, rekor_public_pem: bytes):
        self.client = client
        self.receipts_dir = receipts_dir
        self.signer = signer
        self.rekor_public_pem = rekor_public_pem

    def publish(self, record: Dict[str, Any]) -> str:
        from .rekor_anchor import build_hashedrekord, verify_receipt

        head = record["chain_head_hash"]
        receipt = self.client.submit(build_hashedrekord(head, self.signer))
        reasons, _ = verify_receipt(
            receipt,
            anchor_key=AnchorPublicKey(self.signer.public_pem),
            rekor_public_pem=self.rekor_public_pem,
            expected_digest=head,
        )
        if reasons:
            raise AnchorError("rekor_receipt_invalid:" + ",".join(reasons))
        os.makedirs(self.receipts_dir, exist_ok=True)
        name = f"{int(record['row_count']):012d}-{int(receipt['logIndex']):015d}.json"
        path = os.path.join(self.receipts_dir, name)
        tmp = path + ".tmp"
        with open(tmp, "wb") as fh:
            fh.write(_c14n({**record, "rekor": receipt}))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
        return str(receipt["uuid"])

    def read_all(self) -> List[Dict[str, Any]]:
        if not os.path.isdir(self.receipts_dir):
            return []
        out: List[Dict[str, Any]] = []
        for name in sorted(os.listdir(self.receipts_dir)):
            if not name.endswith(".json"):
                continue
            try:
                with open(os.path.join(self.receipts_dir, name), "rb") as fh:
                    doc = json.loads(fh.read())
            except Exception as e:
                raise AnchorError(f"receipt_unreadable:{name}") from e
            if not isinstance(doc, dict):
                raise AnchorError(f"receipt_unreadable:{name}")
            out.append(doc)
        return out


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
        if not isinstance(rec, dict) or (set(rec) - {"rekor"}) != _ANCHOR_FIELDS:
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
        # Hard failure: the anchor key must not be the audit key or the HMAC
        # error-digest key (by public key, secret bytes, env value or file).
        from .error_digest import key_status

        assert_key_separation(
            anchor_signer.public_pem,
            audit_verifier.public_pem,
            anchor_secret=getattr(anchor_signer, "secret_der", None),
            error_digest_key=key_status()[0],
        )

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
        "rollback_check": None,
        "rollback_reference_log_index": None,
        "state_check": "not_configured",
        "warnings": [],
    }


@dataclass
class RekorCheck:
    """Rekor settings for the verifier.

    ``reference_source``: a ``RekorClient``. At verify time the verifier asks
    Rekor for the newest entry signed by the anchor key
    (``latest_receipt_for_key``) and verifies it against the pinned Rekor key.
    That fresh query is the only rollback reference: Rekor's global logIndex
    only grows and lives off the agent's host. A fetch failure fails closed
    (``rollback:reference_unavailable:<Type>``).

    ``reference_receipt``: a receipt handed over as data (e.g. a file). It is
    still checked, so it can only add reasons, but it is **not fresh**: an
    attacker who rolls back the host can roll that file back too. Without a
    fresh query the verifier adds ``rollback:reference_not_fresh`` and fails,
    unless ``offline=True``.

    ``offline=True``: no Rekor query. The result is not failed for that, but
    it says so: ``rollback_check="not_performed"`` (or
    ``"stale_reference_only"``) and a ``rollback:reference_not_fresh``
    warning. Offline mode cannot detect a rollback that also deleted or rolled
    back the stored receipts. The other Rekor checks (every anchor has a
    receipt that verifies offline, ordering) still run.
    """

    rekor_public_pem: bytes
    reference_source: Optional[Any] = None
    reference_receipt: Optional[Dict[str, Any]] = None
    offline: bool = False


def _check_rekor(
    mine: Sequence[Dict[str, Any]],
    hashes: Sequence[str],
    anchor_verifier: Any,
    rc: RekorCheck,
    info: Optional[Dict[str, Any]] = None,
) -> List[str]:
    from .rekor_anchor import RekorClient, global_log_index, verify_receipt

    info = {} if info is None else info
    warnings: List[str] = info.setdefault("warnings", [])
    try:
        akey = AnchorPublicKey(anchor_verifier.public_pem)
    except Exception:
        return ["rekor_anchor_key_not_p256"]
    reasons: List[str] = []
    last_index = -1
    last_head: Optional[str] = None
    for i, rec in enumerate(mine):
        receipt = rec.get("rekor")
        if receipt is None:
            reasons.append(f"rekor_receipt_missing:{i}")
            continue
        # Global logIndex (top level), never the shard-local proof index.
        idx = global_log_index(receipt)
        if idx is None:
            reasons.append(f"rekor_receipt_index_unparseable:{i}")
            continue
        bad, _ = verify_receipt(receipt, anchor_key=akey, rekor_public_pem=rc.rekor_public_pem,
                                expected_digest=rec["chain_head_hash"])
        reasons.extend(f"rekor_receipt_invalid:{i}:{r}" for r in bad)
        if not bad:
            if idx <= last_index:
                reasons.append(f"rekor_order_regressed:{i}")
            if idx > last_index:
                last_index, last_head = idx, rec["chain_head_hash"]

    # --- the rollback reference: a fresh Rekor query, never local data -------
    fresh = False
    ref: Optional[Dict[str, Any]] = None
    if rc.reference_source is not None and not rc.offline:
        if not isinstance(rc.reference_source, RekorClient):
            reasons.append("rollback:reference_source_not_rekor_client")
            info["rollback_check"] = "reference_unavailable"
            return reasons
        try:
            ref = rc.reference_source.latest_receipt_for_key(akey.public_pem)
        except Exception as e:
            reasons.append(f"rollback:reference_unavailable:{type(e).__name__}")
            info["rollback_check"] = "reference_unavailable"
            return reasons
        fresh = True
        if ref is None:
            info["rollback_check"] = "fresh_reference"
            if last_index >= 0:
                # We hold Rekor-signed receipts but Rekor's index shows none.
                reasons.append("rollback:reference_empty_on_rekor")
            return reasons
    else:
        ref = rc.reference_receipt
        info["rollback_check"] = "stale_reference_only" if ref is not None else "not_performed"
        if rc.offline:
            warnings.append("rollback:reference_not_fresh")
        else:
            reasons.append("rollback:reference_not_fresh")
            if ref is None:
                reasons.append("rekor_reference_missing")
        if ref is None:
            return reasons

    # Fail-closed parse first: a missing key, None, bool, str, float or a
    # negative value is never an index.
    ref_index = global_log_index(ref)
    if ref_index is None:
        reasons.append("rollback:reference_unparseable")
        return reasons
    bad, ref_head = verify_receipt(ref, anchor_key=akey, rekor_public_pem=rc.rekor_public_pem,
                                   expected_digest=None)
    if bad or ref_head is None:
        reasons.extend(f"rekor_reference_invalid:{r}" for r in bad or ["no_digest"])
        return reasons
    if fresh:
        info["rollback_check"] = "fresh_reference"
    info["rollback_reference_log_index"] = ref_index
    if ref_index > last_index:
        # Rekor has a newer anchor than anything the local receipts show:
        # receipts (and probably the DB) were rolled back.
        reasons.append(f"rollback:rekor_reference_ahead:{last_index}<{ref_index}")
    if ref_index == last_index and ref_head != last_head:
        # Same global index, different head: a fork (or a swapped receipt).
        reasons.append(f"rollback:fork_same_index:{ref_index}")
    if ref_index < last_index:
        # A Rekor-signed local receipt is newer than "the latest" Rekor
        # returned: the reference is not the newest entry, so it cannot vouch.
        reasons.append(f"rollback:reference_behind_local:{ref_index}<{last_index}")
    if ref_head != GENESIS_HASH and ref_head not in hashes:
        reasons.append("rollback:reference_head_not_in_local_chain")
    return reasons


def _check_state(
    state: AnchorStateStore,
    cid: str,
    hashes: Sequence[str],
    mine: Sequence[Dict[str, Any]],
    with_rekor: bool,
    out: Dict[str, Any],
) -> None:
    """Monotonic check against the verifier's saved high-water mark, then
    advance it, but only if this whole run is valid (no reasons so far)."""
    from .rekor_anchor import global_log_index

    reasons: List[str] = out["reasons"]
    clean_before = not reasons
    digests = [anchor_digest(a) for a in mine]
    idx: Optional[int] = None
    if with_rekor:
        found = [global_log_index(a.get("rekor")) for a in mine if isinstance(a.get("rekor"), dict)]
        known = [i for i in found if i is not None]
        idx = max(known) if known else None
    try:
        saved = state.load()
    except AnchorStateError as e:
        reasons.append(f"state_corrupt:{e}")
        out["state_check"] = "failed"
        return
    found_problems = state.problems(saved, chain_id=cid, hashes=hashes,
                                    anchor_digests=digests, rekor_log_index=idx)
    reasons.extend(found_problems)
    if found_problems:
        out["state_check"] = "failed"
        return
    if not clean_before:
        out["state_check"] = "not_updated"  # consistent, but the run failed elsewhere
        return
    try:
        state.commit(make_checkpoint(chain_id=cid, hashes=hashes, anchor_digests=digests,
                                     rekor_log_index=idx))
    except Exception as e:
        reasons.append(f"state_write_failed:{type(e).__name__}")
        out["state_check"] = "failed"
        return
    out["state_check"] = "initialised" if saved is None else "ok"


def verify_against_anchors(
    db_path: str,
    anchors: Sequence[Dict[str, Any]],
    *,
    anchor_verifier: Any,
    audit_verifier: SigningKeyProvider,
    chain_id: Optional[str] = None,
    max_unanchored_rows: int = 0,
    max_anchor_age_s: Optional[float] = None,
    min_anchors: int = 1,
    now: Optional[float] = None,
    rekor: Optional[RekorCheck] = None,
    check_local_anchor: bool = True,
    state: Optional[AnchorStateStore] = None,
) -> Dict[str, Any]:
    """Compare the local audit chain against published anchors. Fail closed.

    ``valid`` is True only if: the anchor key is not the audit key; the
    anchors verify under the pinned ``anchor_verifier`` and link / advance
    without forking; every row verifies under the pinned ``audit_verifier``
    (per-row v1/v2); the #35 local head anchor agrees (catches rows deleted
    after the last checkpoint by anyone without the audit key); every
    anchored head sits at its row position (rewritten, re-signed, inserted
    rows, forks); no anchor is past the end of the chain (truncation /
    rollback); >= ``min_anchors`` anchors; at most ``max_unanchored_rows``
    rows after the last anchor; optional ``max_anchor_age_s``; and with
    ``rekor``: every anchor has a receipt that verifies offline and a fresh
    Rekor query (``RekorCheck.reference_source``) shows no newer anchor, no
    fork at the same global logIndex and a head that is in the local chain.
    ``rollback_check`` in the result says whether that fresh check ran.

    ``state`` (``anchor_state.AnchorStateStore``, kept on the *verifier's*
    host): a monotonic high-water mark. The run also fails if the chain, the
    anchor list or the newest Rekor index went backwards from, or forked off,
    the last fully valid run (``state_rollback:*`` / ``state_fork:*``), or if
    the file is missing (unless ``allow_create``), corrupt or insecure. Only a
    fully valid run advances it. ``state_check`` in the result reports
    ``"ok"`` / ``"initialised"`` / ``"not_updated"`` (state consistent, run
    failed elsewhere) / ``"failed"`` / ``"not_configured"``; it
    never changes ``rollback_check``. Any exception becomes
    ``verifier_error:<Type>``.
    """
    cid = chain_id or os.path.basename(str(db_path))
    out = _result(cid, anchor_verifier)
    reasons: List[str] = out["reasons"]
    try:
        shared = key_separation_problems(
            anchor_verifier.public_pem, audit_verifier.public_pem, env={}
        )
        out["anchor_key_is_audit_key"] = bool(shared)
        reasons.extend(shared)  # hard failure
        mine, seq_reasons = validate_anchor_sequence(anchors, anchor_verifier, cid)
        reasons.extend(seq_reasons)
        out["anchors_checked"] = len(mine)
        need = max(1, min_anchors)
        if len(mine) < need:
            reasons.append(f"missing_anchors:{len(mine)}<{need}")

        snap = snapshot_chain(db_path, audit_verifier, check_local_anchor=check_local_anchor)
        out["row_count"] = snap.row_count
        if not snap.rows_valid:
            reasons.append(f"rows_invalid:{len(snap.broken_entries)}")
        if snap.link_breaks:
            reasons.append(f"chain_link_broken:{snap.link_breaks[0]}")
        if snap.local_anchor not in (None, "ok"):
            reasons.append(str(snap.local_anchor))

        reasons.extend(compare_chain_to_anchors(snap.hashes, mine))
        if rekor is not None:
            reasons.extend(_check_rekor(mine, snap.hashes, anchor_verifier, rekor, out))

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
        if state is not None:
            _check_state(state, cid, snap.hashes, mine, rekor is not None, out)
    except Exception as e:
        reasons.append(f"verifier_error:{type(e).__name__}")
    out["reasons"] = list(dict.fromkeys(reasons))
    out["valid"] = not out["reasons"]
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
        detail = str(e) if isinstance(e, AnchorUnavailable) else type(e).__name__
        out["reasons"].append(f"anchor_store_unreachable:{detail}")
        if kwargs.get("state") is not None:
            out["state_check"] = "not_updated"  # nothing was compared, nothing is saved
        return out
    return verify_against_anchors(db_path, anchors, **kwargs)


# ---------------------------------------------------------------------------
# Write guard: fail closed past max_unanchored_rows
# ---------------------------------------------------------------------------


class AnchorWriteGuard:
    """Tighten-only gate check: BLOCK governed actions once more than
    ``max_unanchored_rows`` audit rows are not covered by an anchor, or when
    the anchor store cannot be read. Wired into ``GovernedStack`` via
    ``anchor_write_guard=``. Audit rows are still written (BLOCK rows); it is
    the action that is refused. Cheap: row COUNT + the sink's anchor list; it
    does not replace the off-box verifier, which is the authority.
    """

    def __init__(self, db_path: str, sink: AnchorSink, *, max_unanchored_rows: int,
                 chain_id: Optional[str] = None) -> None:
        if max_unanchored_rows < 0:
            raise ValueError("max_unanchored_rows must be >= 0")
        self.db_path = db_path
        self.sink = sink
        self.max_unanchored_rows = max_unanchored_rows
        self.chain_id = chain_id or os.path.basename(str(db_path))

    def check(self) -> Tuple[str, str]:
        try:
            anchors = self.sink.read_all()
        except Exception as e:
            return "BLOCK", f"anchor_store_unreachable:{type(e).__name__}"
        try:
            c = sqlite3.connect(f"file:{os.path.abspath(self.db_path)}?mode=ro", uri=True)
            try:
                n = int(c.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0])
            finally:
                c.close()
        except Exception as e:
            return "BLOCK", f"audit_db_unreadable:{type(e).__name__}"
        counts = [
            int(a["row_count"]) for a in anchors
            if isinstance(a, dict) and a.get("chain_id") == self.chain_id
            and type(a.get("row_count")) is int
        ]
        last = max(counts) if counts else 0
        tail = n - last
        if tail > self.max_unanchored_rows:
            return "BLOCK", f"unanchored_rows:{tail}>{self.max_unanchored_rows}"
        if tail < 0:
            return "BLOCK", f"truncated_past_anchor:{n}<{last}"
        return "ALLOW", "anchor_ok"


__all__ = [
    "AnchorError",
    "AnchorRefused",
    "AnchorUnavailable",
    "AnchorSink",
    "LocalAppendOnlyFileSink",
    "S3ObjectLockSink",
    "HttpsPostSink",
    "GitRefAnchorReader",
    "GitRefAnchorWriter",
    "GitRefAnchorSink",
    "RekorAnchorSink",
    "RekorCheck",
    "AnchorPublisher",
    "AnchorWriteGuard",
    "ChainSnapshot",
    "snapshot_chain",
    "anchor_payload",
    "anchor_digest",
    "validate_anchor_sequence",
    "compare_chain_to_anchors",
    "verify_against_anchors",
    "verify_with_sink",
]

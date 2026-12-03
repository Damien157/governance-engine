"""
MailRelay: move sealed, spooled drafts into a partner's Gmail or Outlook
Drafts folder. Drafts only; nothing is ever transmitted.

Input is the spool written by ``sealed_mail.spool_backend`` (one
``draft_<ms>_<sha12>.json`` per ALLOW, holding ``DraftPayload.as_dict()``:
``to, subject, body, cc, entry_id, content_sha256, decision, kind``).

Per relay run (``MailRelay.run``), under an exclusive ``flock`` on the spool:

  1. The signed audit chain must verify (``storage.verify_chain()['valid']``).
     If not, nothing is uploaded.
  2. Each spool file is re-verified (``verify_spool_record``):
       * exact field set, ``kind == "draft"``, ``decision == "ALLOW"``;
       * ``content_sha256`` recomputed with ``sealed_mail.content_digest``;
       * ``connectors.assert_bound_content(..., "mail")`` on the record;
       * the govern() row named by ``entry_id`` exists in the chain, says
         ALLOW, and its scanned intent is exactly this subject and body;
       * no sealed-mail denial row refers to that entry;
       * exactly one signed ``sealed_draft:allow`` row (written by
         ``SealedMailAdapter`` before it spooled) names that entry, and its
         ``content_sha256`` (to/cc/subject/body) equals the spooled draft's:
         a forged or re-addressed spool entry has no matching signed row.
     Any failure: refused, nothing uploaded, reason codes recorded.
  2b. Each ALLOW row is used at most once: before the provider call the relay
     claims the entry_id in ``mail_relay_allow_claims`` (UNIQUE entry_id,
     compare-and-set in one SQLite statement, so two relay processes on the
     same relay DB cannot both claim it). A claim is reopened only for the
     same content after an outcome that certainly reached nobody
     (``retry_later``); anything else is refused ``allow_row_already_consumed``.
  3. Partner recipient allowlist: every to/cc/bcc address must be on it.
     An empty allowlist refuses everything.
  4. Idempotency by ``content_sha256`` in ``.mail_relay_state.json`` beside
     the spool. The state is marked ``in_flight`` (fsynced) before the
     provider call, so a crash mid-upload is never retried blindly.
  5. One provider call (``DraftProvider.upload_draft``). No retries inside a
     run; the run stops at the first provider error (circuit breaker).
     Ambiguous outcomes (timeout, 5xx, bad 2xx) are terminal
     ``outcome_unknown``: never retried automatically, so no duplicate.
  6. Two signed audit rows per upload attempt (``storage.log_decision``,
     ``enqueue_review=False``): an ``upload_started`` row written BEFORE the
     provider call (no row, no call) and a completion row AFTER it, linked
     by ``attempt_id`` and the pre-row's id and entry hash inside the signed
     intent. A pre-row with no completion is flagged by
     ``find_unfinished_uploads`` as ``outcome_unknown`` (check Drafts by
     hand); it is never read as "nothing happened". Rows hold SHA-256 of
     subject and body only, recipient count, status, reason codes, error
     digest. No addresses or recipient hashes, no body, no token, no raw
     error text. Refusals (no provider call) write one row.

``run()`` never raises; every outcome is a status in its return value. The
relay is not called from ``govern()`` and cannot loosen any decision.

Single-writer limit: ``AuditStorage`` keeps the chain tip in memory, so the
relay must share the process (and storage object) of whatever else writes the
same audit DB, or run while that writer is stopped. See docs/MAIL_RELAY.md.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import re
import stat
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, FrozenSet, Iterable, List, Optional, Tuple, Union

from .connectors import ContentBindingError, assert_bound_content
from .error_digest import require_key_at_startup
from .mail_relay_providers import (
    KIND_BAD_RESPONSE,
    KIND_CREDENTIAL_MISSING,
    KIND_CREDENTIAL_SCOPE,
    KIND_RATE_LIMITED,
    KIND_REJECTED,
    KIND_SERVER_ERROR,
    KIND_TIMEOUT,
    KIND_UNREACHABLE,
    DraftProvider,
    ProviderError,
    RelayDraft,
    error_digest,
)
from .sealed_mail import content_digest

log = logging.getLogger("governed_stack.mail_relay")

RELAY_AUDIT_ACTION = "mail_relay_upload"
RELAY_STAGE_MARKER = "MAIL_RELAY"
STATE_FILE = ".mail_relay_state.json"
LOCK_FILE = ".mail_relay.lock"
SPOOL_NAME_RE = re.compile(r"^draft_\d+_[0-9a-f]{12}\.json$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
MAX_SPOOL_BYTES = 1024 * 1024
SPOOL_KEYS: FrozenSet[str] = frozenset(
    {"to", "subject", "body", "cc", "entry_id", "content_sha256", "decision", "kind"}
)
_ADDR_RE = re.compile(r"^[^\s@<>,;:\"()\[\]\\]+@[^\s@<>,;:\"()\[\]\\]+$")

# Statuses
UPLOADED = "uploaded"
ALREADY_UPLOADED = "already_uploaded"
REFUSED = "refused"
SKIPPED = "skipped"
NOT_ATTEMPTED = "not_attempted"
RETRY_LATER = "retry_later"  # nothing reached the provider, or provider did not process
REJECTED = "rejected"  # provider refused (4xx): terminal
OUTCOME_UNKNOWN = "outcome_unknown"  # may exist in Drafts: terminal, operator checks
FAILED_PERMANENT = "failed_permanent"  # retry budget used up
AUDIT_FAILED = "audit_failed"
UPLOAD_STARTED = "upload_started"  # pre-call row; must be followed by a completion row
NEEDS_MANUAL_CHECK = "check_drafts_manually"

TERMINAL_DRAFT_STATES = frozenset(
    {UPLOADED, REJECTED, OUTCOME_UNKNOWN, FAILED_PERMANENT, "in_flight"}
)

# ProviderError.kind -> draft status. Only kinds where the provider certainly
# did not create a draft are retryable on a later run.
RETRY_POLICY: Dict[str, str] = {
    KIND_CREDENTIAL_MISSING: RETRY_LATER,
    KIND_CREDENTIAL_SCOPE: RETRY_LATER,
    KIND_UNREACHABLE: RETRY_LATER,
    KIND_RATE_LIMITED: RETRY_LATER,
    KIND_REJECTED: REJECTED,
    KIND_SERVER_ERROR: OUTCOME_UNKNOWN,
    KIND_TIMEOUT: OUTCOME_UNKNOWN,
    KIND_BAD_RESPONSE: OUTCOME_UNKNOWN,
}

R_PREFIX = "mail_relay:"


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def _norm_addr(a: str) -> str:
    return a.strip().lower()


@dataclass(frozen=True)
class PartnerConfig:
    """Per-partner relay settings. ``recipient_allowlist`` empty = refuse all."""

    partner_id: str
    spool_dir: Path
    recipient_allowlist: FrozenSet[str]
    max_attempts: int = 3

    @classmethod
    def build(
        cls,
        *,
        partner_id: str,
        spool_dir: Union[str, Path],
        recipient_allowlist: Iterable[str],
        max_attempts: int = 3,
    ) -> "PartnerConfig":
        allow = set()
        for a in recipient_allowlist:
            if not isinstance(a, str) or not _ADDR_RE.match(a.strip()):
                raise ValueError("recipient_allowlist entries must be plain addresses")
            allow.add(_norm_addr(a))
        if not partner_id or not re.match(r"^[A-Za-z0-9._-]{1,64}$", partner_id):
            raise ValueError("partner_id must be 1-64 chars of [A-Za-z0-9._-]")
        if max_attempts < 1:
            raise ValueError("max_attempts must be >= 1")
        return cls(partner_id, Path(spool_dir), frozenset(allow), int(max_attempts))


# --------------------------------------------------------------------------
# Re-verification
# --------------------------------------------------------------------------


def _audit_row(storage: Any, entry_id: str) -> Optional[Dict[str, Any]]:
    r = storage.conn.execute(
        "SELECT id, decision, result, intent_envelope FROM audit_log WHERE id = ?",
        (entry_id,),
    ).fetchone()
    if r is None:
        return None
    return {k: r[k] for k in r.keys()}


def _row_intent(row: Dict[str, Any]) -> Any:
    env = json.loads(row["intent_envelope"])
    return json.loads(base64.b64decode(env["data"]).decode("utf-8"))


def _entry_denied(storage: Any, entry_id: str) -> bool:
    """True if any sealed-mail denial row (e.g. a content-binding refusal
    after a govern() ALLOW) names this govern() entry."""
    rows = storage.conn.execute(
        "SELECT metadata FROM audit_log WHERE result LIKE 'sealed_mail:%' AND metadata LIKE ?",
        (f"%{entry_id}%",),
    ).fetchall()
    for r in rows:
        try:
            md = json.loads(r["metadata"])
        except (ValueError, TypeError):
            return True  # unreadable row naming this entry: fail closed
        if isinstance(md, dict) and md.get("governed_entry_id") == entry_id:
            return True
    return False


def _decoded_rows(storage: Any, where: str, params: Tuple[Any, ...] = ()) -> List[Dict[str, Any]]:
    """Rows with their signed intent decoded (intent is inside the entry hash;
    the metadata column is not, so checks read the intent)."""
    rows = storage.conn.execute(
        "SELECT id, decision, result, intent_envelope, entry_hash, timestamp FROM audit_log "
        f"WHERE {where} ORDER BY timestamp ASC, rowid ASC",
        params,
    ).fetchall()
    out = []
    for r in rows:
        d = {k: r[k] for k in r.keys()}
        try:
            d["intent"] = _row_intent(d)
        except Exception:
            d["intent"] = None
        out.append(d)
    return out


def _entry_tightened(storage: Any, entry_id: str) -> bool:
    """True if the stack appended a final-decision row overriding this entry
    (PR #36 ``stack_tightened``: final decision is stricter than the ops row).
    Read from the signed intent. Unreadable row -> True (fail closed)."""
    for r in _decoded_rows(storage, "result = 'stack_tightened'"):
        intent = r["intent"]
        if not isinstance(intent, dict):
            return True
        if entry_id in (intent.get("overrides_entry_id"), intent.get("stack_final_for")):
            return True
    return False


DRAFT_SEAL_RESULT = "sealed_draft:allow"
DRAFT_SEAL_ACTION = "sealed_mail_draft"


def _draft_seal_hashes(storage: Any, entry_id: str) -> List[Any]:
    """``content_sha256`` of every signed draft-seal row naming ``entry_id``
    (read from the signed intent; an unreadable seal row yields ``None``)."""
    out: List[Any] = []
    for r in _decoded_rows(storage, "result = ?", (DRAFT_SEAL_RESULT,)):
        intent = r["intent"]
        if not isinstance(intent, dict):
            out.append(None)
            continue
        if intent.get("action") == DRAFT_SEAL_ACTION and intent.get("governed_entry_id") == entry_id:
            out.append(intent.get("content_sha256") if r["decision"] == "ALLOW" else None)
    return out


def verify_spool_record(record: Any, storage: Any) -> Tuple[Optional[RelayDraft], List[str]]:
    """Re-verify one spooled draft against its seal and the signed audit chain.

    Returns ``(draft, [])`` when every check passes, else ``(None, reasons)``.
    Never raises. Does not check the recipient allowlist (``check_allowlist``).
    """
    if not isinstance(record, dict):
        return None, [R_PREFIX + "spool_not_object"]
    keys = set(record)
    if keys != SPOOL_KEYS:
        reasons = []
        if keys - SPOOL_KEYS:
            reasons.append(R_PREFIX + "spool_unexpected_fields")
        if SPOOL_KEYS - keys:
            reasons.append(R_PREFIX + "spool_missing_fields")
        return None, reasons
    if record["kind"] != "draft" or record["decision"] != "ALLOW":
        return None, [R_PREFIX + "spool_decision_not_allow"]
    to, cc = record["to"], record["cc"]
    subject, body = record["subject"], record["body"]
    entry_id, claimed = record["entry_id"], record["content_sha256"]
    if not (
        isinstance(to, list)
        and to
        and isinstance(cc, list)
        and all(isinstance(a, str) and a.strip() == a and a for a in to + cc)
        and isinstance(subject, str)
        and isinstance(body, str)
        and isinstance(entry_id, str)
        and entry_id
        and isinstance(claimed, str)
        and SHA256_RE.match(claimed)
    ):
        return None, [R_PREFIX + "spool_malformed"]

    # Seal: content hash over exactly what was approved and spooled.
    if not hmac.compare_digest(content_digest(to, subject, body, cc), claimed):
        return None, [R_PREFIX + "content_hash_mismatch"]
    try:
        assert_bound_content({"to": to, "subject": subject, "body": body, "cc": cc}, "mail")
    except ContentBindingError:
        return None, [R_PREFIX + "content_binding_refused"]

    # Binding to the signed chain: the govern() row is ALLOW for this text.
    try:
        row = _audit_row(storage, entry_id)
        if row is None:
            return None, [R_PREFIX + "governed_row_missing"]
        if row["decision"] != "ALLOW":
            return None, [R_PREFIX + "governed_decision_not_allow"]
        intent = _row_intent(row)
        payload = intent.get("payload") if isinstance(intent, dict) else None
        if not (
            isinstance(intent, dict)
            and intent.get("action") == "send_email"
            and isinstance(payload, dict)
            and payload.get("subject") == subject
            and payload.get("text") == body
        ):
            return None, [R_PREFIX + "governed_content_mismatch"]
        if _entry_denied(storage, entry_id):
            return None, [R_PREFIX + "governed_entry_denied"]
        if _entry_tightened(storage, entry_id):
            return None, [R_PREFIX + "governed_final_not_allow"]
        # Approved hash: a signed seal row for this ALLOW must carry exactly
        # this content hash (covers to/cc too, which the govern() row does
        # not). govern() may return a cached entry for repeated text, so an
        # entry can have several seals; any unreadable one fails closed, and
        # the allow claim still lets the entry be used once.
        seals = _draft_seal_hashes(storage, entry_id)
        if not seals:
            return None, [R_PREFIX + "draft_seal_missing"]
        if not all(isinstance(h, str) and SHA256_RE.match(h) for h in seals):
            return None, [R_PREFIX + "draft_seal_unreadable"]
        if not any(hmac.compare_digest(h, claimed) for h in seals):
            return None, [R_PREFIX + "approved_hash_mismatch"]
    except Exception:
        return None, [R_PREFIX + "governed_row_unreadable"]

    return (
        RelayDraft(
            to=tuple(to), cc=tuple(cc), subject=subject, body=body, content_sha256=claimed
        ),
        [],
    )


def check_allowlist(draft: RelayDraft, allowlist: FrozenSet[str], bcc: Iterable[str] = ()) -> List[str]:
    """Reason codes if any to/cc/bcc is outside the partner allowlist (empty
    allowlist refuses all), or a header value is unsafe. ``[]`` = pass."""
    if not allowlist:
        return [R_PREFIX + "allowlist_empty"]
    recips = list(draft.to) + list(draft.cc) + list(bcc)
    if any(not _ADDR_RE.match(a) for a in recips):
        return [R_PREFIX + "recipient_malformed"]
    outside = [a for a in recips if _norm_addr(a) not in allowlist]
    if outside:
        return [f"{R_PREFIX}recipient_not_allowlisted:{len(outside)}"]
    if any(c in draft.subject for c in "\r\n"):
        return [R_PREFIX + "subject_header_unsafe"]
    return []


# --------------------------------------------------------------------------
# Pending-row checker
# --------------------------------------------------------------------------


def find_unfinished_uploads(storage: Any, partner_id: Optional[str] = None) -> List[Dict[str, Any]]:
    """Every relay upload that may have reached the provider without a known
    result. Two kinds, both ``outcome_unknown`` / ``check_drafts_manually``:

    * ``no_completion_row``: an ``upload_started`` row with no completion row
      for its ``attempt_id`` (crash before the call, during it, or after it
      but before the post-row). Never treated as "nothing happened".
    * ``provider_outcome_unknown``: a completion row with status
      ``outcome_unknown`` (timeout, 5xx, bad 2xx).
    * ``duplicate_start_row``: more than one ``pre`` row for an
      ``attempt_id``. The earliest is kept; a later one can never replace it.
    * ``duplicate_completion_row``: more than one valid completion for an
      ``attempt_id``.

    A completion is valid only if it links (id + entry hash) to the earliest
    ``pre`` row of its attempt. ``why`` is the first reason, ``whys`` all.

    Linking is read from the signed intents only. Run it while no relay is
    mid-upload (the relay holds the spool lock); an in-progress upload is
    also reported, which errs on the safe side.
    """
    rows = _decoded_rows(storage, "result LIKE 'mail_relay:%'")
    pres: Dict[str, List[Dict[str, Any]]] = {}  # attempt_id -> pre rows, chain order
    posts: Dict[str, List[Dict[str, Any]]] = {}  # attempt_id -> valid completions
    for r in rows:
        intent = r["intent"]
        if not isinstance(intent, dict) or intent.get("action") != RELAY_AUDIT_ACTION:
            continue
        if partner_id is not None and intent.get("partner_id") != partner_id:
            continue
        aid = intent.get("attempt_id")
        if not isinstance(aid, str):
            continue
        if intent.get("phase") == "pre":
            pres.setdefault(aid, []).append(r)  # never overwrite: earliest is pres[aid][0]
        elif intent.get("phase") == "post":
            first = pres.get(aid, [None])[0]
            # A completion is valid only if it links to the EARLIEST pre row.
            if (
                first is not None
                and first["id"] == intent.get("pending_entry_id")
                and first["entry_hash"] == intent.get("pending_entry_hash")
            ):
                posts.setdefault(aid, []).append(r)
    out: List[Dict[str, Any]] = []
    for aid, pre_rows in pres.items():
        pre = pre_rows[0]
        intent = pre["intent"]
        done = posts.get(aid, [])
        whys: List[str] = []
        if len(pre_rows) > 1:
            whys.append("duplicate_start_row")
        if len(done) > 1:
            whys.append("duplicate_completion_row")
        if not done:
            whys.append("no_completion_row")
        elif done[0]["intent"].get("status") == OUTCOME_UNKNOWN:
            whys.append("provider_outcome_unknown")
        if not whys:
            continue
        post = done[0] if done else None
        out.append(
            {
                "status": OUTCOME_UNKNOWN,
                "action": NEEDS_MANUAL_CHECK,
                "why": whys[0],
                "whys": whys,
                "attempt_id": aid,
                "pending_entry_id": pre["id"],
                "duplicate_start_entry_ids": [r["id"] for r in pre_rows[1:]],
                "completion_entry_id": None if post is None else post["id"],
                "completion_entry_ids": [r["id"] for r in done],
                "partner_id": intent.get("partner_id"),
                "provider": intent.get("provider"),
                "governed_entry_id": intent.get("governed_entry_id"),
                "subject_sha256": intent.get("subject_sha256"),
                "body_sha256": intent.get("body_sha256"),
                "started_at": pre["timestamp"],
            }
        )
    return out


def relay_status(storage: Any, partner_id: Optional[str] = None) -> Dict[str, Any]:
    """Status report for operators / ``scripts/audit_verify.py``."""
    unfinished = find_unfinished_uploads(storage, partner_id)
    return {
        "ok": not unfinished,
        "unfinished_uploads": unfinished,
        "needs_manual_check": len(unfinished),
    }


# --------------------------------------------------------------------------
# State (beside the spool) and lock
# --------------------------------------------------------------------------


def _fsync_dir(path: Path) -> None:
    try:
        fd = os.open(str(path), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


class _State:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.data: Dict[str, Any] = {"version": 1, "drafts": {}, "files": {}}

    def load(self) -> None:
        if not self.path.exists():
            return
        data = json.loads(self.path.read_text(encoding="utf-8"))
        if (
            not isinstance(data, dict)
            or data.get("version") != 1
            or not isinstance(data.get("drafts"), dict)
            or not isinstance(data.get("files"), dict)
        ):
            raise ValueError("relay state unreadable")
        self.data = data

    def save(self) -> None:
        tmp = self.path.with_name(self.path.name + ".tmp")
        blob = json.dumps(self.data, sort_keys=True, indent=1, allow_nan=False).encode("utf-8")
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, blob)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, self.path)
        _fsync_dir(self.path.parent)

    def draft(self, content_sha: str) -> Dict[str, Any]:
        d = self.data["drafts"].get(content_sha)
        return dict(d) if isinstance(d, dict) else {}

    def set_draft(self, content_sha: str, **fields: Any) -> None:
        d = self.draft(content_sha)
        d.update(fields, updated_at=time.time())
        self.data["drafts"][content_sha] = d
        self.save()

    def file(self, file_sha: str) -> Dict[str, Any]:
        f = self.data["files"].get(file_sha)
        return dict(f) if isinstance(f, dict) else {}

    def set_file(self, file_sha: str, **fields: Any) -> None:
        self.data["files"][file_sha] = dict(fields, updated_at=time.time())
        self.save()


class _SpoolLock:
    """Exclusive, non-blocking ``flock`` on ``<spool>/.mail_relay.lock``."""

    def __init__(self, spool_dir: Path) -> None:
        self.path = spool_dir / LOCK_FILE
        self.fd: Optional[int] = None

    def acquire(self) -> bool:
        import fcntl  # POSIX only; ImportError -> run() reports relay_error

        fd = os.open(str(self.path), os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            return False
        self.fd = fd
        return True

    def release(self) -> None:
        if self.fd is not None:
            import fcntl

            try:
                fcntl.flock(self.fd, fcntl.LOCK_UN)
            finally:
                os.close(self.fd)
                self.fd = None


# --------------------------------------------------------------------------
# Relay
# --------------------------------------------------------------------------


class _StopRun(Exception):
    pass


class MailRelay:
    """Draft-only relay from a sealed spool to one partner mailbox."""

    def __init__(
        self,
        *,
        config: PartnerConfig,
        provider: DraftProvider,
        storage: Any,
        gate_storage: Any = None,
    ) -> None:
        """``storage``: the relay's own audit chain (relay rows, allow claims).
        ``gate_storage``: the gate's chain that holds the govern() ALLOW and
        draft-seal rows (read only; default ``storage``). Split them when the
        relay runs in its own process/container, so each DB keeps one writer."""
        # The relay stores provider error digests: same start-up key check as the stack.
        require_key_at_startup()
        for attr in ("log_decision", "verify_chain", "conn"):
            if not hasattr(storage, attr):
                raise TypeError(f"storage must provide {attr} (AuditStorage)")
        if not callable(getattr(provider, "upload_draft", None)):
            raise TypeError("provider must implement upload_draft(RelayDraft)")
        if gate_storage is not None:
            for attr in ("verify_chain", "conn"):
                if not hasattr(gate_storage, attr):
                    raise TypeError(f"gate_storage must provide {attr} (AuditStorage)")
        self.config = config
        self.provider = provider
        self.storage = storage
        self.gate_storage = storage if gate_storage is None else gate_storage
        self._thread_lock = threading.Lock()
        self._unknown_keys: set = set()
        self._uploaded_keys: set = set()

    # ---- audit ----
    def _audit(
        self,
        *,
        status: str,
        reasons: List[str],
        subject: Optional[str],
        body: Optional[str],
        entry_id: Optional[str],
        recipient_count: Optional[int],
        attempt: Optional[int] = None,
        error: Optional[Dict[str, Any]] = None,
        provider_ref: Optional[str] = None,
        phase: str = "single",
        attempt_id: Optional[str] = None,
        pending: Optional[Tuple[str, str]] = None,
        content_sha256: Optional[str] = None,
    ) -> str:
        """One signed relay row. Everything that matters is in the *intent*
        (inside the entry hash); ``metadata`` only mirrors it. ``phase`` is
        ``pre`` (before the provider call), ``post`` (after it, linked to the
        pre-row by ``attempt_id`` + its id and entry hash) or ``single``
        (refusal: no provider call)."""
        if status == UPLOADED:
            decision = "ALLOW"
        elif status == UPLOAD_STARTED:
            decision = "REVIEW"  # not final; enqueue_review=False keeps it out of the queue
        else:
            decision = "BLOCK"
        signed: Dict[str, Any] = {
            "action": RELAY_AUDIT_ACTION,
            "channel": "mail",
            "phase": phase,
            "status": status,
            "partner_id": self.config.partner_id,
            "provider": getattr(self.provider, "name", "unknown"),
            "governed_entry_id": entry_id,
            "attempt_id": attempt_id,
            "attempt": attempt,
            "pending_entry_id": None if pending is None else pending[0],
            "pending_entry_hash": None if pending is None else pending[1],
            "recipient_count": recipient_count,
            "error": error,
            "content_sha256": content_sha256,
            "provider_ref_sha256": None if provider_ref is None else _sha256(provider_ref),
            "subject_sha256": None if subject is None else _sha256(subject),
            "body_sha256": None if body is None else _sha256(body),
        }
        new_id = self.storage.log_decision(
            intent=signed,
            decision=decision,
            result=f"mail_relay:{status}",
            verification_score=1.0,
            risk_signal=0.0 if decision == "ALLOW" else 1.0,
            anomaly_signal=0.0,
            policy_reasons=[RELAY_STAGE_MARKER] + list(reasons),
            metadata=dict(signed, stage="mail_relay"),
            enqueue_review=False,
        )
        return str(new_id)

    def _entry_hash(self, entry_id: str) -> str:
        r = self.storage.conn.execute(
            "SELECT entry_hash FROM audit_log WHERE id = ?", (entry_id,)
        ).fetchone()
        if r is None or not r["entry_hash"]:
            raise LookupError("pending row not found")
        return str(r["entry_hash"])

    # ---- one use per ALLOW row ----
    _CLAIMS_DDL = (
        "CREATE TABLE IF NOT EXISTS mail_relay_allow_claims ("
        "entry_id TEXT PRIMARY KEY, content_sha256 TEXT NOT NULL, "
        "attempt_id TEXT NOT NULL, status TEXT NOT NULL)"
    )

    def _claim_allow(self, entry_id: str, content_sha: str, attempt_id: str) -> Optional[str]:
        """Atomically claim ``entry_id`` for this attempt. ``None`` = claimed;
        else a refusal code. One statement (UPSERT with a guard), so two relay
        processes on the same relay DB cannot both win. A claim is reopened
        only for the SAME content after ``retry_later`` (nothing was sent).

        Assumptions (documented residuals):
        - One relay DB. The guarantee comes from SQLite serialising writes to
          one file. Several relay instances with separate DBs could each claim
          the same entry; scaling out needs a shared claim store.
        - A crash after claiming leaves the row ``in_flight`` forever. That is
          fail-closed (no second send), but the draft is stuck. It must be
          resolved by an operator who checks the provider first, because the
          upload may have happened before the crash."""
        conn = self.storage.conn
        with conn:
            conn.execute(self._CLAIMS_DDL)
            cur = conn.execute(
                "INSERT INTO mail_relay_allow_claims (entry_id, content_sha256, attempt_id, status) "
                "VALUES (?, ?, ?, 'in_flight') ON CONFLICT(entry_id) DO UPDATE SET "
                "attempt_id = excluded.attempt_id, status = 'in_flight' "
                "WHERE mail_relay_allow_claims.content_sha256 = excluded.content_sha256 "
                "AND mail_relay_allow_claims.status = ?",
                (entry_id, content_sha, attempt_id, RETRY_LATER),
            )
        if cur.rowcount == 1:
            return None
        row = conn.execute(
            "SELECT content_sha256 FROM mail_relay_allow_claims WHERE entry_id = ?", (entry_id,)
        ).fetchone()
        if row is not None and row[0] != content_sha:
            return "allow_row_consumed_by_other_content"
        return "allow_row_already_consumed"

    def _settle_claim(self, entry_id: Optional[str], attempt_id: str, status: str) -> None:
        conn = self.storage.conn
        with conn:
            conn.execute(
                "UPDATE mail_relay_allow_claims SET status = ? WHERE entry_id = ? AND attempt_id = ?",
                (status, entry_id, attempt_id),
            )

    def _audit_or_stop(self, out: Dict[str, Any], **kw: Any) -> None:
        try:
            out["audit_entry_id"] = self._audit(**kw)
        except Exception as exc:
            out["audit_entry_id"] = None
            out["audit_error"] = error_digest(exc)
            out["reasons"] = list(out.get("reasons") or []) + [R_PREFIX + "audit_write_failed"]
            raise _StopRun(AUDIT_FAILED) from None

    # ---- run ----
    def run(self) -> Dict[str, Any]:
        """Relay every pending spooled draft once. Never raises."""
        summary: Dict[str, Any] = {
            "status": "ok",
            "partner_id": self.config.partner_id,
            "provider": getattr(self.provider, "name", "unknown"),
            "results": [],
        }
        try:
            with self._thread_lock:
                self._run(summary)
        except Exception as exc:  # last line: nothing escapes
            summary["status"] = "relay_error"
            summary["error"] = error_digest(exc)
        counts: Dict[str, int] = {}
        for r in summary["results"]:
            counts[r["status"]] = counts.get(r["status"], 0) + 1
        summary["counts"] = counts
        log.info(
            "mail_relay run status=%s partner=%s counts=%s",
            summary["status"],
            self.config.partner_id,
            json.dumps(counts, sort_keys=True),
        )
        return summary

    def _run(self, summary: Dict[str, Any]) -> None:
        spool = self.config.spool_dir
        if not spool.is_dir():
            summary["status"] = "spool_missing"
            return
        lock = _SpoolLock(spool)
        if not lock.acquire():
            summary["status"] = "busy"
            return
        try:
            state = _State(spool / STATE_FILE)
            try:
                state.load()
            except Exception as exc:
                summary["status"] = "state_unreadable"
                summary["error"] = error_digest(exc)
                return
            try:
                chain = self.storage.verify_chain()
                chain_ok = bool(chain.get("valid"))
                if chain_ok and self.gate_storage is not self.storage:
                    chain_ok = bool(self.gate_storage.verify_chain().get("valid"))
            except Exception as exc:
                summary["error"] = error_digest(exc)
                chain_ok = False
            if not chain_ok:
                summary["status"] = "audit_chain_invalid"
                return
            # Audit-side guard (survives a lost or reset state file): any draft
            # with an unfinished or already-completed upload in the signed
            # chain is never uploaded again.
            self._unknown_keys, self._uploaded_keys = self._audit_keys()
            files = sorted(p for p in spool.iterdir() if SPOOL_NAME_RE.match(p.name))
            stopped: Optional[str] = None
            for path in files:
                if stopped is not None:
                    summary["results"].append({"file": path.name, "status": NOT_ATTEMPTED})
                    continue
                out: Dict[str, Any] = {"file": path.name}
                try:
                    stop = self._one(path, state, out)
                except _StopRun as s:
                    stop = str(s)
                    out.setdefault("status", AUDIT_FAILED)
                summary["results"].append(out)
                if stop:
                    stopped = stop
            if stopped is not None:
                summary["status"] = "stopped"
                summary["stopped_on"] = stopped
            try:
                unfinished = find_unfinished_uploads(self.storage, self.config.partner_id)
                summary["unfinished_uploads"] = unfinished
                summary["needs_manual_check"] = len(unfinished)
            except Exception as exc:
                summary["needs_manual_check"] = None  # unknown: treat as needing a check
                summary["checker_error"] = error_digest(exc)
        finally:
            lock.release()

    def _audit_keys(self) -> Tuple[set, set]:
        unknown = {
            (u["governed_entry_id"], u["subject_sha256"], u["body_sha256"])
            for u in find_unfinished_uploads(self.storage, self.config.partner_id)
        }
        uploaded = set()
        for r in _decoded_rows(self.storage, "result = ?", (f"mail_relay:{UPLOADED}",)):
            i = r["intent"]
            if isinstance(i, dict) and i.get("partner_id") == self.config.partner_id:
                uploaded.add((i.get("governed_entry_id"), i.get("subject_sha256"), i.get("body_sha256")))
        return unknown, uploaded

    def _one(self, path: Path, state: _State, out: Dict[str, Any]) -> Optional[str]:
        """Handle one spool file. Returns a stop reason to halt the run, else None."""
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_SPOOL_BYTES:
            out.update(status=SKIPPED, reasons=[R_PREFIX + "spool_file_not_regular_or_too_big"])
            return None
        raw = path.read_bytes()
        file_sha = hashlib.sha256(raw).hexdigest()
        prior_file = state.file(file_sha)
        if prior_file.get("status") == REFUSED:
            out.update(status=SKIPPED, reasons=list(prior_file.get("reasons") or []), prior=REFUSED)
            return None

        def _reject_constant(name: str) -> Any:
            raise ValueError("non-finite number in spool")

        subject: Optional[str] = None
        body: Optional[str] = None
        entry_id: Optional[str] = None
        try:
            record = json.loads(raw.decode("utf-8"), parse_constant=_reject_constant)
        except Exception as exc:
            draft, reasons = None, [R_PREFIX + "spool_unparseable"]
            out["error"] = error_digest(exc)
        else:
            draft, reasons = verify_spool_record(record, self.gate_storage)
            if isinstance(record, dict):
                s, b, e = record.get("subject"), record.get("body"), record.get("entry_id")
                subject = s if isinstance(s, str) else None
                body = b if isinstance(b, str) else None
                entry_id = e if isinstance(e, str) else None
        if draft is not None:
            reasons = check_allowlist(draft, self.config.recipient_allowlist)
        if draft is None or reasons:
            out.update(status=REFUSED, reasons=reasons)
            state.set_file(file_sha, status=REFUSED, reasons=reasons)
            self._audit_or_stop(
                out,
                status=REFUSED,
                reasons=reasons,
                subject=subject,
                body=body,
                entry_id=entry_id,
                recipient_count=None if draft is None else len(draft.to) + len(draft.cc),
                error=out.get("error"),
            )
            log.warning("mail_relay refused file_sha=%s reasons=%s", file_sha[:12], reasons)
            return None

        ch = draft.content_sha256
        out["content_sha256"] = ch
        prior = state.draft(ch)
        pstatus = prior.get("status")
        if pstatus == UPLOADED:
            out.update(status=ALREADY_UPLOADED)
            return None
        if pstatus in TERMINAL_DRAFT_STATES:
            # in_flight left by a crash is treated as outcome unknown: never re-sent.
            out.update(status=SKIPPED, prior=pstatus if pstatus != "in_flight" else OUTCOME_UNKNOWN)
            return None
        key = (entry_id, _sha256(draft.subject), _sha256(draft.body))
        if key in self._unknown_keys:
            state.set_draft(ch, status=OUTCOME_UNKNOWN, attempts=int(prior.get("attempts") or 0))
            out.update(
                status=SKIPPED, prior=OUTCOME_UNKNOWN, reasons=[R_PREFIX + "unfinished_upload_in_audit"]
            )
            return None
        # flagged attempts win over any completion row (checked first)
        if key in self._uploaded_keys:
            state.set_draft(ch, status=UPLOADED, attempts=int(prior.get("attempts") or 0))
            out.update(status=ALREADY_UPLOADED, reasons=[R_PREFIX + "uploaded_per_audit"])
            return None
        attempts = int(prior.get("attempts") or 0)
        if attempts >= self.config.max_attempts:
            state.set_draft(ch, status=FAILED_PERMANENT, attempts=attempts)
            out.update(status=SKIPPED, prior=FAILED_PERMANENT)
            return None

        attempt = attempts + 1
        attempt_id = str(uuid.uuid4())
        common: Dict[str, Any] = dict(
            subject=draft.subject,
            body=draft.body,
            entry_id=entry_id,
            recipient_count=len(draft.to) + len(draft.cc),
            attempt=attempt,
            attempt_id=attempt_id,
            content_sha256=ch,
        )
        # One use per ALLOW row (atomic claim), before any state change.
        # verify_spool_record already checked entry_id, but this guard must
        # survive `python -O` (which strips asserts), so it is explicit.
        if not isinstance(entry_id, str) or not entry_id:
            claim_refusal: Optional[str] = "allow_claim_entry_id_missing"
        else:
            claim_refusal = self._claim_allow(entry_id, ch, attempt_id)
        if claim_refusal is not None:
            reasons = [R_PREFIX + claim_refusal]
            out.update(status=REFUSED, reasons=reasons)
            self._audit_or_stop(out, status=REFUSED, reasons=reasons, **{
                k: v for k, v in common.items() if k not in ("attempt", "attempt_id")})
            log.warning("mail_relay refused content=%s reasons=%s", ch[:12], reasons)
            return None
        # Pre-call: state in_flight (fsynced), then the signed upload_started
        # row. No pre-row -> no provider call.
        state.set_draft(ch, status="in_flight", attempts=attempt, file=path.name, attempt_id=attempt_id)
        try:
            pre_id = self._audit(status=UPLOAD_STARTED, reasons=[], phase="pre", **common)
            pending = (pre_id, self._entry_hash(pre_id))
        except Exception as exc:
            # Nothing reached the provider; a pre-row may or may not exist, so
            # the checker (not this branch) decides. Draft stays in_flight.
            out.update(
                status=AUDIT_FAILED,
                reasons=[R_PREFIX + "audit_write_failed"],
                audit_error=error_digest(exc),
                audit_entry_id=None,
            )
            raise _StopRun(AUDIT_FAILED) from None
        out["pending_entry_id"] = pre_id

        try:
            ref = self.provider.upload_draft(draft)
            if not isinstance(ref, str) or not ref:
                raise ProviderError(KIND_BAD_RESPONSE)
        except Exception as exc:
            if isinstance(exc, ProviderError):
                kind, err = exc.kind, exc.digest
            else:  # unknown client failure: assume the request may have gone out
                kind, err = KIND_TIMEOUT, error_digest(exc)
            new_status = RETRY_POLICY.get(kind, OUTCOME_UNKNOWN)
            if new_status == RETRY_LATER and attempt >= self.config.max_attempts:
                new_status = FAILED_PERMANENT
            reasons = [f"{R_PREFIX}provider_{kind}"]
            state.set_draft(ch, status=new_status, attempts=attempt, error=err)
            self._settle_claim(entry_id, attempt_id, new_status)
            out.update(status=new_status, reasons=reasons, error=err)
            self._audit_or_stop(
                out, status=new_status, reasons=reasons, error=err, phase="post", pending=pending, **common
            )
            log.warning("mail_relay provider failure content=%s kind=%s", ch[:12], kind)
            return f"provider_{kind}"  # circuit breaker: stop this run

        state.set_draft(
            ch, status=UPLOADED, attempts=attempt, provider_ref_sha256=_sha256(ref)
        )
        self._settle_claim(entry_id, attempt_id, UPLOADED)
        out.update(status=UPLOADED, provider_ref=ref)
        self._audit_or_stop(
            out, status=UPLOADED, reasons=[], provider_ref=ref, phase="post", pending=pending, **common
        )
        log.info("mail_relay uploaded content=%s", ch[:12])
        return None


def provider_from_env(provider: str) -> DraftProvider:
    """Partner-side construction: token from ``HAVEN_RELAY_GMAIL_TOKEN`` or
    ``HAVEN_RELAY_GRAPH_TOKEN`` (read per upload, never stored)."""
    from .mail_relay_providers import GmailDraftsClient, GraphDraftsClient, env_token

    if provider == "gmail":
        return GmailDraftsClient(env_token("HAVEN_RELAY_GMAIL_TOKEN"))
    if provider == "outlook":
        return GraphDraftsClient(env_token("HAVEN_RELAY_GRAPH_TOKEN"))
    raise ValueError("provider must be 'gmail' or 'outlook'")


def provider_from_token_file(provider: str, token_file: str) -> DraftProvider:
    """deploy/no-creds construction: token from a mounted secret file."""
    from .mail_relay_providers import GmailDraftsClient, GraphDraftsClient, file_token

    if provider == "gmail":
        return GmailDraftsClient(file_token(token_file))
    if provider == "outlook":
        return GraphDraftsClient(file_token(token_file))
    raise ValueError("provider must be 'gmail' or 'outlook'")


def open_gate_snapshot(gate_db: str, gate_public_key: str) -> Tuple[Any, Any]:
    """Read-only snapshot of the gate's audit DB, verified with the gate's
    PUBLIC key only (the relay never holds the gate's signing key).

    Copies the live DB through a ``mode=ro`` SQLite connection (SQLite backup
    API) into a private temp dir; returns ``(storage, cleanup)``. The local
    truncation anchor (#35) is not checked on the copy; off-box anchoring is
    the tail guard."""
    import shutil
    import sqlite3
    import tempfile

    from certified_governance_unified import AuditStorage, CryptoEngine

    from .key_providers import PublicKeyOnlyProvider

    with open(gate_public_key, "rb") as fh:
        verifier = PublicKeyOnlyProvider(fh.read())
    tmpdir = tempfile.mkdtemp(prefix="relay-gate-")
    copy = os.path.join(tmpdir, "gate.db")
    try:
        src = sqlite3.connect(f"file:{os.path.abspath(gate_db)}?mode=ro", uri=True)
        dst = sqlite3.connect(copy)
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()
        storage = AuditStorage(copy, CryptoEngine(provider=verifier), anchor_path="")
    except Exception:
        shutil.rmtree(tmpdir, ignore_errors=True)
        raise

    def cleanup() -> None:
        try:
            storage.close()
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    return storage, cleanup


def main(argv: Optional[List[str]] = None) -> int:  # pragma: no cover - entrypoint
    import argparse

    p = argparse.ArgumentParser(description="Draft-only relay: sealed spool -> partner Drafts")
    p.add_argument("--spool", required=True)
    p.add_argument("--partner", required=True)
    p.add_argument("--provider", choices=("gmail", "outlook"), required=True)
    p.add_argument("--allowlist", default=os.environ.get("HAVEN_RELAY_ALLOWLIST", ""))
    p.add_argument("--status", action="store_true", help="Only report unfinished uploads")
    # Split mode (deploy/no-creds): relay in its own container.
    p.add_argument("--gate-db", help="gate audit DB (read-only snapshot)")
    p.add_argument("--gate-public-key", help="gate audit public key PEM (verify only)")
    p.add_argument("--relay-db", help="relay's own audit DB (relay rows, allow claims)")
    p.add_argument("--relay-key", help="relay's own signing key PEM (must exist)")
    p.add_argument("--token-file", help="provider token file (mounted secret)")
    args = p.parse_args(argv)
    split = [args.gate_db, args.gate_public_key, args.relay_db, args.relay_key, args.token_file]
    if any(split) and not all(split):
        p.error("split mode needs --gate-db --gate-public-key --relay-db --relay-key --token-file")
    cleanup = None
    if all(split):
        from certified_governance_unified import AuditStorage, CryptoEngine

        storage = AuditStorage(
            args.relay_db, CryptoEngine(private_key_path=args.relay_key, require_persisted_key=True)
        )
        provider = provider_from_token_file(args.provider, args.token_file)
    else:
        from .mail import GovernedMail

        stack = GovernedMail._build_default_stack()  # same audit DB as sealed_mail_mcp
        storage = stack.engine.storage
        provider = provider_from_env(args.provider)
    if args.status:
        rep = relay_status(storage, args.partner)
        print(json.dumps(rep, indent=2, sort_keys=True))
        return 0 if rep["ok"] else 3
    gate_storage = None
    if all(split):
        try:
            gate_storage, cleanup = open_gate_snapshot(args.gate_db, args.gate_public_key)
        except Exception as exc:
            print(json.dumps({"status": "gate_snapshot_failed", "error": error_digest(exc)}))
            return 1
    try:
        cfg = PartnerConfig.build(
            partner_id=args.partner,
            spool_dir=args.spool,
            recipient_allowlist=[a for a in (s.strip() for s in args.allowlist.split(",")) if a],
        )
        relay = MailRelay(config=cfg, provider=provider, storage=storage, gate_storage=gate_storage)
        out = relay.run()
    finally:
        if cleanup is not None:
            cleanup()
    for r in out["results"]:
        r.pop("provider_ref", None)
    print(json.dumps(out, indent=2, sort_keys=True))
    if out.get("needs_manual_check") != 0:
        return 3
    return 0 if out["status"] == "ok" else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())


__all__ = [
    "MailRelay",
    "PartnerConfig",
    "RELAY_AUDIT_ACTION",
    "RETRY_POLICY",
    "check_allowlist",
    "find_unfinished_uploads",
    "relay_status",
    "open_gate_snapshot",
    "provider_from_env",
    "provider_from_token_file",
    "verify_spool_record",
]

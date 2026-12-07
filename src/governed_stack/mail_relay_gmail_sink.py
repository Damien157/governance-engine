"""
Partner-mailbox Gmail drafts sink: a gate ALLOW lands as ONE draft in the
design partner's own Gmail Drafts folder. The partner presses Send in Gmail.
This module has no transmit path at all.

Builds on PR #41 (``mail_relay`` / ``mail_relay_providers``): the same
``GmailDraftsClient`` (``users.drafts.create`` only), the same chain
re-verification (``verify_spool_record``), partner allowlist
(``check_allowlist``), error digests and the same signed pre/post audit rows,
so ``find_unfinished_uploads`` / ``relay_status`` / ``scripts/audit_verify.py``
flag an unfinished create here exactly as they do for the spool relay, and
the two paths never create the same draft twice.

What this adds over the spool relay (gaps verified on main ``c8f9651``):

* **Recipients bound in the signed chain.** govern() scans subject + body
  only; recipients travel out of band on the ALLOW envelope. #41 checked
  spooled recipients only against the partner allowlist, so a spool edit to
  another allowlisted address (with a recomputed ``content_sha256``) was
  uploaded. Here ``seal_approval`` writes a signed approval row holding the
  content hash (which covers to/cc/subject/body) and a recipients digest,
  taken from the in-process ALLOW envelope; ``deliver`` refuses any
  approval whose recipients or content differ from that row.
* **Expiry.** An approval expires ``ttl_s`` after the signed govern() row
  (default 15 min, max 24 h). Expired: refused, no API call.
* **One approval per ALLOW.** A second approval for the same govern() entry
  is refused (``approval_reused``). Retrying the same approval is
  idempotent: no second draft, no second API call.
* **In-process interface**: ``deliver`` takes only a ``DraftApproval``;
  ``partner_drafts_backend`` plugs the sink into ``SealedMailAdapter``.

Flow, ``seal_approval(allow_envelope_or_DraftPayload, ...)``:
  decision must be ALLOW (REVIEW/BLOCK refused), ``assert_bound_content``,
  ``verify_spool_record`` (govern() row ALLOW for exactly this subject/body,
  no denial row, no ``stack_tightened`` override), not expired, no earlier
  approval for that entry -> signed ``partner_draft:approval_sealed`` row.

Flow, ``GmailDraftSink.deliver(approval)`` (never raises):
  1. Input must be a ``DraftApproval`` (anything else: refused, no call).
  2. Signed audit chain must verify.
  3. The approval row is re-read from the chain; every field (approval id,
     partner, govern() entry, content hash, recipients digest, subject/body
     hashes, expiry) must match, and the content hash is recomputed from the
     approval's own fields. It must be the earliest approval for its entry.
  4. ``verify_spool_record`` again at delivery time (a later tightening wins).
  5. Not expired (signed ``expires_at`` vs the injectable clock).
  6. Partner allowlist (empty = refuse all) and header safety.
  7. Audit guard: completed upload for this draft -> ``already_uploaded``
     (no call); unfinished/unknown -> refused, check Drafts by hand; earlier
     provider rejection or retry budget used -> refused.
  8. Signed ``upload_started`` pre-row (no row -> no call), ONE
     ``users.drafts.create`` call through a guard that only lets
     ``POST`` to ``GMAIL_DRAFTS_CREATE_URL`` through, then a signed
     completion row (ALLOW on success, BLOCK on any failure, error stored as
     a keyed digest only).

Scope: ``gmail.compose`` is the narrowest Google scope that allows creating
drafts. It ALSO permits transmitting mail; Google has no draft-only scope. The
draft-only guarantee is therefore code-level (no transmit call exists in this
module or in ``mail_relay_providers``; ``scripts/lint_no_bypass.py`` and
``tests/test_mail_relay_gmail_sink.py`` fail if one appears), not
scope-level. The real boundary is that the token lives only in the sidecar
(per the credentials boundary PR #44): the agent process never holds it.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import threading
import time
import uuid
from dataclasses import dataclass
from typing import Any, Callable, Dict, FrozenSet, Iterable, List, Mapping, Optional, Tuple, Union

from .connectors import ContentBindingError, assert_bound_content
from .error_digest import require_key_at_startup
from .mail_relay import (
    OUTCOME_UNKNOWN,
    R_PREFIX,
    REJECTED,
    RELAY_AUDIT_ACTION,
    RELAY_STAGE_MARKER,
    RETRY_LATER,
    RETRY_POLICY,
    UPLOAD_STARTED,
    UPLOADED,
    PartnerConfig,
    _decoded_rows,
    check_allowlist,
    find_unfinished_uploads,
    verify_spool_record,
)
from .mail_relay_providers import (
    ALLOWED_METHOD,
    GMAIL_COMPOSE_SCOPE,
    GMAIL_DRAFTS_CREATE_URL,
    KIND_BAD_RESPONSE,
    KIND_REFUSED_ENDPOINT,
    KIND_TIMEOUT,
    GmailDraftsClient,
    ProviderError,
    RelayDraft,
    TokenProvider,
    Transport,
    error_digest,
    urllib_transport,
)
from .sealed_mail import DraftPayload, content_digest, recipients_digest

log = logging.getLogger("governed_stack.mail_relay_gmail_sink")

SINK_PATH = "gmail_sink"
SINK_SCOPE = GMAIL_COMPOSE_SCOPE
APPROVAL_AUDIT_ACTION = "partner_draft_approval"
APPROVAL_RESULT = "partner_draft:approval_sealed"
APPROVAL_REFUSED_RESULT = "partner_draft:approval_refused"
DEFAULT_APPROVAL_TTL_S = 15 * 60
MAX_APPROVAL_TTL_S = 24 * 3600
P_PREFIX = "partner_draft:"

ALREADY_UPLOADED = "already_uploaded"
REFUSED = "refused"
AUDIT_FAILED = "audit_failed"

# One lock per audit storage object: the idempotency check and the pre-row
# write happen atomically for every sink sharing that storage in-process.
_LOCKS: Dict[int, threading.Lock] = {}
_LOCKS_GUARD = threading.Lock()


def _storage_lock(storage: Any) -> threading.Lock:
    with _LOCKS_GUARD:
        return _LOCKS.setdefault(id(storage), threading.Lock())


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


@dataclass(frozen=True)
class DraftApproval:
    """A content-bound, recipient-bound, expiring approval for ONE draft.

    Only ``seal_approval`` should build one; ``deliver`` re-checks every field
    against the signed approval row, so a hand-made or edited instance is
    refused."""

    approval_id: str
    approval_entry_id: str
    governed_entry_id: str
    partner_id: str
    to: Tuple[str, ...]
    cc: Tuple[str, ...]
    subject: str
    body: str
    content_sha256: str
    recipients_sha256: str
    issued_at: float
    expires_at: float


def _approval_rows(storage: Any, governed_entry_id: Optional[str] = None) -> List[Dict[str, Any]]:
    rows = _decoded_rows(storage, "result = ?", (APPROVAL_RESULT,))
    out = []
    for r in rows:
        i = r["intent"]
        if not isinstance(i, dict) or i.get("action") != APPROVAL_AUDIT_ACTION:
            out.append(r)  # unreadable approval row: callers fail closed on it
            continue
        if governed_entry_id is None or i.get("governed_entry_id") == governed_entry_id:
            out.append(r)
    return out


def _governed_ts(storage: Any, entry_id: str) -> Optional[float]:
    r = storage.conn.execute("SELECT timestamp FROM audit_log WHERE id = ?", (entry_id,)).fetchone()
    return None if r is None or r["timestamp"] is None else float(r["timestamp"])


def _source_fields(source: Any) -> Tuple[Optional[Dict[str, Any]], List[str]]:
    """(record, reasons). ``record`` is the spool-shaped dict #41 re-verifies."""
    subject: Any
    body: Any
    entry_id: Any
    if isinstance(source, DraftPayload):
        if source.decision != "ALLOW" or source.kind != "draft":
            return None, [P_PREFIX + "decision_not_allow"]
        to, cc = list(source.to), list(source.cc)
        subject, body, entry_id = source.subject, source.body, source.entry_id
    elif isinstance(source, Mapping):
        decision = source.get("decision")
        if decision != "ALLOW" or source.get("ok") is not True:
            d = decision if decision in ("REVIEW", "BLOCK") else "unknown"  # reason label only; the denial is decided above  # decision-normalised
            return None, [f"{P_PREFIX}decision_not_allow:{d}"]
        try:
            assert_bound_content(dict(source), "mail")
        except ContentBindingError:
            return None, [P_PREFIX + "content_binding_missing"]
        if source.get("attachments"):
            # Drafts carry approved text only; attachments are not relayed.
            return None, [P_PREFIX + "attachments_not_supported"]
        if "bcc" in source:
            return None, [P_PREFIX + "bcc_not_supported"]
        to_raw, cc_raw = source.get("to"), source.get("cc") or []
        if isinstance(to_raw, str):
            to_raw = [to_raw]
        if isinstance(cc_raw, str):
            cc_raw = [cc_raw]
        if not isinstance(to_raw, (list, tuple)) or not isinstance(cc_raw, (list, tuple)):
            return None, [P_PREFIX + "recipients_malformed"]
        to, cc = list(to_raw), list(cc_raw)
        subject, body, entry_id = source.get("subject"), source.get("body"), source.get("entry_id")
    else:
        return None, [P_PREFIX + "not_an_allow_envelope"]
    record = {
        "to": to,
        "cc": cc,
        "subject": subject,
        "body": body,
        "entry_id": entry_id,
        "decision": "ALLOW",
        "kind": "draft",
        "content_sha256": None,
    }
    try:
        record["content_sha256"] = content_digest(to, subject, body, cc)
    except Exception:
        return None, [P_PREFIX + "envelope_malformed"]
    return record, []


def _refusal_row(storage: Any, reasons: List[str], partner_id: str, entry_id: Any) -> Optional[str]:
    try:
        signed = {
            "action": APPROVAL_AUDIT_ACTION,
            "phase": "refused",
            "partner_id": partner_id,
            "governed_entry_id": entry_id if isinstance(entry_id, str) else None,
        }
        return str(
            storage.log_decision(
                intent=signed,
                decision="BLOCK",
                result=APPROVAL_REFUSED_RESULT,
                verification_score=1.0,
                risk_signal=1.0,
                anomaly_signal=0.0,
                policy_reasons=[RELAY_STAGE_MARKER] + list(reasons),
                metadata=dict(signed, stage=SINK_PATH),
                enqueue_review=False,
            )
        )
    except Exception:
        return None


def seal_approval(
    source: Union[DraftPayload, Mapping[str, Any]],
    *,
    storage: Any,
    partner_id: str,
    ttl_s: float = DEFAULT_APPROVAL_TTL_S,
    clock: Callable[[], float] = time.time,
) -> Tuple[Optional[DraftApproval], List[str]]:
    """Turn a content-bound ALLOW (a GovernedMail/GovernedStack ALLOW envelope
    or the sealed adapter's ``DraftPayload``) into a signed, recipient-bound,
    expiring ``DraftApproval``. Returns ``(approval, [])`` or ``(None,
    reasons)``; refusals write a signed BLOCK row. Never raises."""
    entry_id: Any = None
    try:
        if not (0 < float(ttl_s) <= MAX_APPROVAL_TTL_S):
            return None, [P_PREFIX + "ttl_out_of_range"]
        record, reasons = _source_fields(source)
        if record is not None:
            entry_id = record["entry_id"]
            _draft, reasons = verify_spool_record(record, storage)
        if not reasons:
            gts = _governed_ts(storage, entry_id)
            now = float(clock())
            if gts is None:
                reasons = [P_PREFIX + "governed_row_missing"]
            else:
                expires_at = gts + float(ttl_s)
                if now >= expires_at:
                    reasons = [P_PREFIX + "approval_expired"]
                elif _approval_rows(storage, entry_id):
                    reasons = [P_PREFIX + "approval_reused"]
        if reasons:
            _refusal_row(storage, reasons, partner_id, entry_id)
            return None, reasons
        assert record is not None
        to, cc = tuple(record["to"]), tuple(record["cc"])
        approval_id = str(uuid.uuid4())
        signed = {
            "action": APPROVAL_AUDIT_ACTION,
            "phase": "sealed",
            "approval_id": approval_id,
            "partner_id": partner_id,
            "governed_entry_id": entry_id,
            "content_sha256": record["content_sha256"],
            "recipients_sha256": recipients_digest(to + cc),
            "recipient_count": len(to) + len(cc),
            "subject_sha256": _sha256(record["subject"]),
            "body_sha256": _sha256(record["body"]),
            "issued_at": now,
            "expires_at": expires_at,
            "scope": SINK_SCOPE,
        }
        row_id = storage.log_decision(
            intent=signed,
            decision="REVIEW",  # a record, not a final decision; never queued
            result=APPROVAL_RESULT,
            verification_score=1.0,
            risk_signal=0.0,
            anomaly_signal=0.0,
            policy_reasons=[RELAY_STAGE_MARKER, P_PREFIX + "approval_sealed"],
            metadata=dict(signed, stage=SINK_PATH),
            enqueue_review=False,
        )
        return (
            DraftApproval(
                approval_id=approval_id,
                approval_entry_id=str(row_id),
                governed_entry_id=entry_id,
                partner_id=partner_id,
                to=to,
                cc=cc,
                subject=record["subject"],
                body=record["body"],
                content_sha256=record["content_sha256"],
                recipients_sha256=signed["recipients_sha256"],
                issued_at=now,
                expires_at=expires_at,
            ),
            [],
        )
    except Exception:
        reasons = [P_PREFIX + "approval_seal_error"]
        _refusal_row(storage, reasons, partner_id, entry_id)
        return None, reasons


def drafts_create_only(transport: Transport) -> Transport:
    """Wrap any transport so the only request that can leave is
    ``POST GMAIL_DRAFTS_CREATE_URL``. Everything else raises before the
    wrapped transport is called."""

    def _guarded(method: str, url: str, headers: Mapping[str, str], body: bytes, timeout: float):
        if method != ALLOWED_METHOD or url != GMAIL_DRAFTS_CREATE_URL:
            raise ProviderError(KIND_REFUSED_ENDPOINT)
        return transport(method, url, headers, body, timeout)

    return _guarded


class GmailDraftSink:
    """Deliver a ``DraftApproval`` as ONE draft in one partner's Gmail Drafts."""

    name = "gmail"
    scope = SINK_SCOPE

    def __init__(
        self,
        *,
        storage: Any,
        partner_id: str,
        recipient_allowlist: Iterable[str],
        token_provider: TokenProvider,
        transport: Transport = urllib_transport,
        max_attempts: int = 3,
        clock: Callable[[], float] = time.time,
    ) -> None:
        require_key_at_startup()  # stores provider error digests
        for attr in ("log_decision", "verify_chain", "conn"):
            if not hasattr(storage, attr):
                raise TypeError(f"storage must provide {attr} (AuditStorage)")
        # PartnerConfig validates partner id + allowlist (spool dir unused here).
        cfg = PartnerConfig.build(
            partner_id=partner_id, spool_dir=".", recipient_allowlist=recipient_allowlist,
            max_attempts=max_attempts,
        )
        self.partner_id = cfg.partner_id
        self.allowlist: FrozenSet[str] = cfg.recipient_allowlist
        self.max_attempts = cfg.max_attempts
        self.storage = storage
        self.clock = clock
        self._client = GmailDraftsClient(token_provider, transport=drafts_create_only(transport))

    # ---- audit ----
    def _audit(
        self,
        *,
        status: str,
        reasons: List[str],
        approval: Optional[DraftApproval],
        phase: str = "single",
        attempt: Optional[int] = None,
        attempt_id: Optional[str] = None,
        pending: Optional[Tuple[str, str]] = None,
        error: Optional[Dict[str, Any]] = None,
        provider_ref: Optional[str] = None,
    ) -> str:
        """One signed row in the #41 relay row format (+ ``approval_id`` and
        ``path``), so the shared pending-row checker reads it."""
        if status == UPLOADED:
            decision = "ALLOW"
        elif status == UPLOAD_STARTED:
            decision = "REVIEW"  # not final; never queued
        else:
            decision = "BLOCK"
        a = approval
        signed: Dict[str, Any] = {
            "action": RELAY_AUDIT_ACTION,
            "channel": "mail",
            "path": SINK_PATH,
            "phase": phase,
            "status": status,
            "partner_id": self.partner_id,
            "provider": self.name,
            "approval_id": None if a is None else a.approval_id,
            "approval_entry_id": None if a is None else a.approval_entry_id,
            "governed_entry_id": None if a is None else a.governed_entry_id,
            "attempt_id": attempt_id,
            "attempt": attempt,
            "pending_entry_id": None if pending is None else pending[0],
            "pending_entry_hash": None if pending is None else pending[1],
            "recipient_count": None if a is None else len(a.to) + len(a.cc),
            "error": error,
            "provider_ref_sha256": None if provider_ref is None else _sha256(provider_ref),
            "subject_sha256": None if a is None else _sha256(a.subject),
            "body_sha256": None if a is None else _sha256(a.body),
        }
        new_id = self.storage.log_decision(
            intent=signed,
            decision=decision,
            result=f"mail_relay:{status}",
            verification_score=1.0,
            risk_signal=0.0 if decision == "ALLOW" else 1.0,
            anomaly_signal=0.0,
            policy_reasons=[RELAY_STAGE_MARKER] + list(reasons),
            metadata=dict(signed, stage=SINK_PATH),
            enqueue_review=False,
        )
        return str(new_id)

    def _entry_hash(self, entry_id: str) -> str:
        r = self.storage.conn.execute("SELECT entry_hash FROM audit_log WHERE id = ?", (entry_id,)).fetchone()
        if r is None or not r["entry_hash"]:
            raise LookupError("pending row not found")
        return str(r["entry_hash"])

    # ---- checks ----
    def _verify_approval(self, a: DraftApproval) -> List[str]:
        if a.partner_id != self.partner_id:
            return [P_PREFIX + "approval_wrong_partner"]
        if not (isinstance(a.to, tuple) and isinstance(a.cc, tuple)):
            return [P_PREFIX + "approval_malformed"]
        try:
            recomputed = content_digest(list(a.to), a.subject, a.body, list(a.cc))
            rdigest = recipients_digest(a.to + a.cc)
        except Exception:
            return [P_PREFIX + "approval_malformed"]
        if not hmac.compare_digest(recomputed, str(a.content_sha256)):
            return [P_PREFIX + "approval_content_mismatch"]
        rows = _approval_rows(self.storage, a.governed_entry_id)
        mine = [r for r in rows if r["id"] == a.approval_entry_id]
        if not mine:
            return [P_PREFIX + "approval_row_missing"]
        if rows[0]["id"] != a.approval_entry_id:
            return [P_PREFIX + "approval_reused"]
        i = mine[0]["intent"]
        if not isinstance(i, dict):
            return [P_PREFIX + "approval_row_unreadable"]
        expected = {
            "approval_id": a.approval_id,
            "partner_id": a.partner_id,
            "governed_entry_id": a.governed_entry_id,
            "content_sha256": recomputed,
            "subject_sha256": _sha256(a.subject),
            "body_sha256": _sha256(a.body),
        }
        if any(i.get(k) != v for k, v in expected.items()):
            return [P_PREFIX + "approval_content_mismatch"]
        if i.get("recipients_sha256") != rdigest or i.get("recipient_count") != len(a.to) + len(a.cc):
            return [P_PREFIX + "approval_recipients_mismatch"]
        exp = i.get("expires_at")
        if not isinstance(exp, (int, float)) or float(self.clock()) >= float(exp):
            return [P_PREFIX + "approval_expired"]
        return []

    def _history(self, a: DraftApproval) -> Dict[str, Any]:
        """What the signed chain says already happened for this draft (any
        path: this sink or the #41 spool relay, same partner)."""
        key = (a.governed_entry_id, _sha256(a.subject), _sha256(a.body))
        unknown = {
            (u["governed_entry_id"], u["subject_sha256"], u["body_sha256"])
            for u in find_unfinished_uploads(self.storage, self.partner_id)
        }
        uploaded = rejected = False
        retry = 0
        for r in _decoded_rows(self.storage, "result LIKE 'mail_relay:%'"):
            i = r["intent"]
            if not isinstance(i, dict) or i.get("action") != RELAY_AUDIT_ACTION:
                continue
            if i.get("partner_id") != self.partner_id or i.get("phase") != "post":
                continue
            if (i.get("governed_entry_id"), i.get("subject_sha256"), i.get("body_sha256")) != key:
                continue
            st = i.get("status")
            uploaded |= st == UPLOADED
            rejected |= st == REJECTED
            retry += st == RETRY_LATER
        return {"unknown": key in unknown, "uploaded": uploaded, "rejected": rejected, "retry": retry}

    # ---- deliver ----
    def deliver(self, approval: Any) -> Dict[str, Any]:
        """Create ONE Gmail draft from a verified approval. Never raises."""
        out: Dict[str, Any] = {"ok": False, "decision": "BLOCK", "status": REFUSED, "reasons": []}
        try:
            with _storage_lock(self.storage):
                self._deliver(approval, out)
        except Exception as exc:  # last line: nothing escapes, fail closed
            out.update(ok=False, decision="BLOCK", status="sink_error", error=error_digest(exc))
            out["reasons"] = list(out.get("reasons") or []) + [P_PREFIX + "sink_error"]
        log.info("gmail_sink status=%s reasons=%s", out["status"], out["reasons"])
        return out

    def _refuse(self, out: Dict[str, Any], reasons: List[str], a: Optional[DraftApproval]) -> None:
        out.update(ok=False, decision="BLOCK", status=REFUSED, reasons=reasons)
        try:
            out["audit_entry_id"] = self._audit(status=REFUSED, reasons=reasons, approval=a)
        except Exception as exc:
            out["audit_entry_id"] = None
            out["audit_error"] = error_digest(exc)
            out["reasons"] = reasons + [R_PREFIX + "audit_write_failed"]

    def _deliver(self, a: Any, out: Dict[str, Any]) -> None:
        if not isinstance(a, DraftApproval):
            d = a.get("decision") if isinstance(a, Mapping) else None
            why = f"{P_PREFIX}not_a_sealed_approval" + (f":{d}" if d in ("ALLOW", "REVIEW", "BLOCK") else "")  # reason label only; refusal is unconditional  # decision-normalised
            return self._refuse(out, [why], None)
        out["approval_id"] = a.approval_id
        try:
            chain_ok = bool(self.storage.verify_chain().get("valid"))
        except Exception:
            chain_ok = False
        if not chain_ok:
            return self._refuse(out, [R_PREFIX + "audit_chain_invalid"], a)
        reasons = self._verify_approval(a)
        if not reasons:
            record = {
                "to": list(a.to), "cc": list(a.cc), "subject": a.subject, "body": a.body,
                "entry_id": a.governed_entry_id, "content_sha256": a.content_sha256,
                "decision": "ALLOW", "kind": "draft",
            }
            _d, reasons = verify_spool_record(record, self.storage)
        draft = RelayDraft(to=a.to, cc=a.cc, subject=a.subject, body=a.body, content_sha256=a.content_sha256)
        if not reasons:
            reasons = check_allowlist(draft, self.allowlist)
        if reasons:
            return self._refuse(out, reasons, a)

        hist = self._history(a)
        if hist["unknown"]:
            out.update(status=OUTCOME_UNKNOWN, action="check_drafts_manually")
            return self._refuse_keep(out, [R_PREFIX + "unfinished_upload_in_audit"], a)
        if hist["uploaded"]:
            out.update(ok=True, decision="ALLOW", status=ALREADY_UPLOADED, created=False,
                       reasons=[R_PREFIX + "uploaded_per_audit"])
            return None
        if hist["rejected"]:
            return self._refuse(out, [P_PREFIX + "provider_rejected_previously"], a)
        if hist["retry"] >= self.max_attempts:
            return self._refuse(out, [P_PREFIX + "retry_budget_used"], a)

        attempt = hist["retry"] + 1
        attempt_id = str(uuid.uuid4())
        common: Dict[str, Any] = dict(approval=a, attempt=attempt, attempt_id=attempt_id)
        try:
            pre_id = self._audit(status=UPLOAD_STARTED, reasons=[], phase="pre", **common)
            pending = (pre_id, self._entry_hash(pre_id))
        except Exception as exc:
            out.update(status=AUDIT_FAILED, reasons=[R_PREFIX + "audit_write_failed"],
                       audit_error=error_digest(exc), audit_entry_id=None)
            return None  # no pre-row, no API call
        out["pending_entry_id"] = pre_id

        try:
            ref = self._client.upload_draft(draft)
            if not isinstance(ref, str) or not ref:
                raise ProviderError(KIND_BAD_RESPONSE)
        except Exception as exc:
            if isinstance(exc, ProviderError):
                kind, err = exc.kind, exc.digest
            else:  # unknown client failure: the request may have gone out
                kind, err = KIND_TIMEOUT, error_digest(exc)
            status = RETRY_POLICY.get(kind, OUTCOME_UNKNOWN)
            reasons = [f"{R_PREFIX}provider_{kind}"]
            out.update(ok=False, decision="BLOCK", status=status, reasons=reasons, error=err)
            if status == OUTCOME_UNKNOWN:
                out["action"] = "check_drafts_manually"
            self._post(out, status=status, reasons=reasons, error=err, pending=pending, **common)
            return None

        out.update(ok=True, decision="ALLOW", status=UPLOADED, created=True, draft_id=ref, reasons=[])
        self._post(out, status=UPLOADED, reasons=[], provider_ref=ref, pending=pending, **common)
        return None

    def _refuse_keep(self, out: Dict[str, Any], reasons: List[str], a: DraftApproval) -> None:
        """Refuse, but keep the more specific status already set on ``out``."""
        status = out["status"]
        self._refuse(out, reasons, a)
        out["status"] = status

    def _post(self, out: Dict[str, Any], **kw: Any) -> None:
        try:
            out["audit_entry_id"] = self._audit(phase="post", **kw)
        except Exception as exc:
            # The pre-row stays unmatched, so the checker flags it. Never
            # report success without the completion row.
            out.update(ok=False, decision="BLOCK", status=AUDIT_FAILED, audit_entry_id=None,
                       audit_error=error_digest(exc), action="check_drafts_manually")
            out["reasons"] = list(out.get("reasons") or []) + [R_PREFIX + "audit_write_failed"]


def partner_drafts_backend(
    sink: GmailDraftSink, *, ttl_s: float = DEFAULT_APPROVAL_TTL_S
) -> Callable[[DraftPayload], Dict[str, Any]]:
    """``SealedMailAdapter`` backend: seal the adapter's ALLOW payload, then
    deliver it to the partner's Gmail Drafts. Returns the sink result (or the
    seal refusal) as the adapter's ``backend_result``; never raises."""

    def _backend(payload: DraftPayload) -> Dict[str, Any]:
        approval, reasons = seal_approval(
            payload, storage=sink.storage, partner_id=sink.partner_id, ttl_s=ttl_s, clock=sink.clock
        )
        if approval is None:
            return {"ok": False, "decision": "BLOCK", "status": REFUSED, "reasons": reasons}
        return sink.deliver(approval)

    return _backend


__all__ = [
    "APPROVAL_RESULT",
    "DEFAULT_APPROVAL_TTL_S",
    "DraftApproval",
    "GmailDraftSink",
    "MAX_APPROVAL_TTL_S",
    "SINK_SCOPE",
    "drafts_create_only",
    "partner_drafts_backend",
    "seal_approval",
]

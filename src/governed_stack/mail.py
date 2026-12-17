"""
GovernedMail — thin outbound-email gate in front of GovernedStack.govern().

Routing (To/Cc/From) stays out of band so PolicyEngine never sees recipient
addresses in the scanned intent. Only subject + body are governed.
Does not send mail; it only decides ALLOW vs BLOCK/REVIEW.

Bio check (tighten-only): before ``govern()``, subject + body + attachment
text go through the shared ``mail_bio.mail_bio_check`` (the same check
``SealedMailAdapter`` and the sidecar mail path use, scoring with the bio
channel's judge). A bio BLOCK is returned without calling ``govern()``. A bio
REVIEW (clinical-only, scanner exception, unreadable attachment, timeout) calls
``govern()`` once, without a voucher, only as a floor: a govern BLOCK makes it
BLOCK; an ALLOW never releases it. Denials are written to the signed audit
chain with ``enqueue_review=False``. Recipient addresses are never scanned;
only ``Name <addr>`` display names (free text) are.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import re
from email.utils import getaddresses
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Union

from .bio_semantic_judge import DEFAULT_JUDGE, BioSemanticJudge
from .contracts import validate_mail_scan
from .decision_norm import canonical_decision, denial, is_review
from .mail_bio import (
    SCANNED_DIGEST_KEY,
    Attachment,
    assert_scanned_content,
    fail_closed_review,
    mail_bio_check_async,
    record_mail_bio_denial,
    scan_snapshot,
)
from .stack import GovernedStack, ensure_import_paths

ensure_import_paths()

try:
    from certified_governance_unified import CryptoEngine
except Exception:  # pragma: no cover
    try:
        from certified_governance import CryptoEngine
    except Exception:  # pragma: no cover
        CryptoEngine = None  # type: ignore

_REPO_ROOT = Path(__file__).resolve().parents[2]
_DEFAULT_MAIL_DIR = _REPO_ROOT / "artifacts" / "mail"
_DEFAULT_DB = _DEFAULT_MAIL_DIR / "audit.db"
_DEFAULT_KEY = _DEFAULT_MAIL_DIR / "signing_key.pem"

Recipients = Union[str, List[str]]
Attachments = Optional[Union[Attachment, Iterable[Attachment]]]

MAIL_BIO_REASON_PREFIX = "mail"
REASON_BIO_AUDIT_FAILED = "mail:bio_audit_write_failed"
REASON_GOVERN_FLOOR_BLOCK = "mail:govern_floor_block"


RECEIPT_ACTION = "mail_sent_receipt"
RECEIPT_RESULT = "governed_mail:sent"


class ReceiptRefused(PermissionError):
    """A send receipt could not be recorded: no valid, unused ALLOW behind it."""


OWN_ADDRESS_PLACEHOLDER = "[own mailbox]"
_ADDR_SHAPE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$")


def _own_address_pattern(addresses: Iterable[str]) -> Optional["re.Pattern[str]"]:
    """Whole-address, case-insensitive matcher for the operator's addresses.

    Not preceded by an address character (so ``x.me@gmail.com`` and
    ``evil+me@gmail.com`` do not match ``me@gmail.com``) and not followed by
    one (so ``me@gmail.com.evil.example`` does not match); a sentence-ending
    full stop after the address is allowed.
    """
    if isinstance(addresses, (str, bytes)):
        raise TypeError("own_addresses must be a collection of addresses, not one string")
    clean = []
    for a in addresses:
        if not isinstance(a, str) or not _ADDR_SHAPE.match(a.strip()):
            raise ValueError(f"not a plain email address: {a!r}")
        clean.append(re.escape(a.strip()))
    if not clean:
        return None
    alt = "|".join(sorted(clean, key=len, reverse=True))
    return re.compile(rf"(?<![A-Za-z0-9._%+@-])(?:{alt})(?![A-Za-z0-9_@-]|\.[A-Za-z0-9-])", re.IGNORECASE)


class SendBlocked(PermissionError):
    """Raised when outbound mail is not ALLOW (BLOCK or REVIEW)."""

    def __init__(self, result: dict):
        self.result = result
        decision = result.get("decision", "BLOCK")
        reasons = result.get("reasons") or []
        super().__init__(
            f"outbound mail {decision}: reasons={reasons!r}"
        )


def intent_for_scan(subject: str, body: str) -> Dict[str, Any]:
    """Exact intent passed to govern(); recipients intentionally absent.

    Builds/validates MailScanIntent then dumps — no to/cc/from in output.
    """
    return validate_mail_scan(subject=subject, body=body).dump_for_govern()


def _normalize_attachments(attachments: Attachments) -> Optional[List[Any]]:
    """One concrete list (so a generator is read once). Something that is not
    an iterable of attachments is kept as a single item, which the bio check
    then reports as not scannable (REVIEW)."""
    if attachments is None:
        return None
    if isinstance(attachments, (str, bytes, bytearray, memoryview, dict)):
        return [attachments]
    try:
        return list(attachments)  # type: ignore[arg-type]
    except TypeError:
        return [attachments]


def recipient_display_names(entries: Iterable[str]) -> List[str]:
    """Free-text display names from ``Name <addr>`` entries; never the address.

    Addresses (``addr`` part, or a bare address) are routing for the separate
    recipient policy and are never returned, so they can never reach the bio
    scan. Only a non-empty display name is free text and is scanned.
    """
    names: List[str] = []
    for entry in entries:
        if not isinstance(entry, str):
            continue
        for name, _addr in getaddresses([entry]):
            name = (name or "").strip()
            if name:
                names.append(name)
    return names


def _normalize_recipients(to: Recipients) -> List[str]:
    if isinstance(to, str):
        return [to]
    return list(to)


class GovernedMail:
    """Adapter: keep To/Cc out of PolicyEngine's scanned intent."""

    def __init__(
        self,
        stack: Optional[GovernedStack] = None,
        *,
        bio_judge: Optional[BioSemanticJudge] = None,
        bio_timeout_s: Optional[float] = None,
        own_addresses: Iterable[str] = (),
    ) -> None:
        """``own_addresses``: the operator's own mailbox addresses, which may
        appear in a subject or body without tripping the policy's email-address
        rule (opt-in; empty by default, so nothing changes unless set). Only an
        exact, whole address on this list is exempt; every other address, and
        any look-alike, is still seen by the policy."""
        if stack is not None:
            self.stack = stack
        else:
            self.stack = self._build_default_stack()
        if bio_judge is None:
            bio_judge = DEFAULT_JUDGE  # same default as GovernedBio / sidecar
        if not isinstance(bio_judge, BioSemanticJudge):
            raise TypeError("bio_judge must be a BioSemanticJudge")
        if bio_timeout_s is not None and not (float(bio_timeout_s) > 0):
            raise ValueError("bio_timeout_s must be positive")
        self.bio_judge = bio_judge
        self.bio_timeout_s = bio_timeout_s
        self._token_cache: Dict[tuple, str] = {}
        self._own_re = _own_address_pattern(own_addresses)

    def _mask_own(self, text: str) -> str:
        if self._own_re is None or not isinstance(text, str):
            return text
        return self._own_re.sub(OWN_ADDRESS_PLACEHOLDER, text)

    @staticmethod
    def _build_default_stack() -> GovernedStack:
        mail_dir = _DEFAULT_MAIL_DIR
        mail_dir.mkdir(parents=True, exist_ok=True)
        db_path = str(_DEFAULT_DB)
        key_path = str(_DEFAULT_KEY)
        crypto = None
        if CryptoEngine is not None:
            # Persist RSA-3072 once; subsequent boots load the PEM.
            crypto = CryptoEngine(private_key_path=key_path)
        return GovernedStack(
            config={
                "db_path": db_path,
                "signing_key_path": key_path,
                "log_level": 40,
            },
            crypto=crypto,
        )

    def issue_token(self, user: str, role: str = "user") -> str:
        """Passthrough with per-(user, role) cache on this instance."""
        key = (user, role)
        tok = self._token_cache.get(key)
        if tok is None:
            tok = self.stack.issue_token(user, role)
            self._token_cache[key] = tok
        return tok

    async def check(
        self,
        *,
        to: Recipients,
        subject: str,
        body: str,
        cc: Optional[Recipients] = None,
        user: str = "damien",
        role: str = "user",
        attachments: Attachments = None,
    ) -> dict:
        recipients = _normalize_recipients(to)
        # cc is routing metadata: never enters the scanned intent, but is
        # echoed on the envelope so side_effects bind exact approved send.
        cc_list = _normalize_recipients(cc) if cc is not None else []
        # Only the policy's view is masked; the bio and secret scans, the
        # content digest and the audit see the mail as written.
        intent = intent_for_scan(self._mask_own(subject), self._mask_own(body))
        att_list = _normalize_attachments(attachments)
        # Read the attachments ONCE, here, before the scan thread runs. The scan
        # text and the ALLOW envelope's ``scanned_content_sha256`` both come
        # from that one read, so mutating an attachment (dict, bytearray) while
        # the scan is in flight cannot make the scanned text differ from the
        # digested text. An unreadable attachment is left to the scan itself,
        # which turns it into REVIEW (fail closed); there is then no digest.
        scan_atts: Any
        digest: Optional[str]
        try:
            scan_atts, digest = scan_snapshot(subject, body, att_list)
        except Exception:
            scan_atts, digest = att_list, None
        # Bio check first (shared with sealed mail / sidecar / GovernedBio).
        # Recipient addresses are never passed in; only display names (free
        # text) are. BLOCK is terminal: govern() is not called.
        sealed = await mail_bio_check_async(
            subject,
            body,
            attachments=scan_atts,
            judge=self.bio_judge,
            reason_prefix=MAIL_BIO_REASON_PREFIX,
            timeout_s=self.bio_timeout_s,
            display_names=recipient_display_names(recipients + cc_list),
        )
        if sealed is None and digest is None:
            # No digest means the content could not be read as one snapshot, so
            # nothing can be bound to the send. Never ALLOW on that.
            sealed = fail_closed_review(
                MAIL_BIO_REASON_PREFIX, self.bio_judge, "attachment_not_scannable"
            )
        if sealed is not None and is_review(sealed.get("decision")):
            # Strictest wins across gates too: a bio REVIEW must not soften a
            # govern() BLOCK. govern() runs only to floor the decision; its
            # ALLOW never releases the mail (the bio REVIEW stands).
            try:
                floor = await self.stack.govern(intent, self.issue_token(user, role))
                floor_decision = canonical_decision(floor.get("decision"))
                floor_reasons = [str(r) for r in (floor.get("reasons") or [])]
            except Exception:
                floor_decision, floor_reasons = "BLOCK", []
            if floor_decision not in ("ALLOW", "REVIEW"):  # decision-normalised: floor_decision was run through canonical_decision() just above
                sealed = dict(sealed)
                sealed["decision"] = "BLOCK"
                sealed["reasons"] = (
                    list(sealed.get("reasons") or [])
                    + [REASON_GOVERN_FLOOR_BLOCK] + floor_reasons
                )
        if sealed is not None:
            return self._bio_denied(
                sealed,
                to=recipients,
                cc=cc_list,
                subject=subject,
                body=body,
                attachment_count=len(att_list or []),
            )
        token = self.issue_token(user, role)
        env = await self.stack.govern(intent, token)
        decision = env.get("decision", "BLOCK")
        ok = decision == "ALLOW"
        return {
            "ok": ok,
            "decision": decision,
            "reasons": env.get("reasons"),
            "entry_id": env.get("entry_id"),
            "hais": env.get("hais"),
            "haven2": env.get("haven2"),
            "to": recipients,
            "subject": subject,
            "body": body,
            "cc": cc_list,
            "attachments": list(att_list or []),
            # Binds the scan to the send: only present on an ALLOW built from
            # one read of the content that was scanned (see mail_bio).
            SCANNED_DIGEST_KEY: digest if ok else None,
            "blocked_send": not ok,
        }

    def _bio_denied(
        self,
        sealed: Dict[str, Any],
        *,
        to: List[str],
        cc: List[str],
        subject: str,
        body: str,
        attachment_count: int,
    ) -> dict:
        decision = denial(sealed.get("decision"))
        reasons = list(sealed.get("reasons") or [])
        entry_id: Optional[str] = None
        try:
            entry_id = record_mail_bio_denial(
                getattr(self.stack, "engine", None),
                source="governed_mail",
                decision=decision,
                reasons=reasons,
                subject=subject,
                body=body,
                attachment_count=attachment_count,
                recipient_count=len(to) + len(cc),
                error_code=sealed.get("error_code"),
                bio_semantic=sealed.get("bio_semantic"),
            )
        except Exception:
            # The denial stands; record that the audit write failed.
            reasons.append(REASON_BIO_AUDIT_FAILED)
        return {
            "ok": False,
            "decision": decision,
            "reasons": reasons,
            "entry_id": entry_id,
            "hais": None,
            "haven2": None,
            "to": to,
            "subject": subject,
            "body": body,
            "cc": cc,
            "blocked_send": True,
            "stage": "bio_seal",
            "error_code": sealed.get("error_code"),
            "bio_semantic": sealed.get("bio_semantic"),
            # What the sender can do, when there is something (e.g. an
            # attachment over the scan limit: share it as a link). Advice only.
            "remedy": sealed.get("remedy"),
        }

    async def require_allow(
        self,
        *,
        to: Recipients,
        subject: str,
        body: str,
        cc: Optional[Recipients] = None,
        user: str = "damien",
        role: str = "user",
        attachments: Attachments = None,
    ) -> dict:
        """
        Like check(), but raises SendBlocked (PermissionError) unless ALLOW.
        Callers cannot ignore ``ok`` — non-ALLOW cannot proceed to send.
        """
        result = await self.check(
            to=to,
            subject=subject,
            body=body,
            cc=cc,
            user=user,
            role=role,
            attachments=attachments,
        )
        if not result.get("ok"):
            raise SendBlocked(result)
        return result

    def check_sync(
        self,
        *,
        to: Recipients,
        subject: str,
        body: str,
        cc: Optional[Recipients] = None,
        user: str = "damien",
        role: str = "user",
        attachments: Attachments = None,
    ) -> dict:
        """Sync wrapper around ``check`` (asyncio.run / running-loop safe)."""

        async def _run() -> dict:
            return await self.check(
                to=to,
                subject=subject,
                body=body,
                cc=cc,
                user=user,
                role=role,
                attachments=attachments,
            )

        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(_run())
        # Already inside an event loop — run on a fresh loop in a worker thread.
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            return pool.submit(asyncio.run, _run()).result()

    def require_allow_sync(
        self,
        *,
        to: Recipients,
        subject: str,
        body: str,
        cc: Optional[Recipients] = None,
        user: str = "damien",
        role: str = "user",
        attachments: Attachments = None,
    ) -> dict:
        """Sync wrapper around ``require_allow``."""

        async def _run() -> dict:
            return await self.require_allow(
                to=to,
                subject=subject,
                body=body,
                cc=cc,
                user=user,
                role=role,
                attachments=attachments,
            )

        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(_run())
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            return pool.submit(asyncio.run, _run()).result()

    def record_sent(
        self,
        result: Dict[str, Any],
        *,
        provider: str,
        message_id: str,
        thread_id: Optional[str] = None,
    ) -> str:
        """Link a send that happened to the ALLOW that permitted it; return the row id.

        Call after the provider accepted the message, with the exact ``result``
        the send was built from and the provider's message id. Writes one
        signed audit row (action ``mail_sent_receipt``) carrying the approval's
        entry id, the scanned-content digest, the provider message id and the
        recipient count; never subject, body or addresses.

        Refuses (``ReceiptRefused``) unless: ``result`` is an ALLOW with an
        entry id; its content still matches what was scanned
        (``assert_scanned_content``); that entry is in the audit log as an
        ALLOW; and no receipt already names it (one send per approval).
        ``message_id`` and ``provider`` must be non-empty strings.

        An identical message checked again inside the engine's decision-cache
        window gets the same ALLOW row back, so it cannot get a second
        receipt: one approval covers one send. Known limit: the duplicate
        check and the write are not one transaction, so two concurrent
        receipts for one approval can both land; the auditor sees both.
        """
        if not isinstance(result, dict) or result.get("decision") != "ALLOW" or not result.get("ok"):
            raise ReceiptRefused("receipt needs an ALLOW result")
        approval = result.get("entry_id")
        if not isinstance(approval, str) or not approval:
            raise ReceiptRefused("ALLOW result has no audit entry id")
        for name, value in (("provider", provider), ("message_id", message_id)):
            if not isinstance(value, str) or not value.strip():
                raise ReceiptRefused(f"{name} must be a non-empty string")
        if thread_id is not None and not isinstance(thread_id, str):
            raise ReceiptRefused("thread_id must be a string")
        try:
            assert_scanned_content(result)
        except Exception as exc:
            raise ReceiptRefused("sent content differs from the scanned content") from exc
        storage = getattr(getattr(self.stack, "engine", None), "storage", None)
        conn = getattr(storage, "conn", None)
        log = getattr(storage, "log_decision", None)
        if conn is None or not callable(log):
            raise ReceiptRefused("audit storage unavailable")
        row = conn.execute("SELECT decision FROM audit_log WHERE id = ?", (approval,)).fetchone()
        if row is None or row[0] != "ALLOW":
            raise ReceiptRefused("approval entry is not an ALLOW in the audit log")
        dup = conn.execute(
            "SELECT 1 FROM audit_log WHERE result = ? "
            "AND json_extract(metadata, '$.approval_entry_id') = ? LIMIT 1",
            (RECEIPT_RESULT, approval),
        ).fetchone()
        if dup is not None:
            raise ReceiptRefused("approval already has a send receipt")
        recipients = len(result.get("to") or []) + len(result.get("cc") or [])
        meta: Dict[str, Any] = {
            "channel": "mail",
            "approval_entry_id": approval,
            "provider": provider,
            "message_id": message_id,
            "thread_id": thread_id,
            SCANNED_DIGEST_KEY: result.get(SCANNED_DIGEST_KEY),
            "recipient_count": recipients,
        }
        new_id = log(
            intent={"action": RECEIPT_ACTION, "channel": "mail",
                    "approval_entry_id": approval, "message_id": message_id},
            decision="ALLOW",
            result=RECEIPT_RESULT,
            verification_score=1.0,
            risk_signal=0.0,
            anomaly_signal=0.0,
            policy_reasons=["mail:sent_receipt"],
            metadata=meta,
            enqueue_review=False,
        )
        return str(new_id)


__all__ = ["GovernedMail", "ReceiptRefused", "SendBlocked", "intent_for_scan"]

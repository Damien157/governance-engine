"""
GovernedMail — thin outbound-email gate in front of GovernedStack.govern().

Routing (To/Cc/From) stays out of band so PolicyEngine never sees recipient
addresses in the scanned intent. govern() sees subject + body only; the bio
gate below additionally scans attachment text (never recipients).
Does not send mail; it only decides ALLOW vs BLOCK/REVIEW.

Bio gate (tighten-only): before govern(), the mail text runs through the ONE
shared bio check, ``bio_semantic_judge.judge_bio_request`` (structural
``classify_bio`` + semantic overlay) -- the same function ``GovernedBio`` /
``channel=bio`` and the sealed path call (via ``sealed_mail.bio_seal``).
Scanned: subject + body and each attachment's text. Recipients (To/Cc/From)
are never scanned: they are routing metadata for the separate recipient
policy. cc entries are opaque routing strings (a ``Name <addr>`` display
name is not split out), so cc is left out of the scan entirely. Nothing new enters govern()'s scanned intent.
  * content hit (judge BLOCK, or REVIEW on a content signal) -> BLOCK
  * scanner failure (judge error / judge_failed:*, exception, or wall-clock
    timeout) -> REVIEW (fail closed; never ALLOW)
Either way govern() is not consulted, a signed audit row is written first
(SHA-256 digests only) with enqueue_review=False, so no human approval or
voucher can turn it into an ALLOW.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Union

from .contracts import validate_mail_scan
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

STAGE_MAIL_BIO_GATE = "mail_bio_gate"
REASON_MAIL_BIO_GATE = "governed_mail:bio_gate"
REASON_MAIL_BIO_GATE_ERROR = "governed_mail:bio_gate_error"
REASON_MAIL_BIO_AUDIT_FAILED = "governed_mail:audit_write_failed"
REASON_MAIL_BIO_TIMEOUT = "governed_mail:bio_gate_timeout"
DEFAULT_BIO_TIMEOUT_S = 10.0
_SEVERITY = {"REVIEW": 1, "BLOCK": 2}


def _normalize_attachments(attachments: Optional[Sequence[str]]) -> List[str]:
    """Attachment *text* (already extracted by the caller) to scan."""
    if attachments is None:
        return []
    items = [attachments] if isinstance(attachments, str) else list(attachments)
    for a in items:
        if not isinstance(a, str):
            raise TypeError("attachments must be text (str) extracted by the caller")
    return items


def _is_scanner_failure(sealed: Dict[str, Any]) -> bool:
    """True when a non-ALLOW seal came from the scanner failing, not content."""
    if sealed.get("decision") != "REVIEW":
        return False
    return any(
        str(r) == "sealed_mail:bio_seal_error"
        or str(r).startswith("bio_semantic:judge_failed:")
        for r in (sealed.get("reasons") or [])
    )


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
        bio_judge: Optional[Any] = None,
        bio_timeout_s: float = DEFAULT_BIO_TIMEOUT_S,
    ) -> None:
        # Lazy import: sealed_mail imports this module.
        from .bio_semantic_judge import DEFAULT_JUDGE, BioSemanticJudge

        if bio_judge is None:
            bio_judge = DEFAULT_JUDGE  # same default as GovernedBio / sealed path
        if not isinstance(bio_judge, BioSemanticJudge):
            raise TypeError("bio_judge must be a BioSemanticJudge")
        self._bio_judge = bio_judge
        if not bio_timeout_s > 0:
            raise ValueError("bio_timeout_s must be positive")
        self._bio_timeout_s = float(bio_timeout_s)
        if stack is not None:
            self.stack = stack
        else:
            self.stack = self._build_default_stack()
        self._token_cache: Dict[tuple, str] = {}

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
        attachments: Optional[Sequence[str]] = None,
        user: str = "damien",
        role: str = "user",
    ) -> dict:
        recipients = _normalize_recipients(to)
        # cc is routing metadata: never enters the scanned intent, but is
        # echoed on the envelope so side_effects bind exact approved send.
        cc_list = _normalize_recipients(cc) if cc is not None else []
        attachment_texts = _normalize_attachments(attachments)
        intent = intent_for_scan(subject, body)
        # Bio gate before govern(): tighten-only (hit -> BLOCK, failure -> REVIEW).
        bio_denial = await self._bio_gate(
            subject, body, attachment_texts, recipients + cc_list
        )
        if bio_denial is not None:
            return {
                "ok": False,
                "decision": bio_denial["decision"],
                "reasons": bio_denial["reasons"],
                "error_code": bio_denial["error_code"],
                "stage": STAGE_MAIL_BIO_GATE,
                "entry_id": bio_denial["entry_id"],
                "hais": None,
                "haven2": None,
                "to": recipients,
                "subject": subject,
                "body": body,
                "cc": cc_list,
                "attachments": attachment_texts,
                "blocked_send": True,
            }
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
            "attachments": attachment_texts,
            "blocked_send": not ok,
        }

    async def _bio_gate(
        self,
        subject: str,
        body: str,
        attachments: List[str],
        recipients: List[str],
    ) -> Optional[Dict[str, Any]]:
        """None if mail may go on to govern(); else a BLOCK/REVIEW denial (audited).

        Every segment goes through ``sealed_mail.bio_seal`` -> the shared
        ``judge_bio_request``: (subject, body) together, then each attachment
        text. The tightest result wins. Recipients (To/Cc) are never scanned;
        they are only digested into the audit row.
        """
        from .sealed_mail import bio_seal, record_denial

        segments = [(subject, body)]
        segments.extend(("", text) for text in attachments)

        def _scan_all() -> Optional[Dict[str, Any]]:
            worst: Optional[Dict[str, Any]] = None
            for subj, text in segments:
                hit = bio_seal(subj, text, judge=self._bio_judge)
                if hit is None:
                    continue
                hit = dict(hit)
                hit["decision"] = "REVIEW" if _is_scanner_failure(hit) else "BLOCK"
                if worst is None or _SEVERITY[hit["decision"]] > _SEVERITY[worst["decision"]]:
                    worst = hit
            return worst

        scorer = getattr(self._bio_judge, "scorer_id", None)
        try:
            sealed = await asyncio.wait_for(
                asyncio.to_thread(_scan_all), timeout=self._bio_timeout_s
            )
        except asyncio.TimeoutError:  # fail closed to REVIEW, never ALLOW
            sealed = {"decision": "REVIEW", "reasons": [REASON_MAIL_BIO_TIMEOUT],
                      "error_code": "GOV_BIO_SEMANTIC_REVIEW", "seal": "semantic_judge",
                      "scorer": scorer, "bio_semantic": None}
        except Exception:  # fail closed to REVIEW; message not propagated
            sealed = {"decision": "REVIEW", "reasons": [REASON_MAIL_BIO_GATE_ERROR],
                      "error_code": "GOV_BIO_SEMANTIC_REVIEW", "seal": "semantic_judge",
                      "scorer": scorer, "bio_semantic": None}
        if sealed is None:
            return None
        decision = "REVIEW" if sealed.get("decision") == "REVIEW" else "BLOCK"
        reasons = [REASON_MAIL_BIO_GATE] + [
            str(r) for r in (sealed.get("reasons") or []) if r != REASON_MAIL_BIO_GATE
        ]
        error_code = sealed.get("error_code") or (
            "GOV_POLICY_BLOCK" if decision == "BLOCK" else "GOV_BIO_SEMANTIC_REVIEW"
        )
        entry_id: Optional[str]
        try:
            # enqueue_review=False inside record_denial: never approvable.
            entry_id = record_denial(
                getattr(self.stack, "engine", None),
                stage=STAGE_MAIL_BIO_GATE,
                decision=decision,
                reasons=reasons,
                subject=subject,
                body=body,
                recipients=recipients,
                error_code=error_code,
                extra={
                    "path": "governed_mail",
                    "seal": sealed.get("seal"),
                    "scorer": sealed.get("scorer"),
                    "attachment_count": len(attachments),
                    "bio_semantic": sealed.get("bio_semantic"),
                },
            )
        except Exception:  # denial stands even if the audit write fails
            reasons.append(REASON_MAIL_BIO_AUDIT_FAILED)
            entry_id = None
        return {
            "decision": decision,
            "reasons": reasons,
            "error_code": error_code,
            "entry_id": entry_id,
        }

    async def require_allow(
        self,
        *,
        to: Recipients,
        subject: str,
        body: str,
        cc: Optional[Recipients] = None,
        attachments: Optional[Sequence[str]] = None,
        user: str = "damien",
        role: str = "user",
    ) -> dict:
        """
        Like check(), but raises SendBlocked (PermissionError) unless ALLOW.
        Callers cannot ignore ``ok`` — non-ALLOW cannot proceed to send.
        """
        result = await self.check(
            to=to, subject=subject, body=body, cc=cc,
            attachments=attachments, user=user, role=role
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
        attachments: Optional[Sequence[str]] = None,
        user: str = "damien",
        role: str = "user",
    ) -> dict:
        """Sync wrapper around ``check`` (asyncio.run / running-loop safe)."""

        async def _run() -> dict:
            return await self.check(
                to=to, subject=subject, body=body, cc=cc,
                attachments=attachments, user=user, role=role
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
        attachments: Optional[Sequence[str]] = None,
        user: str = "damien",
        role: str = "user",
    ) -> dict:
        """Sync wrapper around ``require_allow``."""

        async def _run() -> dict:
            return await self.require_allow(
                to=to, subject=subject, body=body, cc=cc,
                attachments=attachments, user=user, role=role
            )

        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(_run())
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            return pool.submit(asyncio.run, _run()).result()


__all__ = ["GovernedMail", "SendBlocked", "intent_for_scan"]

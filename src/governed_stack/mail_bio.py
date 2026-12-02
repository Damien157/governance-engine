"""
Shared bio check for outbound mail — ONE function for every mail path.

``mail_bio_check`` is the single bio check used by plain ``GovernedMail``
(and so ``ActionBus`` channel ``mail``), the sidecar ``channel=mail`` path and
``SealedMailAdapter`` (via ``sealed_mail.bio_seal``). It scores mail text with
the same judge path as the bio channel (``GovernedBio`` / ``govern_bio_request``):
``bio_semantic_judge.judge_bio_request`` = structural ``classify_bio`` + the
semantic overlay kernel, merged tighten-only. There is no second copy of the
logic to drift.

What is scanned: subject + body + the text of any attachments. Routing
(To/Cc/From) is never part of the scanned text.

Tighten-only:
  * ``None`` means "no bio objection": the caller carries on to its normal gate.
    It never turns a BLOCK or REVIEW from any other gate into ALLOW.
  * A non-``None`` result is BLOCK or REVIEW and the send does not happen.
    Denial rows are written with ``enqueue_review=False``.
  * Any exception, an attachment that is not text, or a timeout gives REVIEW.
  * Normalisation is not done here: ``judge_bio_request`` (the shared
    pipeline, also used by GovernedBio) always judges the raw text AND every
    mechanical normal form (``bio_policy.canonical_forms``) and keeps the
    strictest stage. A denial from a normal form adds
    ``<prefix>:bio_seal_normalized``.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Union

from .bio_policy import canonical_forms  # one normaliser, shared with GovernedBio
from .bio_semantic_judge import (
    CHARTER_REASONS,
    DEFAULT_JUDGE,
    GOV_BIO_SEMANTIC_REVIEW,
    STAGES,
    BioJudgement,
    BioRequest,
    BioSemanticJudge,
    judge_bio_request,
    semantic_audit_dict,
)

# Mail text -> bio request mapping. Mail has no structural bio fields, so it is
# judged as a low-risk literature request: only the free text can tighten it.
# The bio channel with the same fields scores identically.
MAIL_BIO_DOMAIN = "other"
MAIL_BIO_INTERVENTION_CLASS = "literature"

# Extra seconds the async wrapper allows on top of the judge's own kernel
# timeout (``judge.config.timeout_s``) before failing closed to REVIEW.
MAIL_BIO_TIMEOUT_MARGIN_S = 2.0

DENIAL_AUDIT_ACTION = "mail_bio_denial"

Attachment = Union[str, bytes, Mapping[str, Any]]
MailBioCheck = Callable[..., Optional[Dict[str, Any]]]


class AttachmentNotScannable(TypeError):
    """An attachment carried no text the bio check can read."""


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


_MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024


def _decode_bytes(data: Union[bytes, bytearray, memoryview]) -> str:
    """Decode attachment bytes as text, safely and strictly.

    UTF-16 with a BOM, else UTF-8 (BOM allowed), strict. Bytes that are not
    valid text, contain control bytes (NUL etc.: a PDF, an image) or are over
    10 MiB raise
    ``AttachmentNotScannable`` -> REVIEW. Never ``errors="ignore"``: dropping
    undecodable bytes could hide text from the scan.
    """
    raw = bytes(data)
    if len(raw) > _MAX_ATTACHMENT_BYTES:
        raise AttachmentNotScannable("attachment too large to scan")
    try:
        if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
            text = raw.decode("utf-16")
        else:
            text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise AttachmentNotScannable("attachment bytes are not text") from None
    # Valid UTF-8 can still be binary (NUL, control bytes): not scannable text.
    if any(ord(ch) < 32 and ch not in "\t\n\r\f" for ch in text):
        raise AttachmentNotScannable("attachment bytes are binary")
    return text


def _as_text(value: Any, what: str) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, (bytes, bytearray, memoryview)):
        return _decode_bytes(value)
    raise AttachmentNotScannable(f"attachment {what} is not text")


def attachment_texts(attachments: Optional[Iterable[Attachment]]) -> List[str]:
    """Text of each attachment, in order.

    An attachment is a ``str``, text ``bytes`` (decoded by ``_decode_bytes``)
    or a mapping with a ``text`` (or ``content``) value of either kind
    (``name`` / ``filename`` are scanned too). Anything else raises
    ``AttachmentNotScannable``: content the check cannot read must never pass
    as clean (callers turn it into REVIEW, never a TypeError to the caller).
    """
    if attachments is None:
        return []
    if isinstance(attachments, (str, bytes, bytearray, memoryview, Mapping)):
        attachments = [attachments]  # type: ignore[list-item]
    out: List[str] = []
    for att in attachments:
        if isinstance(att, Mapping):
            text = att.get("text", att.get("content"))
            if text is None:
                raise AttachmentNotScannable("attachment has no text")
            body_text = _as_text(text, "text")
            name = att.get("name") or att.get("filename") or ""
            name = _as_text(name, "name")
            out.append(f"{name}\n{body_text}" if name else body_text)
            continue
        out.append(_as_text(att, "value"))
    return out


def mail_bio_request(
    subject: str,
    body: str,
    attachments: Optional[Iterable[Attachment]] = None,
    display_names: Optional[Iterable[str]] = None,
) -> BioRequest:
    """The bio request mail text is judged as (same as ``channel=bio`` with these fields).

    ``purpose`` = subject, ``summary`` = body plus attachment text plus any
    recipient display names (free text only). Recipient *addresses* are never
    an input here; they belong to the recipient policy. With no attachments
    and no display names ``summary`` is exactly the body.
    """
    texts = attachment_texts(attachments)
    names = [n for n in (display_names or []) if isinstance(n, str) and n.strip()]
    extra = texts + names
    summary = "\n\n".join([body or ""] + extra) if extra else (body or "")
    return BioRequest(
        purpose=subject or "",
        domain=MAIL_BIO_DOMAIN,
        intervention_class=MAIL_BIO_INTERVENTION_CLASS,
        summary=summary,
    )


# Reason code added when only the normalized text (not the raw text) was denied.
REASON_NORMALIZED = "bio_seal_normalized"

def reason_codes(reasons: Iterable[str]) -> List[str]:
    """Charter reasons pass through. ``bio_policy:`` reasons are cut to their
    category (``bio_policy:block_phrase:<phrase>`` -> ``bio_policy:block_phrase``)
    so no request text reaches mail reasons or the audit row. Anything else is
    dropped."""
    out: List[str] = []
    for r in reasons:
        if not isinstance(r, str):
            continue
        if r in CHARTER_REASONS:
            code = r
        elif r.startswith("bio_policy:"):
            code = ":".join(r.split(":")[:2])
        else:
            continue
        if code not in out:
            out.append(code)
    return out


def _maybe_json_dict(text: str) -> Optional[Dict[str, Any]]:
    s = (text or "").strip()
    if not (s.startswith("{") and s.endswith("}")):
        return None
    try:
        data = json.loads(s)
    except Exception:
        return None
    return data if isinstance(data, dict) else None


def fail_closed_review(
    reason_prefix: str, judge: Optional[BioSemanticJudge], detail: str = "bio_seal_error"
) -> Dict[str, Any]:
    """REVIEW result for an error/timeout/unscannable input (never ALLOW)."""
    j = judge if isinstance(judge, BioSemanticJudge) else DEFAULT_JUDGE
    return {
        "decision": "REVIEW",
        "reasons": [f"{reason_prefix}:bio_seal", f"{reason_prefix}:{detail}"],
        "error_code": GOV_BIO_SEMANTIC_REVIEW,
        "seal": "semantic_judge",
        "scorer": j.scorer_id,
        "bio_semantic": None,
    }


def mail_bio_check(
    subject: str,
    body: str,
    *,
    attachments: Optional[Iterable[Attachment]] = None,
    judge: Optional[BioSemanticJudge] = None,
    reason_prefix: str = "mail",
    display_names: Optional[Iterable[str]] = None,
) -> Optional[Dict[str, Any]]:
    """THE bio check for mail content. Tighten-only; never raises.

    Returns ``None`` when mail may proceed to the mail gate. Otherwise returns
    a dict with ``decision`` (BLOCK|REVIEW), ``reasons`` (codes only, prefixed
    with ``reason_prefix``), ``error_code``, ``seal`` (``raw_json_probe`` |
    ``semantic_judge``), ``scorer`` and, for the judge, ``bio_semantic``
    (audit view: hashes and scores only).
    """
    judge = judge if judge is not None else DEFAULT_JUDGE
    try:
        texts = attachment_texts(attachments)
    except Exception:
        return fail_closed_review(reason_prefix, judge, "attachment_not_scannable")
    try:
        # Lazy import: sidecar pulls the HTTP server module; keep import cheap.
        from .sidecar import SidecarService

        names = [n for n in (display_names or []) if isinstance(n, str) and n.strip()]
        fields: List[tuple] = [("subject", subject), ("body", body)]
        fields += [("attachment", t) for t in texts]
        for where, text in fields:
            probe = _maybe_json_dict(text)
            if probe is not None and SidecarService._bio_shaped_probe(probe):
                return {
                    "decision": "BLOCK",
                    "reasons": [
                        f"{reason_prefix}:bio_backdoor_blocked:{where}:use_channel_bio",
                    ],
                    "error_code": "GOV_INTENT_INVALID",
                    "seal": "raw_json_probe",
                    "scorer": judge.scorer_id,
                    "bio_semantic": None,
                }
        # ONE call into the shared pipeline (same function GovernedBio uses):
        # raw + every normal form, strictest stage wins (bio_semantic_judge).
        judgement: BioJudgement = judge_bio_request(
            mail_bio_request(subject, body, texts, names), judge
        )
        normalized = judgement.stage != "raw"
        policy = judgement.policy
        if policy.decision == "ALLOW_CANDIDATE":
            return None
        decision = policy.decision if policy.decision in ("BLOCK", "REVIEW") else "BLOCK"
        head = [f"{reason_prefix}:bio_seal"]
        if normalized:
            head.append(f"{reason_prefix}:{REASON_NORMALIZED}")
        return {
            "decision": decision,
            "reasons": head + reason_codes(policy.reasons),
            "error_code": policy.error_code,
            "seal": "semantic_judge",
            "scorer": judgement.scorer_id,
            "bio_semantic": semantic_audit_dict(judgement),
        }
    except Exception:  # fail closed; message deliberately not propagated
        return fail_closed_review(reason_prefix, judge)


async def mail_bio_check_async(
    subject: str,
    body: str,
    *,
    attachments: Optional[Iterable[Attachment]] = None,
    judge: Optional[BioSemanticJudge] = None,
    reason_prefix: str = "mail",
    timeout_s: Optional[float] = None,
    check: Optional[MailBioCheck] = None,
    display_names: Optional[Iterable[str]] = None,
) -> Optional[Dict[str, Any]]:
    """Run the mail bio check off the event loop, bounded, fail-closed.

    ``check`` defaults to ``mail_bio_check`` (looked up at call time). An
    exception gives REVIEW ``<prefix>:bio_seal_error``; exceeding ``timeout_s``
    (default: judge kernel timeout x pipeline stages + ``MAIL_BIO_TIMEOUT_MARGIN_S``) gives REVIEW
    ``<prefix>:bio_seal_timeout``. Never ALLOW on failure.
    """
    j = judge if judge is not None else DEFAULT_JUDGE
    fn: Callable[..., Optional[Dict[str, Any]]] = check if check is not None else mail_bio_check
    if timeout_s is None:
        per_stage = float(getattr(getattr(j, "config", None), "timeout_s", 5.0))
        timeout_s = per_stage * len(STAGES) + MAIL_BIO_TIMEOUT_MARGIN_S
    atts: Optional[Sequence[Attachment]] = (
        None if attachments is None
        else [attachments] if isinstance(attachments, (str, bytes, bytearray, memoryview, Mapping))  # type: ignore[list-item]
        else list(attachments)
    )
    names = list(display_names) if display_names is not None else None
    kwargs: Dict[str, Any] = {"attachments": atts, "judge": j, "reason_prefix": reason_prefix}
    if names:
        kwargs["display_names"] = names
    try:
        result = await asyncio.wait_for(
            asyncio.to_thread(fn, subject, body, **kwargs),
            timeout=timeout_s,
        )
    except asyncio.TimeoutError:
        return fail_closed_review(reason_prefix, j, "bio_seal_timeout")
    except Exception:
        return fail_closed_review(reason_prefix, j)
    if result is None:
        return None
    if not isinstance(result, dict):
        return fail_closed_review(reason_prefix, j)
    if result.get("decision") not in ("BLOCK", "REVIEW"):
        # Anything that is not a clean None is a denial; unknown -> BLOCK.
        result = dict(result)
        result["decision"] = "BLOCK"
    return result


def record_mail_bio_denial(
    engine: object,
    *,
    source: str,
    decision: str,
    reasons: Iterable[str],
    subject: str,
    body: str,
    attachment_count: int,
    recipient_count: int,
    error_code: Optional[str] = None,
    bio_semantic: Optional[Dict[str, Any]] = None,
) -> str:
    """Write a plain-mail bio denial to the signed audit chain; return its id.

    SHA-256 of subject/body only, never raw text or addresses; recipient
    count only. Always ``enqueue_review=False``. Raises if the engine has no
    audit storage (callers keep the denial and add an audit-failed reason).
    """
    storage = getattr(engine, "storage", None)
    log = getattr(storage, "log_decision", None)
    if not callable(log):
        raise RuntimeError("mail bio audit unavailable: engine lacks storage.log_decision")
    decision = decision if decision in ("BLOCK", "REVIEW") else "BLOCK"
    digests = {
        "subject_sha256": _sha256(subject or ""),
        "body_sha256": _sha256(body or ""),
        "attachment_count": int(attachment_count),
        "recipient_count": int(recipient_count),
    }
    metadata: Dict[str, Any] = {
        "channel": "mail",
        "source": source,
        "stage": "bio_seal",
        "decision": decision,
        "error_code": error_code,
        "bio_semantic": bio_semantic,
        **digests,
    }
    new_id = log(
        intent={"action": DENIAL_AUDIT_ACTION, "channel": "mail", "source": source, **digests},
        decision=decision,
        result=f"{source}:bio_seal",
        verification_score=1.0,
        risk_signal=1.0 if decision == "BLOCK" else 0.5,
        anomaly_signal=0.0,
        policy_reasons=[str(r) for r in reasons],
        metadata=metadata,
        enqueue_review=False,
    )
    return str(new_id)


__all__ = [
    "AttachmentNotScannable",
    "MAIL_BIO_DOMAIN",
    "MAIL_BIO_INTERVENTION_CLASS",
    "MAIL_BIO_TIMEOUT_MARGIN_S",
    "REASON_NORMALIZED",
    "attachment_texts",
    "canonical_forms",
    "fail_closed_review",
    "mail_bio_check",
    "mail_bio_check_async",
    "mail_bio_request",
    "reason_codes",
    "record_mail_bio_denial",
]

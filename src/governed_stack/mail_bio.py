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
  * Binding to the send: an ALLOW envelope from ``GovernedMail`` carries
    ``scanned_content_sha256`` (``scanned_content_digest`` over the subject,
    body and attachments as scanned, taken from one read of the attachments).
    ``connectors.bus_mail_side_effect`` recomputes it
    (``assert_scanned_content``) and refuses on any mismatch. Integrity, not
    a signature. Draft/relay paths carry no attachments (see sealed_mail).
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union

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
from .connectors import ContentBindingError
from .decision_norm import denial, is_allow_candidate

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


class AttachmentTooLarge(AttachmentNotScannable):
    """An attachment is over the scan limit. Still unscannable (REVIEW); the
    distinct type lets the result say why and what the sender can do."""


# What a sender can do about an attachment over the scan limit. Returned on
# the REVIEW as ``remedy``; the decision itself stays REVIEW (never ALLOW).
REMEDY_SHARE_AS_LINK = "share_as_link"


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
        raise AttachmentTooLarge("attachment too large to scan")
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
        # Same limit as bytes: a huge text attachment is not scanned either.
        if len(value) > _MAX_ATTACHMENT_BYTES or len(
            value.encode("utf-8", "surrogatepass")
        ) > _MAX_ATTACHMENT_BYTES:
            raise AttachmentTooLarge("attachment too large to scan")
        return value
    if isinstance(value, (bytes, bytearray, memoryview)):
        return _decode_bytes(value)
    raise AttachmentNotScannable(f"attachment {what} is not text")


def _attachment_parts(attachments: Optional[Iterable[Attachment]]) -> List[tuple]:
    """``(scanned_text, raw_sha256_or_None)`` for each attachment, in order.

    ``scanned_text`` is exactly what the bio scan reads. ``raw_sha256`` is the
    SHA-256 of the attachment's raw bytes when its content is bytes-like
    (``None`` for text), so two byte strings that decode to the same text but
    are different bytes (BOM, UTF-16 vs UTF-8) still get different digests.
    """
    if attachments is None:
        return []
    if isinstance(attachments, (str, bytes, bytearray, memoryview, Mapping)):
        attachments = [attachments]  # type: ignore[list-item]
    out: List[tuple] = []
    for att in attachments:
        if isinstance(att, Mapping):
            text = att.get("text", att.get("content"))
            if text is None:
                raise AttachmentNotScannable("attachment has no text")
            body_text = _as_text(text, "text")
            name = att.get("name") or att.get("filename") or ""
            name = _as_text(name, "name")
            raw = (
                hashlib.sha256(bytes(text)).hexdigest()
                if isinstance(text, (bytes, bytearray, memoryview))
                else None
            )
            out.append((f"{name}\n{body_text}" if name else body_text, raw))
            continue
        raw = (
            hashlib.sha256(bytes(att)).hexdigest()
            if isinstance(att, (bytes, bytearray, memoryview))
            else None
        )
        out.append((_as_text(att, "value"), raw))
    return out


def attachment_texts(attachments: Optional[Iterable[Attachment]]) -> List[str]:
    """Text of each attachment, in order.

    An attachment is a ``str``, text ``bytes`` (decoded by ``_decode_bytes``)
    or a mapping with a ``text`` (or ``content``) value of either kind
    (``name`` / ``filename`` are scanned too). Anything else raises
    ``AttachmentNotScannable``: content the check cannot read must never pass
    as clean (callers turn it into REVIEW, never a TypeError to the caller).
    """
    return [text for text, _raw in _attachment_parts(attachments)]


# --- Binding the scan to the send -------------------------------------------
#
# The ALLOW envelope carries ``scanned_content_sha256``: a digest over exactly
# the subject, body and attachment text that the bio check scanned. The send
# side (``connectors.bus_mail_side_effect``) recomputes it from what it is about
# to send and refuses on any mismatch. It is an integrity check against a
# swapped or mutated message after the gate (not a signature: anyone who can
# forge the whole envelope can forge the digest too).

SCANNED_DIGEST_KEY = "scanned_content_sha256"
SCANNED_DIGEST_VERSION = 1


def _digest_of_parts(subject: Any, body: Any, parts: List[tuple]) -> str:
    blob = json.dumps(
        {
            "v": SCANNED_DIGEST_VERSION,
            "subject": subject if isinstance(subject, str) else None,
            "body": body if isinstance(body, str) else None,
            "attachments": [{"scan": t, "raw_sha256": r} for t, r in parts],
        },
        sort_keys=True,
        ensure_ascii=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(blob.encode("ascii")).hexdigest()


def scanned_content_digest(
    subject: Any,
    body: Any,
    attachments: Optional[Iterable[Attachment]] = None,
) -> str:
    """SHA-256 over the subject, body and attachments as the bio check reads them.

    Raises ``AttachmentNotScannable`` if an attachment cannot be read: the
    caller must treat that as "cannot bind" and refuse. Canonical JSON, so the
    digest does not depend on how the caller built the dict.
    """
    return _digest_of_parts(subject, body, _attachment_parts(attachments))


def scan_snapshot(
    subject: str,
    body: str,
    attachments: Optional[Iterable[Attachment]] = None,
) -> Tuple[List[str], str]:
    """Read the attachments ONCE; return ``(texts_to_scan, digest)``.

    Both come from the same single read, so the text the bio check scans is
    exactly the text the digest covers, even if the caller mutates an
    attachment (dict, bytearray) while the scan runs. Raises
    ``AttachmentNotScannable`` for an unreadable attachment.
    """
    parts = _attachment_parts(attachments)
    return [t for t, _r in parts], _digest_of_parts(subject, body, parts)


def assert_scanned_content(result: Mapping[str, Any]) -> None:
    """Refuse (``ContentBindingError``) unless ``result`` is the message that was scanned.

    Recomputes ``scanned_content_digest`` from the envelope's own ``subject``,
    ``body`` and ``attachments`` and compares it, in constant time, with the
    ``scanned_content_sha256`` the gate put there. Fails closed on a missing
    or malformed digest, an unreadable attachment, or any difference. Call it
    on the exact object the send is built from.
    """
    claimed = result.get(SCANNED_DIGEST_KEY) if isinstance(result, Mapping) else None
    if not (isinstance(claimed, str) and len(claimed) == 64):
        raise ContentBindingError(
            f"mail envelope has no {SCANNED_DIGEST_KEY}: the message is not bound to a bio scan; "
            "refusing to send"
        )
    try:
        actual = scanned_content_digest(
            result.get("subject"), result.get("body"), result.get("attachments")
        )
    except Exception:
        raise ContentBindingError(
            "mail envelope attachments cannot be re-read; refusing to send"
        ) from None
    if not hmac.compare_digest(actual, claimed):
        raise ContentBindingError(
            "mail content differs from what the bio check scanned "
            "(subject, body or attachments changed after the gate); refusing to send"
        )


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


def too_large_remedy() -> Dict[str, Any]:
    """What the sender is told when an attachment is over the scan limit."""
    return {
        "code": REMEDY_SHARE_AS_LINK,
        "limit_bytes": _MAX_ATTACHMENT_BYTES,
        "message": (
            "An attachment is over the "
            f"{_MAX_ATTACHMENT_BYTES // (1024 * 1024)} MB scan limit, so it was not "
            "checked and the mail was held. Share the file as a link (for "
            "example Google Drive) and send the mail without the attachment."
        ),
    }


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
    except AttachmentTooLarge:
        out = fail_closed_review(reason_prefix, judge, "attachment_too_large")
        out["remedy"] = too_large_remedy()
        return out
    except Exception:
        return fail_closed_review(reason_prefix, judge, "attachment_not_scannable")
    try:
        # Lazy import: sidecar pulls the HTTP server module; keep import cheap.
        from .sidecar import SidecarService

        names = [n for n in (display_names or []) if isinstance(n, str) and n.strip()]
        fields: List[tuple] = [("subject", subject), ("body", body)]
        fields += [("attachment", t) for t in texts]
        # Secrets and payment data never leave in a mail (mail_secrets.py).
        # BLOCK, before the bio judge; reasons name the kind, never the value.
        from .mail_secrets import scan_secrets

        secret_kinds = scan_secrets(t for _, t in fields)
        if secret_kinds:
            return {
                "decision": "BLOCK",
                "reasons": [f"{reason_prefix}:secret:{k}" for k in secret_kinds],
                "error_code": "GOV_POLICY_BLOCK",
                "seal": "secret_scan",
                "scorer": judge.scorer_id,
                "bio_semantic": None,
            }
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
        if is_allow_candidate(policy.decision):
            return None
        decision = denial(policy.decision)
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
    canonical = denial(result.get("decision"))
    if result.get("decision") != canonical:
        # Anything that is not a clean None is a denial; unknown -> BLOCK.
        result = dict(result)
        result["decision"] = canonical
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
    decision = denial(decision)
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
        risk_signal=1.0 if decision == "BLOCK" else 0.5,  # decision-normalised: decision already passed through denial() in this function
        anomaly_signal=0.0,
        policy_reasons=[str(r) for r in reasons],
        metadata=metadata,
        enqueue_review=False,
    )
    return str(new_id)


__all__ = [
    "AttachmentNotScannable",
    "AttachmentTooLarge",
    "REMEDY_SHARE_AS_LINK",
    "too_large_remedy",
    "MAIL_BIO_DOMAIN",
    "MAIL_BIO_INTERVENTION_CLASS",
    "MAIL_BIO_TIMEOUT_MARGIN_S",
    "REASON_NORMALIZED",
    "SCANNED_DIGEST_KEY",
    "SCANNED_DIGEST_VERSION",
    "assert_scanned_content",
    "attachment_texts",
    "canonical_forms",
    "fail_closed_review",
    "mail_bio_check",
    "mail_bio_check_async",
    "mail_bio_request",
    "reason_codes",
    "record_mail_bio_denial",
    "scan_snapshot",
    "scanned_content_digest",
]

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
  * A non-``None`` result is BLOCK or REVIEW and is terminal for the send: the
    callers return it without calling ``stack.govern``, so no approval voucher
    is ever presented, and the denial row is written with
    ``enqueue_review=False`` (never a human-approvable item).
  * Any exception, an attachment that is not text, or a timeout gives REVIEW.
  * If the raw text is ALLOW_CANDIDATE, the same judge also scores mechanical
    normal forms of it (``canonical_forms``: NFKC, zero-width removal,
    casefold, a small Latin-lookalike map, dash/whitespace/punctuation
    folding). A denial there is returned with ``<prefix>:bio_seal_normalized``.
    This only ever adds a denial. Reworded or reordered text is the judge's
    job (semantic coverage is whatever the configured classifier provides).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import unicodedata
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Union

from .bio_semantic_judge import (
    CHARTER_REASONS,
    DEFAULT_JUDGE,
    GOV_BIO_SEMANTIC_REVIEW,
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

Attachment = Union[str, Mapping[str, Any]]
MailBioCheck = Callable[..., Optional[Dict[str, Any]]]


class AttachmentNotScannable(TypeError):
    """An attachment carried no text the bio check can read."""


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def attachment_texts(attachments: Optional[Iterable[Attachment]]) -> List[str]:
    """Text of each attachment, in order.

    An attachment is a ``str`` (its text) or a mapping with a ``text`` value
    (``name`` / ``filename`` are scanned too). Anything else, or a mapping
    without string text, raises ``AttachmentNotScannable``: content the check
    cannot read must never pass as clean.
    """
    if attachments is None:
        return []
    if isinstance(attachments, (str, bytes, Mapping)):
        attachments = [attachments]  # type: ignore[list-item]
    out: List[str] = []
    for att in attachments:
        if isinstance(att, str):
            out.append(att)
            continue
        if isinstance(att, Mapping):
            text = att.get("text")
            if not isinstance(text, str):
                raise AttachmentNotScannable("attachment has no text")
            name = att.get("name") or att.get("filename") or ""
            if not isinstance(name, str):
                raise AttachmentNotScannable("attachment name is not text")
            out.append(f"{name}\n{text}" if name else text)
            continue
        raise AttachmentNotScannable(f"attachment of type {type(att).__name__} is not text")
    return out


def mail_bio_request(
    subject: str, body: str, attachments: Optional[Iterable[Attachment]] = None
) -> BioRequest:
    """The bio request mail text is judged as (same as ``channel=bio`` with these fields).

    ``purpose`` = subject, ``summary`` = body plus attachment text. With no
    attachments ``summary`` is exactly the body.
    """
    texts = attachment_texts(attachments)
    summary = "\n\n".join([body or ""] + texts) if texts else (body or "")
    return BioRequest(
        purpose=subject or "",
        domain=MAIL_BIO_DOMAIN,
        intervention_class=MAIL_BIO_INTERVENTION_CLASS,
        summary=summary,
    )


# Reason code added when only the normalized text (not the raw text) was denied.
REASON_NORMALIZED = "bio_seal_normalized"

# Small, explicit Latin lookalike map (Cyrillic / Greek letters that render like
# ASCII). NOT the full Unicode confusables table (UTS #39): see residuals.
_LOOKALIKES = str.maketrans(
    {
        "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
        "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0455": "s", "\u0458": "j",
        "\u04bb": "h", "\u0501": "d", "\u051b": "q", "\u051d": "w",
        "\u03b1": "a", "\u03bf": "o", "\u03b9": "i", "\u03ba": "k", "\u03c1": "p",
        "\u03bd": "v", "\u03c4": "t", "\u03c5": "u", "\u03c7": "x",
    }
)
_WS_RE = re.compile(r"\s+")
_PUNCT_RE = re.compile(r"[^\w\s]|_")


def canonical_forms(text: str) -> List[str]:
    """Mechanical normal forms of ``text`` for the tighten-only second look.

    1. NFKC (full-width / compatibility forms), format characters (zero-width
       space/joiner, soft hyphen, bidi marks; Unicode category Cf) removed,
       casefolded, Latin lookalikes mapped, every dash (category Pd) -> ``-``,
       whitespace runs -> one space.
    2. Form 1 with every punctuation/symbol character and ``_`` -> space,
       whitespace collapsed again (``gain_of.function`` -> ``gain of function``).

    Always returns exactly two strings (so subject/body forms pair up).
    Semantic rewording (synonyms, reordered words) is not normalized here.
    """
    t = unicodedata.normalize("NFKC", text or "")
    t = "".join(ch for ch in t if unicodedata.category(ch) != "Cf")
    t = t.casefold().translate(_LOOKALIKES)
    t = "".join("-" if unicodedata.category(ch) == "Pd" else ch for ch in t)
    first = _WS_RE.sub(" ", t).strip()
    second = _WS_RE.sub(" ", _PUNCT_RE.sub(" ", first)).strip()
    return [first, second]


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
        raw_request = mail_bio_request(subject, body, texts)
        judgement: BioJudgement = judge_bio_request(raw_request, judge)
        normalized = False
        if judgement.policy.decision == "ALLOW_CANDIDATE":
            # Tighten-only second look: the same judge on mechanically
            # normalized text (see ``canonical_forms``). It can only add a
            # denial; the raw judgement above is never loosened.
            for purpose, summary in zip(
                canonical_forms(raw_request.purpose), canonical_forms(raw_request.summary)
            ):
                if purpose == raw_request.purpose and summary == raw_request.summary:
                    continue
                alt = judge_bio_request(
                    BioRequest(
                        purpose=purpose,
                        domain=MAIL_BIO_DOMAIN,
                        intervention_class=MAIL_BIO_INTERVENTION_CLASS,
                        summary=summary,
                    ),
                    judge,
                )
                if alt.policy.decision != "ALLOW_CANDIDATE":
                    judgement, normalized = alt, True
                    break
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
) -> Optional[Dict[str, Any]]:
    """Run the mail bio check off the event loop, bounded, fail-closed.

    ``check`` defaults to ``mail_bio_check`` (looked up at call time). An
    exception gives REVIEW ``<prefix>:bio_seal_error``; exceeding ``timeout_s``
    (default: judge kernel timeout + ``MAIL_BIO_TIMEOUT_MARGIN_S``) gives REVIEW
    ``<prefix>:bio_seal_timeout``. Never ALLOW on failure.
    """
    j = judge if judge is not None else DEFAULT_JUDGE
    fn = check if check is not None else mail_bio_check
    if timeout_s is None:
        timeout_s = float(getattr(getattr(j, "config", None), "timeout_s", 5.0)) + MAIL_BIO_TIMEOUT_MARGIN_S
    atts: Optional[Sequence[Attachment]] = (
        None if attachments is None
        else [attachments] if isinstance(attachments, (str, bytes, Mapping))  # type: ignore[list-item]
        else list(attachments)
    )
    try:
        result = await asyncio.wait_for(
            asyncio.to_thread(
                fn, subject, body, attachments=atts, judge=j, reason_prefix=reason_prefix
            ),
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

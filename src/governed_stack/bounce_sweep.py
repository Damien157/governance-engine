"""Match provider bounce notices to committed sends, and record them.

Gmail and similar providers bounce a message by putting a delivery-status
notice in the same conversation as the original. ``sweep`` takes notices that
the caller fetched from the mailbox (this module reads no mail itself) and,
for each one, either records a ``SEND_BOUNCED`` in the send ledger or says why
it did not.

A notice counts only if:

* its sender is in ``dsn_senders`` (for example mailer-daemon@googlemail.com),
  compared case-insensitively on the bare address. Anyone can reply into a
  conversation; only the provider's own system may report a bounce.
* its thread matches exactly one committed send (``commit_for_thread``). An
  ambiguous or unknown thread is skipped, not guessed.
* that send has not already been bounced. Running the sweep again records
  nothing new.

Pass the notice's full plain-text body as ``text``, not the search preview:
the status code and the DNS error usually sit below the first lines (in the
live trial, the preview lacked "NXDOMAIN" and "5.1.2").

The notice text is classified by ``classify_bounce`` (hard or soft). The
notice's own message id goes in the ledger entry; the notice text does not.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from email.utils import parseaddr
from typing import Any, Dict, FrozenSet, Iterable, List, Mapping

from .send_ledger import EVENT_BOUNCED, SendLedger, classify_bounce

DEFAULT_DSN_SENDERS: FrozenSet[str] = frozenset({
    "mailer-daemon@googlemail.com",
    "mailer-daemon@google.com",
})


@dataclass
class SweepReport:
    recorded: List[Dict[str, Any]] = field(default_factory=list)
    skipped: List[Dict[str, Any]] = field(default_factory=list)


def _bare(sender: Any) -> str:
    if not isinstance(sender, str):
        return ""
    return parseaddr(sender)[1].strip().lower()


def sweep(ledger: SendLedger, notices: Iterable[Mapping[str, Any]], *, provider: str = "gmail",
          dsn_senders: FrozenSet[str] = DEFAULT_DSN_SENDERS) -> SweepReport:
    """Record a bounce for each valid notice; report every decision."""
    senders = frozenset(s.strip().lower() for s in dsn_senders)
    report = SweepReport()
    for n in notices:
        nid = n.get("message_id") if isinstance(n, Mapping) else None
        def skip(reason: str) -> None:
            report.skipped.append({"notice_message_id": nid, "reason": reason})
        if not isinstance(n, Mapping) or not isinstance(nid, str) or not nid:
            skip("malformed_notice")
            continue
        if _bare(n.get("sender")) not in senders:
            skip("sender_not_a_bounce_system")
            continue
        thread = n.get("thread_id")
        if not isinstance(thread, str) or not thread:
            skip("no_thread")
            continue
        iid = ledger.commit_for_thread(thread)
        if iid is None:
            skip("no_single_committed_send_in_thread")
            continue
        if any(e.get("event_type") == EVENT_BOUNCED and e.get("intent_id") == iid
               for e in ledger.entries):
            skip("already_bounced")
            continue
        text = n.get("text")
        cls = classify_bounce(text if isinstance(text, str) else "")
        kind = cls["kind"] or "soft"
        ledger.bounce(iid, provider=provider, kind=kind, code=cls["code"], notice_message_id=nid)
        report.recorded.append({"intent_id": iid, "notice_message_id": nid, "kind": kind,
                                "code": cls["code"]})
    return report


__all__ = ["DEFAULT_DSN_SENDERS", "SweepReport", "sweep"]

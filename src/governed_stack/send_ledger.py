"""Two-phase send ledger: intent before the send, settlement after it.

Every outbound send is two signed, hash-chained entries:

1. ``SEND_INTENT`` is written and fsynced *before* the provider is called.
   It carries the decision that permitted the send and digests of the
   payload and policy.
2. Exactly one settlement follows:

   * ``SEND_COMMITTED`` carries the provider receipt (message id, thread id);
   * ``SEND_FAILED`` carries an error code.

   A ``SEND_COMMITTED`` may later get one ``SEND_BOUNCED`` (hard or soft),
   naming both the intent and the commit by hash: the provider accepted the
   message, then reported it undeliverable. It is not a settlement.

   Each settlement names its intent by id and by the intent's entry hash.

``verify_two_phase_audit_log`` fails closed on any of these:

* a broken chain, a bad hash or a bad signature;
* a settlement with no prior intent, or one whose intent hash doesn't match;
* a second settlement of the same intent;
* the settlement of anything that is not exactly ``ALLOW``;
* an intent left unsettled.

The last case is how a crash between the two phases shows up. Recovery
checks the provider (for example Gmail Sent) and appends the settlement it
finds, and the log then verifies again.

Entry hash: ``"sha256:" + sha256(canonical JSON of the entry without
entry_hash and signature)``. The signature is Ed25519 over the ASCII
entry_hash, stored as ``"base64:<sig>"``. Canonical JSON uses sorted keys,
no whitespace and UTF-8, and NaN or Infinity is refused.

Limit: a verifier holding only the log cannot see entries cut off the end.
Anchor the head hash off the box (as the Haven gate does) for that.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence

GENESIS_HASH = "sha256:" + ("0" * 64)
EVENT_INTENT = "SEND_INTENT"
EVENT_COMMITTED = "SEND_COMMITTED"
EVENT_FAILED = "SEND_FAILED"
EVENT_BOUNCED = "SEND_BOUNCED"
BOUNCE_KINDS = ("hard", "soft")
_SETTLEMENTS = (EVENT_COMMITTED, EVENT_FAILED)
_UNHASHED = ("entry_hash", "signature")

VerifyFn = Callable[[bytes, bytes], bool]


def _canonical(obj: Any) -> bytes:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def compute_entry_hash(entry: Mapping[str, Any]) -> str:
    """Hash of ``entry`` with ``entry_hash`` and ``signature`` left out."""
    body = {k: v for k, v in entry.items() if k not in _UNHASHED}
    return "sha256:" + hashlib.sha256(_canonical(body)).hexdigest()


@dataclass
class AuditVerificationReport:
    ok: bool
    error: Optional[str]
    total_entries: int
    dangling_intents: List[str] = field(default_factory=list)
    failed_sends: List[str] = field(default_factory=list)
    committed_sends: List[Dict[str, Any]] = field(default_factory=list)
    # Committed sends the provider later reported undeliverable. A bounce is
    # not a settlement: the send was committed; delivery then failed.
    bounced_sends: List[Dict[str, Any]] = field(default_factory=list)

    @property
    def delivered_sends(self) -> List[Dict[str, Any]]:
        """Committed sends with no bounce recorded (delivery not disproved)."""
        gone = {b["intent_id"] for b in self.bounced_sends}
        return [c for c in self.committed_sends if c["intent_id"] not in gone]


def _fail(error: str, total: int) -> AuditVerificationReport:
    # A structural failure: nothing in the log can be trusted, so no lists.
    return AuditVerificationReport(ok=False, error=error, total_entries=total)


def _sig_ok(entry: Mapping[str, Any], verify_fn: VerifyFn) -> bool:
    sig = entry.get("signature")
    if not isinstance(sig, str) or not sig.startswith("base64:"):
        return False
    try:
        raw = base64.b64decode(sig[len("base64:"):], validate=True)
        return verify_fn(str(entry["entry_hash"]).encode("ascii"), raw) is True
    except Exception:
        return False


def verify_two_phase_audit_log(
    entries: Sequence[Mapping[str, Any]], verify_fn: VerifyFn
) -> AuditVerificationReport:
    """Verify chain, signatures and two-phase settlement. Never raises."""
    try:
        return _verify(entries, verify_fn)
    except Exception as exc:  # fail closed on anything unexpected
        n = len(entries) if hasattr(entries, "__len__") else 0
        return _fail(f"verifier error: {type(exc).__name__}", n)


def _verify(entries: Sequence[Mapping[str, Any]], verify_fn: VerifyFn) -> AuditVerificationReport:
    total = len(entries)
    prev = GENESIS_HASH
    intents: Dict[str, Mapping[str, Any]] = {}
    settled: Dict[str, str] = {}
    committed: List[Dict[str, Any]] = []
    failed: List[str] = []
    commits: Dict[str, Mapping[str, Any]] = {}
    bounced: List[Dict[str, Any]] = []
    for i, entry in enumerate(entries):
        seq = i + 1
        if not isinstance(entry, Mapping):
            return _fail(f"malformed entry at seq {seq}", total)
        if type(entry.get("seq")) is not int or entry["seq"] != seq:
            return _fail(f"seq out of order at seq {seq}", total)
        if entry.get("prev_hash") != prev:
            return _fail(f"prev_hash mismatch at seq {seq}", total)
        try:
            expected = compute_entry_hash(entry)
        except (TypeError, ValueError):
            return _fail(f"unhashable entry at seq {seq}", total)
        if entry.get("entry_hash") != expected:
            return _fail(f"entry_hash mismatch at seq {seq}", total)
        if not _sig_ok(entry, verify_fn):
            return _fail(f"invalid signature at seq {seq}", total)
        prev = expected

        kind = entry.get("event_type")
        iid = entry.get("intent_id")
        if not isinstance(iid, str) or not iid:
            return _fail(f"missing intent_id at seq {seq}", total)
        if kind == EVENT_INTENT:
            if iid in intents:
                return _fail(f"duplicate intent {iid}", total)
            intents[iid] = entry
            continue
        if kind == EVENT_BOUNCED:
            err = _bounce_error(entry, iid, intents, commits, bounced)
            if err:
                return _fail(err, total)
            b = entry["bounce"]
            bounced.append({
                "intent_id": iid,
                "commit_seq": commits[iid]["seq"],
                "bounce_seq": seq,
                "message_id": commits[iid]["receipt"]["message_id"],
                "kind": b["kind"],
                "code": b.get("code"),
            })
            continue
        if kind not in _SETTLEMENTS:
            return _fail(f"unknown event_type at seq {seq}", total)
        intent = intents.get(iid)
        if intent is None:
            return _fail(f"orphan {kind} for intent {iid}", total)
        if entry.get("intent_entry_hash") != intent["entry_hash"]:
            return _fail(f"intent_entry_hash mismatch for {iid}", total)
        if iid in settled:
            return _fail(f"double settlement for intent {iid}", total)
        if intent.get("decision") != "ALLOW":  # exact: "allow", "Allow" are not ALLOW
            return _fail(f"settlement of non-ALLOW intent {iid}", total)
        settled[iid] = kind
        if kind == EVENT_FAILED:
            failed.append(iid)
            continue
        receipt = entry.get("receipt")
        mid = receipt.get("message_id") if isinstance(receipt, Mapping) else None
        if not isinstance(mid, str) or not mid:
            return _fail(f"commit without message_id for {iid}", total)
        commits[iid] = entry
        committed.append({
            "intent_id": iid,
            "intent_seq": intent["seq"],
            "commit_seq": seq,
            "payload_digest": intent.get("payload_digest"),
            "message_id": mid,
            "thread_id": receipt.get("thread_id") if isinstance(receipt, Mapping) else None,
        })
    dangling = [iid for iid in intents if iid not in settled]
    if dangling:
        # The chain itself verified, so the lists are trustworthy; the log is
        # still not OK until recovery settles every intent.
        return AuditVerificationReport(
            ok=False, error=f"unsettled intents: {dangling}", total_entries=total,
            dangling_intents=dangling, failed_sends=failed, committed_sends=committed,
            bounced_sends=bounced,
        )
    return AuditVerificationReport(
        ok=True, error=None, total_entries=total,
        failed_sends=failed, committed_sends=committed, bounced_sends=bounced,
    )


def _bounce_error(entry: Mapping[str, Any], iid: str, intents: Mapping[str, Any],
                  commits: Mapping[str, Mapping[str, Any]],
                  bounced: Sequence[Mapping[str, Any]]) -> Optional[str]:
    if iid not in intents:
        return f"orphan {EVENT_BOUNCED} for intent {iid}"
    commit = commits.get(iid)
    if commit is None:
        return f"bounce without commit for {iid}"
    if entry.get("intent_entry_hash") != intents[iid]["entry_hash"]:
        return f"intent_entry_hash mismatch for {iid}"
    if entry.get("commit_entry_hash") != commit["entry_hash"]:
        return f"commit_entry_hash mismatch for {iid}"
    if any(b["intent_id"] == iid for b in bounced):
        return f"double bounce for intent {iid}"
    b = entry.get("bounce")
    if not isinstance(b, Mapping) or b.get("kind") not in BOUNCE_KINDS:
        return f"bounce without valid kind for {iid}"
    return None


_HARD_MARKERS = ("nxdomain", "address not found", "domain name not found",
                 "user unknown", "no such user", "does not exist", "mailbox unavailable")
_STATUS_RE = None


def classify_bounce(text: str) -> Dict[str, Optional[str]]:
    """Read a delivery-status notice; return ``{"kind", "code"}``.

    An enhanced status code (RFC 3463, e.g. ``5.1.1``) decides when present:
    5.x.x is hard, 4.x.x is soft. Otherwise known permanent phrases (Gmail's
    "Address not found", a DNS NXDOMAIN) give hard. Anything else is soft,
    the cautious reading: a soft bounce does not claim the address is dead.
    """
    import re
    global _STATUS_RE
    if _STATUS_RE is None:
        _STATUS_RE = re.compile(r"(?<![\d.])([245])\.(\d{1,3})\.(\d{1,3})(?![\d.])")
    t = text if isinstance(text, str) else ""
    low = t.lower()
    code: Optional[str] = "NXDOMAIN" if "nxdomain" in low else None
    for m in _STATUS_RE.finditer(t):
        if m.group(1) in ("4", "5"):
            status = m.group(0)
            return {"kind": "hard" if m.group(1) == "5" else "soft", "code": code or status}
    if any(k in low for k in _HARD_MARKERS):
        return {"kind": "hard", "code": code}
    return {"kind": "soft", "code": code}


def sha256_tag(data: bytes | str) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return "sha256:" + hashlib.sha256(raw).hexdigest()


class SendLedger:
    """Append-only JSONL writer for the two-phase ledger (one process).

    ``sign`` takes the ASCII entry hash and returns raw signature bytes,
    for example ``Ed25519PrivateKey.sign``. Each append is flushed and
    fsynced before returning, so an intent is on disk before the send.
    Addresses are stored as SHA-256 only.
    """

    def __init__(self, path: str | os.PathLike[str], sign: Callable[[bytes], bytes],
                 *, clock: Optional[Callable[[], str]] = None) -> None:
        self.path = Path(path)
        self._sign = sign
        self._clock = clock or _utc_now
        self.entries: List[Dict[str, Any]] = self.load(self.path)
        self._prev = self.entries[-1]["entry_hash"] if self.entries else GENESIS_HASH

    @staticmethod
    def load(path: str | os.PathLike[str]) -> List[Dict[str, Any]]:
        p = Path(path)
        if not p.exists():
            return []
        with p.open("r", encoding="utf-8") as f:
            return [json.loads(line) for line in f if line.strip()]

    def _append(self, fields: Dict[str, Any]) -> Dict[str, Any]:
        entry: Dict[str, Any] = {
            "seq": len(self.entries) + 1,
            "timestamp_utc": self._clock(),
            **fields,
            "prev_hash": self._prev,
        }
        entry["entry_hash"] = compute_entry_hash(entry)
        entry["signature"] = "base64:" + base64.b64encode(
            self._sign(entry["entry_hash"].encode("ascii"))).decode("ascii")
        line = json.dumps(entry, sort_keys=True, ensure_ascii=False, allow_nan=False)
        with self.path.open("a", encoding="utf-8") as f:
            f.write(line + "\n")
            f.flush()
            os.fsync(f.fileno())
        self.entries.append(entry)
        self._prev = entry["entry_hash"]
        return entry

    def intent(self, intent_id: str, *, decision: str, payload_digest: str,
               policy_digest: str, sender: str, recipients: Sequence[str],
               subject: str, approval_entry_id: Optional[str] = None) -> Dict[str, Any]:
        if any(e.get("intent_id") == intent_id for e in self.entries):
            raise ValueError(f"intent id already used: {intent_id}")
        return self._append({
            "event_type": EVENT_INTENT,
            "intent_id": intent_id,
            "decision": decision,
            "policy_digest": policy_digest,
            "payload_digest": payload_digest,
            "approval_entry_id": approval_entry_id,
            "envelope_meta": {
                "from_sha256": sha256_tag(sender.strip().lower()),
                "to_sha256": sorted(sha256_tag(r.strip().lower()) for r in recipients),
                "subject_sha256": sha256_tag(subject),
            },
        })

    def _intent_entry(self, intent_id: str) -> Dict[str, Any]:
        for e in self.entries:
            if e.get("event_type") == EVENT_INTENT and e.get("intent_id") == intent_id:
                return e
        raise KeyError(f"no intent {intent_id}")

    def _settled(self, intent_id: str) -> bool:
        return any(e.get("event_type") in _SETTLEMENTS and e.get("intent_id") == intent_id
                   for e in self.entries)

    def commit(self, intent_id: str, *, provider: str, message_id: str,
               thread_id: Optional[str] = None, http_status: Optional[int] = None) -> Dict[str, Any]:
        intent = self._intent_entry(intent_id)
        if self._settled(intent_id):
            raise ValueError(f"intent already settled: {intent_id}")
        if intent.get("decision") != "ALLOW":
            raise ValueError(f"intent is not ALLOW: {intent_id}")
        if not isinstance(message_id, str) or not message_id:
            raise ValueError("message_id must be a non-empty string")
        return self._append({
            "event_type": EVENT_COMMITTED,
            "intent_id": intent_id,
            "intent_entry_hash": intent["entry_hash"],
            "provider": provider,
            "receipt": {"message_id": message_id, "thread_id": thread_id,
                        "http_status": http_status},
        })

    def fail(self, intent_id: str, *, provider: str, code: str,
             retryable: bool = False) -> Dict[str, Any]:
        intent = self._intent_entry(intent_id)
        if self._settled(intent_id):
            raise ValueError(f"intent already settled: {intent_id}")
        return self._append({
            "event_type": EVENT_FAILED,
            "intent_id": intent_id,
            "intent_entry_hash": intent["entry_hash"],
            "provider": provider,
            "error": {"code": code, "retryable": bool(retryable)},
        })

    def commit_for_thread(self, thread_id: str) -> Optional[str]:
        """Intent id whose commit receipt has ``thread_id`` (bounce matching).

        A provider bounce arrives in the original message's thread, so the
        thread id ties the notice to exactly one committed send. None if no
        commit or more than one commit has it (ambiguous: do not guess).
        """
        hits = [e["intent_id"] for e in self.entries
                if e.get("event_type") == EVENT_COMMITTED
                and isinstance(e.get("receipt"), Mapping)
                and e["receipt"].get("thread_id") == thread_id and thread_id]
        return hits[0] if len(hits) == 1 else None

    def bounce(self, intent_id: str, *, provider: str, kind: str,
               code: Optional[str] = None,
               notice_message_id: Optional[str] = None) -> Dict[str, Any]:
        """Record that a committed send was reported undeliverable."""
        if kind not in BOUNCE_KINDS:
            raise ValueError(f"bounce kind must be one of {BOUNCE_KINDS}")
        intent = self._intent_entry(intent_id)
        commit = next((e for e in self.entries if e.get("event_type") == EVENT_COMMITTED
                       and e.get("intent_id") == intent_id), None)
        if commit is None:
            raise ValueError(f"no commit to bounce for {intent_id}")
        if any(e.get("event_type") == EVENT_BOUNCED and e.get("intent_id") == intent_id
               for e in self.entries):
            raise ValueError(f"already bounced: {intent_id}")
        return self._append({
            "event_type": EVENT_BOUNCED,
            "intent_id": intent_id,
            "intent_entry_hash": intent["entry_hash"],
            "commit_entry_hash": commit["entry_hash"],
            "provider": provider,
            "bounce": {"kind": kind, "code": code, "notice_message_id": notice_message_id},
        })

    def dangling(self) -> List[str]:
        return [e["intent_id"] for e in self.entries
                if e.get("event_type") == EVENT_INTENT and not self._settled(e["intent_id"])]


def _utc_now() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


__all__ = [
    "AuditVerificationReport", "GENESIS_HASH", "SendLedger", "classify_bounce", "compute_entry_hash",
    "sha256_tag", "verify_two_phase_audit_log",
]

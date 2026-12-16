"""Governed calendar actions: check before acting, bind the approval to the change.

Calendar events sync to the provider and can be shared, so a key or card
number in a title leaks just like one in a mail. A live trial (16 Dec 2026)
found that the generic govern() path:

* let an AWS key and a card number through in event titles (only the word
  "password" was caught);
* approved an event ending before it started (the phone caught it);
* had no guard against the change being edited between approval and the
  calendar call.

``GovernedCalendar.check`` runs, strictest wins:

1. the shape check: a known action, with the fields that action needs;
2. the time check: ISO 8601, both times naive or both zone-aware, end after
   start, and no longer than ``max_duration``;
3. the outbound secret scan (``mail_secrets.scan_secrets``) over title,
   description and location;
4. ``stack.govern`` with the event text, for policy and banned terms.

A denial at steps 1 to 3 is written to the signed audit log (hashes only)
and ``govern`` is not called. An ALLOW carries ``bound_sha256``, a digest of
the exact change. Call ``assert_bound(result, change)`` on the change you are
about to make: it refuses anything but that exact ALLOWed change.
"""
from __future__ import annotations

import asyncio
import concurrent.futures
import hashlib
import hmac
import json
from datetime import datetime, timedelta
from typing import Any, Dict, List, Mapping, Optional

from .decision_norm import canonical_decision
from .mail_secrets import scan_secrets

ACTIONS: Dict[str, tuple] = {
    "create": ("calendar_id", "title", "start", "end"),
    "move": ("calendar_id", "event_id", "start", "end"),
    "update": ("calendar_id", "event_id"),
    "delete": ("calendar_id", "event_id"),
}
_FIELDS = ("action", "calendar_id", "event_id", "title", "start", "end", "description", "location")
_TEXT_FIELDS = ("title", "description", "location")
DENIAL_ACTION = "calendar_denial"
BOUND_KEY = "bound_sha256"


class CalendarBindingError(PermissionError):
    """The change about to be made is not the one that was ALLOWed."""


def change_of(**fields: Any) -> Dict[str, Any]:
    """The canonical change: every known field, missing ones as None."""
    unknown = set(fields) - set(_FIELDS)
    if unknown:
        raise ValueError(f"unknown calendar fields: {sorted(unknown)}")
    return {k: fields.get(k) for k in _FIELDS}


def change_digest(change: Mapping[str, Any]) -> str:
    canon = json.dumps({k: change.get(k) for k in _FIELDS}, sort_keys=True,
                       separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def _sha(text: Any) -> Optional[str]:
    return hashlib.sha256(str(text).encode("utf-8")).hexdigest() if text is not None else None


def _shape_reasons(change: Mapping[str, Any]) -> List[str]:
    action = change.get("action")
    if action not in ACTIONS:
        return ["calendar:unknown_action"]
    out = []
    for k in ACTIONS[action]:
        v = change.get(k)
        if not isinstance(v, str) or not v.strip():
            out.append(f"calendar:missing:{k}")
    for k in _FIELDS:
        v = change.get(k)
        if v is not None and not isinstance(v, str):
            out.append(f"calendar:not_text:{k}")
    if action == "update" and not any(change.get(k) is not None for k in ("title", "start", "end", "description", "location")):
        out.append("calendar:update_changes_nothing")
    return out


def _time_reasons(change: Mapping[str, Any], max_duration: timedelta) -> List[str]:
    start, end = change.get("start"), change.get("end")
    if start is None and end is None:
        return []
    if not isinstance(start, str) or not isinstance(end, str):
        return ["calendar:times_need_start_and_end"]
    try:
        s, e = datetime.fromisoformat(start), datetime.fromisoformat(end)
    except ValueError:
        return ["calendar:time_not_iso8601"]
    if (s.tzinfo is None) != (e.tzinfo is None):
        return ["calendar:mixed_timezone_forms"]
    if e <= s:
        return ["calendar:end_not_after_start"]
    if e - s > max_duration:
        return ["calendar:duration_too_long"]
    return []


class GovernedCalendar:
    def __init__(self, stack: Any, *, max_duration: timedelta = timedelta(days=14)) -> None:
        self.stack = stack
        self.max_duration = max_duration

    def issue_token(self, user: str, role: str) -> str:
        issue = getattr(self.stack, "issue_token", None)
        if callable(issue):
            return str(issue(user, role))
        from .mail import GovernedMail
        return GovernedMail(self.stack).issue_token(user, role)

    def _record_denial(self, change: Mapping[str, Any], reasons: List[str], user: str) -> Optional[str]:
        storage = getattr(getattr(self.stack, "engine", None), "storage", None)
        log = getattr(storage, "log_decision", None)
        if not callable(log):
            return None
        meta = {
            "channel": "calendar",
            "action": change.get("action") if change.get("action") in ACTIONS else "unknown",
            "change_sha256": change_digest(change),
            "title_sha256": _sha(change.get("title")),
            "user": user,
        }
        return str(log(
            intent={"action": DENIAL_ACTION, "channel": "calendar", **meta},
            decision="BLOCK",
            result="governed_calendar:pre_check",
            verification_score=1.0,
            risk_signal=1.0,
            anomaly_signal=0.0,
            policy_reasons=list(reasons),
            metadata=meta,
            enqueue_review=False,
        ))

    async def check(self, change: Mapping[str, Any], *, user: str = "agent", role: str = "user") -> Dict[str, Any]:
        try:
            change = change_of(**dict(change))
        except (TypeError, ValueError):
            return {"ok": False, "decision": "BLOCK", "reasons": ["calendar:malformed_change"],
                    "entry_id": None, BOUND_KEY: None}
        reasons = _shape_reasons(change)
        if not reasons:
            reasons = _time_reasons(change, self.max_duration)
        if not reasons:
            kinds = scan_secrets([change[k] for k in _TEXT_FIELDS if isinstance(change.get(k), str)])
            reasons = [f"calendar:secret:{k}" for k in kinds]
        if reasons:
            try:
                entry = self._record_denial(change, reasons, user)
            except Exception:
                entry, reasons = None, reasons + ["calendar:audit_write_failed"]
            return {"ok": False, "decision": "BLOCK", "reasons": reasons, "entry_id": entry,
                    "change": change, BOUND_KEY: None}
        payload = {k: change[k] for k in _FIELDS if k != "action" and change[k] is not None}
        try:
            env = await self.stack.govern({"action": f"calendar_{change['action']}", "payload": payload},
                                          self.issue_token(user, role))
            decision = canonical_decision(env.get("decision"))
            gov_reasons = [str(r) for r in (env.get("reasons") or [])]
            entry = env.get("entry_id")
        except Exception:
            decision, gov_reasons, entry = "BLOCK", ["calendar:govern_error"], None
        ok = decision == "ALLOW"
        return {"ok": ok, "decision": decision, "reasons": gov_reasons, "entry_id": entry,
                "change": change, BOUND_KEY: change_digest(change) if ok else None}

    def check_sync(self, change: Mapping[str, Any], **kw: Any) -> Dict[str, Any]:
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(self.check(change, **kw))
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            return pool.submit(asyncio.run, self.check(change, **kw)).result()


def assert_bound(result: Mapping[str, Any], change: Mapping[str, Any]) -> None:
    """Refuse unless ``change`` is exactly the change ``result`` ALLOWed."""
    if not isinstance(result, Mapping) or result.get("decision") != "ALLOW" or result.get("ok") is not True:
        raise CalendarBindingError("change was not ALLOWed")
    bound = result.get(BOUND_KEY)
    if not isinstance(bound, str) or len(bound) != 64:
        raise CalendarBindingError("ALLOW carries no binding")
    try:
        actual = change_digest(change_of(**dict(change)))
    except (TypeError, ValueError) as exc:
        raise CalendarBindingError("change is malformed") from exc
    if not hmac.compare_digest(actual, bound):
        raise CalendarBindingError("change differs from the approved change")


__all__ = ["ACTIONS", "BOUND_KEY", "CalendarBindingError", "GovernedCalendar",
           "assert_bound", "change_digest", "change_of"]

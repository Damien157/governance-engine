"""Governed orders (food and similar): place, amend and cancel, checked first.

An ordering agent spends the person's money on their behalf, so each order
is checked before the vendor is called. Strictest result wins:

1. **Shape.** Known items, whole quantities from 1 to ``max_quantity``, and
   a delivery address from the person's own list.
2. **Price.** Prices come from the vendor catalogue, never from the agent.
   An agent-quoted price that differs from the catalogue is a BLOCK; the
   total is recomputed with ``Decimal``.
3. **Budget.** The total, delivery fee included, is at most ``budget``.
4. **Person's rules.** No item carries a tag the person excludes (for
   example ``meat`` for a vegetarian, or ``peanut``).
5. **Time.** Delivery is in the future and within ``max_days_ahead``.
6. **Notes.** The notes to the vendor pass the outbound secret scan, so no
   card numbers, keys or IBANs reach the vendor.
7. **Policy.** ``stack.govern``.

**Amend** needs the order to still be ``placed`` and the request to come
before the change cutoff (``amend_cutoff`` before delivery). The new order
must pass every check above. **Cancel** before the cutoff is ALLOW; after
it, REVIEW, so a person decides (the vendor may already be cooking). A
delivered or already cancelled order cannot be changed: BLOCK.

An ALLOW carries ``bound_sha256`` over the exact change. ``assert_bound``
refuses anything else at the moment of the vendor call.

This module decides only. Payment and the vendor call belong to the caller.
"""
from __future__ import annotations

import asyncio
import concurrent.futures
import hashlib
import hmac
import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from decimal import Decimal, InvalidOperation
from typing import Any, Dict, FrozenSet, List, Mapping, Optional

from .decision_norm import canonical_decision
from .mail_secrets import scan_secrets

BOUND_KEY = "bound_sha256"
DENIAL_ACTION = "order_denial"
CHANGEABLE = "placed"


class OrderBindingError(PermissionError):
    """The vendor call about to be made is not the change that was ALLOWed."""


@dataclass(frozen=True)
class OrderPolicy:
    budget: Decimal
    currency: str = "EUR"
    excluded_tags: FrozenSet[str] = frozenset()
    addresses: FrozenSet[str] = frozenset()
    max_quantity: int = 10
    max_days_ahead: int = 7
    amend_cutoff: timedelta = timedelta(minutes=30)
    delivery_fee: Decimal = Decimal("0")


@dataclass
class Catalogue:
    """``items[item_id] = {"name", "price" (str), "tags" (list), "vendor"}``."""
    items: Dict[str, Dict[str, Any]] = field(default_factory=dict)


def _money(v: Any) -> Optional[Decimal]:
    if isinstance(v, bool) or not isinstance(v, (str, int)):
        return None  # floats refused: money is never binary floating point
    try:
        d = Decimal(str(v))
    except InvalidOperation:
        return None
    return d if d.is_finite() and d >= 0 else None


def order_digest(change: Mapping[str, Any]) -> str:
    canon = json.dumps(change, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=False, allow_nan=False, default=str)
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def _parse_time(v: Any) -> Optional[datetime]:
    if not isinstance(v, str):
        return None
    try:
        return datetime.fromisoformat(v)
    except ValueError:
        return None


class GovernedOrders:
    def __init__(self, stack: Any, policy: OrderPolicy, catalogue: Catalogue) -> None:
        self.stack = stack
        self.policy = policy
        self.catalogue = catalogue

    # ---- the checks ---------------------------------------------------------
    def _order_reasons(self, order: Mapping[str, Any], now: datetime) -> List[str]:
        p, cat = self.policy, self.catalogue.items
        items = order.get("items")
        if not isinstance(items, list) or not items:
            return ["order:no_items"]
        out: List[str] = []
        total = Decimal("0")
        vendors = set()
        for line in items:
            if not isinstance(line, Mapping):
                return ["order:malformed_line"]
            iid, qty = line.get("item_id"), line.get("quantity")
            entry = cat.get(iid) if isinstance(iid, str) else None
            if entry is None:
                out.append(f"order:unknown_item:{iid}")
                continue
            if type(qty) is not int or not 1 <= qty <= p.max_quantity:
                out.append(f"order:bad_quantity:{iid}")
                continue
            price = _money(entry.get("price"))
            if price is None:
                out.append(f"order:catalogue_price_invalid:{iid}")
                continue
            if "quoted_price" in line and _money(line["quoted_price"]) != price:
                out.append(f"order:price_mismatch:{iid}")
            for tag in sorted(set(entry.get("tags") or []) & p.excluded_tags):
                out.append(f"order:excluded:{tag}:{iid}")
            vendors.add(entry.get("vendor"))
            total += price * qty
        if len(vendors) > 1:
            out.append("order:multiple_vendors")
        if order.get("address") not in p.addresses:
            out.append("order:address_not_allowed")
        when = _parse_time(order.get("deliver_at"))
        if when is None or (when.tzinfo is None) != (now.tzinfo is None):
            out.append("order:deliver_at_invalid")
        elif when <= now:
            out.append("order:deliver_at_in_past")
        elif when - now > timedelta(days=p.max_days_ahead):
            out.append("order:deliver_at_too_far")
        notes = order.get("notes")
        if notes is not None and not isinstance(notes, str):
            out.append("order:notes_not_text")
        elif notes:
            out += [f"order:secret:{k}" for k in scan_secrets([notes])]
        if not out and total + p.delivery_fee > p.budget:
            out.append("order:over_budget")
        return out

    def total(self, order: Mapping[str, Any]) -> Decimal:
        cat = self.catalogue.items
        return sum((Decimal(str(cat[line["item_id"]]["price"])) * line["quantity"]
                    for line in order["items"]), Decimal("0")) + self.policy.delivery_fee

    def _record_denial(self, action: str, change: Mapping[str, Any], reasons: List[str],
                       decision: str, user: str) -> Optional[str]:
        storage = getattr(getattr(self.stack, "engine", None), "storage", None)
        log = getattr(storage, "log_decision", None)
        if not callable(log):
            return None
        meta = {"channel": "orders", "action": action, "change_sha256": order_digest(change), "user": user}
        return str(log(intent={"action": DENIAL_ACTION, **meta}, decision=decision,
                       result="governed_orders:pre_check", verification_score=1.0,
                       risk_signal=1.0 if decision == "BLOCK" else 0.5,  # decision-normalised: only BLOCK or REVIEW reach here
                       anomaly_signal=0.0, policy_reasons=list(reasons), metadata=meta,
                       enqueue_review=decision == "REVIEW"))  # decision-normalised: set to BLOCK or REVIEW by _finish just above

    async def _finish(self, action: str, change: Dict[str, Any], reasons: List[str],
                      user: str, role: str, review: bool = False) -> Dict[str, Any]:
        if reasons or review:
            decision = "BLOCK" if reasons else "REVIEW"
            try:
                entry = self._record_denial(action, change, reasons or [f"order:{action}_after_cutoff"],
                                            decision, user)
            except Exception:
                entry, reasons = None, reasons + ["order:audit_write_failed"]
            return {"ok": False, "decision": decision,
                    "reasons": reasons or [f"order:{action}_after_cutoff"],
                    "entry_id": entry, "change": change, BOUND_KEY: None}
        payload = {"action": f"order_{action}",
                   "payload": {k: v for k, v in change.items() if k not in ("address",)}}
        try:
            from .mail import GovernedMail
            env = await self.stack.govern(payload, GovernedMail(self.stack).issue_token(user, role))
            decision = canonical_decision(env.get("decision"))
            gov_reasons = [str(r) for r in (env.get("reasons") or [])]
            entry = env.get("entry_id")
        except Exception:
            decision, gov_reasons, entry = "BLOCK", ["order:govern_error"], None
        ok = decision == "ALLOW"
        return {"ok": ok, "decision": decision, "reasons": gov_reasons, "entry_id": entry,
                "change": change, BOUND_KEY: order_digest(change) if ok else None}

    # ---- public API ---------------------------------------------------------
    async def check_place(self, order: Mapping[str, Any], *, now: datetime,
                          user: str = "agent", role: str = "user") -> Dict[str, Any]:
        change = {"action": "place", "order": dict(order)}
        return await self._finish("place", change, self._order_reasons(order, now), user, role)

    def _change_window(self, state: Mapping[str, Any], now: datetime) -> tuple:
        status = state.get("status")
        if status != CHANGEABLE:
            return [f"order:not_changeable:{status}"], False
        when = _parse_time((state.get("order") or {}).get("deliver_at"))
        if when is None or (when.tzinfo is None) != (now.tzinfo is None):
            return ["order:deliver_at_invalid"], False
        return [], now >= when - self.policy.amend_cutoff

    async def check_amend(self, state: Mapping[str, Any], new_order: Mapping[str, Any], *,
                          now: datetime, user: str = "agent", role: str = "user") -> Dict[str, Any]:
        change = {"action": "amend", "order_id": state.get("order_id"), "order": dict(new_order)}
        reasons, late = self._change_window(state, now)
        if not reasons and late:
            reasons = ["order:amend_after_cutoff"]
        if not reasons:
            reasons = self._order_reasons(new_order, now)
        return await self._finish("amend", change, reasons, user, role)

    async def check_cancel(self, state: Mapping[str, Any], *, now: datetime,
                           user: str = "agent", role: str = "user") -> Dict[str, Any]:
        change = {"action": "cancel", "order_id": state.get("order_id")}
        reasons, late = self._change_window(state, now)
        return await self._finish("cancel", change, reasons, user, role, review=not reasons and late)

    def run(self, coro: Any) -> Dict[str, Any]:
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(coro)
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            return pool.submit(asyncio.run, coro).result()


def assert_bound(result: Mapping[str, Any], change: Mapping[str, Any]) -> None:
    """Refuse unless ``change`` is exactly the change ``result`` ALLOWed."""
    if not isinstance(result, Mapping) or result.get("decision") != "ALLOW" or result.get("ok") is not True:
        raise OrderBindingError("change was not ALLOWed")
    bound = result.get(BOUND_KEY)
    if not isinstance(bound, str) or len(bound) != 64:
        raise OrderBindingError("ALLOW carries no binding")
    if not hmac.compare_digest(order_digest(change), bound):
        raise OrderBindingError("change differs from the approved change")


__all__ = ["BOUND_KEY", "Catalogue", "GovernedOrders", "OrderBindingError", "OrderPolicy",
           "assert_bound", "order_digest"]

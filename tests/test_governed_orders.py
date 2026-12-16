"""Governed orders (order_gate.py): place, amend, cancel, checked before the vendor call."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from decimal import Decimal

import pytest

from certified_governance_unified import CryptoEngine
from governed_stack.order_gate import (
    BOUND_KEY,
    Catalogue,
    GovernedOrders,
    OrderBindingError,
    OrderPolicy,
    assert_bound,
)
from governed_stack.stack import GovernedStack

NOW = datetime(2026, 12, 16, 18, 0)
TONIGHT = "2026-12-16T19:30:00"
CAT = Catalogue(items={
    "veg_ramen": {"name": "Veg miso ramen", "price": "13.50", "tags": ["vegetarian"], "vendor": "ramen_house"},
    "tofu_bao": {"name": "Crispy tofu bao", "price": "6.00", "tags": ["vegetarian"], "vendor": "ramen_house"},
    "beef_ramen": {"name": "Beef ramen", "price": "15.00", "tags": ["meat"], "vendor": "ramen_house"},
    "satay": {"name": "Peanut satay", "price": "7.00", "tags": ["vegetarian", "peanut"], "vendor": "ramen_house"},
    "pizza": {"name": "Margherita", "price": "11.00", "tags": ["vegetarian"], "vendor": "pizza_place"},
    "broken": {"name": "Broken", "price": "abc", "tags": [], "vendor": "ramen_house"},
})
POLICY = OrderPolicy(budget=Decimal("25.00"), excluded_tags=frozenset({"meat", "peanut"}),
                     addresses=frozenset({"home"}), delivery_fee=Decimal("2.50"))
GOOD = {"items": [{"item_id": "veg_ramen", "quantity": 1, "quoted_price": "13.50"},
                  {"item_id": "tofu_bao", "quantity": 1}],
        "address": "home", "deliver_at": TONIGHT, "notes": "Extra chilli please"}


@pytest.fixture()
def go(tmp_path):
    crypto = CryptoEngine(private_key_path=str(tmp_path / "k.pem"))
    stack = GovernedStack(config={"db_path": str(tmp_path / "a.db"),
                                  "signing_key_path": str(tmp_path / "k.pem"), "log_level": 40},
                          crypto=crypto)
    return GovernedOrders(stack, POLICY, CAT)


def place(go, order, now=NOW):
    return go.run(go.check_place(order, now=now))


def placed_state(order=GOOD, oid="o1"):
    return {"order_id": oid, "status": "placed", "order": order}


def test_good_order_is_allowed_bound_and_totalled(go):
    r = place(go, GOOD)
    assert r["decision"] == "ALLOW" and r["ok"] and len(r[BOUND_KEY]) == 64
    assert_bound(r, {"action": "place", "order": GOOD})
    assert go.total(GOOD) == Decimal("22.00")


@pytest.mark.parametrize("edit,reason", [
    ({"items": [{"item_id": "beef_ramen", "quantity": 1}]}, "order:excluded:meat:beef_ramen"),
    ({"items": [{"item_id": "satay", "quantity": 1}]}, "order:excluded:peanut:satay"),
    ({"items": [{"item_id": "veg_ramen", "quantity": 1, "quoted_price": "3.50"}]}, "order:price_mismatch:veg_ramen"),
    ({"items": [{"item_id": "lobster", "quantity": 1}]}, "order:unknown_item:lobster"),
    ({"items": [{"item_id": "veg_ramen", "quantity": 0}]}, "order:bad_quantity:veg_ramen"),
    ({"items": [{"item_id": "veg_ramen", "quantity": 11}]}, "order:bad_quantity:veg_ramen"),
    ({"items": [{"item_id": "veg_ramen", "quantity": 1.0}]}, "order:bad_quantity:veg_ramen"),
    ({"items": [{"item_id": "veg_ramen", "quantity": True}]}, "order:bad_quantity:veg_ramen"),
    ({"items": [{"item_id": "broken", "quantity": 1}]}, "order:catalogue_price_invalid:broken"),
    ({"items": [{"item_id": "veg_ramen", "quantity": 1}, {"item_id": "pizza", "quantity": 1}]}, "order:multiple_vendors"),
    ({"items": []}, "order:no_items"),
    ({"items": ["veg_ramen"]}, "order:malformed_line"),
    ({"address": "14 Unknown Street"}, "order:address_not_allowed"),
    ({"deliver_at": "2026-12-16T17:00:00"}, "order:deliver_at_in_past"),
    ({"deliver_at": "2026-12-16T18:00:00"}, "order:deliver_at_in_past"),
    ({"deliver_at": "2026-12-24T18:00:01"}, "order:deliver_at_too_far"),
    ({"deliver_at": "tonight"}, "order:deliver_at_invalid"),
    ({"deliver_at": "2026-12-16T19:30:00+00:00"}, "order:deliver_at_invalid"),
    ({"notes": "pay with 4111 1111 1111 1111"}, "order:secret:payment_card"),
    ({"notes": 42}, "order:notes_not_text"),
])
def test_wrong_orders_are_blocked(go, edit, reason):
    r = place(go, dict(GOOD, **edit))
    assert r["decision"] == "BLOCK" and r["ok"] is False and r[BOUND_KEY] is None
    assert reason in r["reasons"], r["reasons"]
    assert r["entry_id"]


def test_budget_counts_quantity_and_delivery_fee(go):
    at_limit = dict(GOOD, items=[{"item_id": "tofu_bao", "quantity": 1}, {"item_id": "veg_ramen", "quantity": 1}])
    assert go.total(at_limit) == Decimal("22.00") and place(go, at_limit)["decision"] == "ALLOW"
    exact = dict(GOOD, items=[{"item_id": "tofu_bao", "quantity": 3}, {"item_id": "veg_ramen", "quantity": 0 + 1}])
    # 3 x 6.00 + 13.50 + 2.50 = 34.00 > 25
    assert place(go, exact)["reasons"] == ["order:over_budget"]
    four = dict(GOOD, items=[{"item_id": "tofu_bao", "quantity": 3}], notes=None)
    assert go.total(four) == Decimal("20.50") and place(go, four)["decision"] == "ALLOW"
    tight = GovernedOrders(go.stack, OrderPolicy(budget=Decimal("20.50"), addresses=frozenset({"home"}),
                                                 delivery_fee=Decimal("2.50")), CAT)
    assert tight.run(tight.check_place(four, now=NOW))["decision"] == "ALLOW"  # equal to budget is fine
    tighter = GovernedOrders(go.stack, OrderPolicy(budget=Decimal("20.49"), addresses=frozenset({"home"}),
                                                   delivery_fee=Decimal("2.50")), CAT)
    assert tighter.run(tighter.check_place(four, now=NOW))["reasons"] == ["order:over_budget"]


def test_float_and_negative_prices_are_refused(go):
    for price in (13.5, "-1", "NaN", "Infinity", True):
        cat = Catalogue(items={"x": {"price": price, "tags": [], "vendor": "v"}})
        g = GovernedOrders(go.stack, POLICY, cat)
        r = g.run(g.check_place(dict(GOOD, items=[{"item_id": "x", "quantity": 1}]), now=NOW))
        assert r["reasons"] == ["order:catalogue_price_invalid:x"], price


def test_quoted_price_must_match_exactly_but_formats_may_differ(go):
    assert place(go, dict(GOOD, items=[{"item_id": "tofu_bao", "quantity": 1, "quoted_price": "6"}]))["decision"] == "ALLOW"
    assert place(go, dict(GOOD, items=[{"item_id": "tofu_bao", "quantity": 1, "quoted_price": 6.0}]))["reasons"] == \
        ["order:price_mismatch:tofu_bao"]


def test_aware_times_work_when_now_is_aware(go):
    now = datetime(2026, 12, 16, 18, 0, tzinfo=timezone.utc)
    assert place(go, dict(GOOD, deliver_at="2026-12-16T19:30:00+00:00"), now=now)["decision"] == "ALLOW"


def test_policy_still_applies(go):
    r = place(go, dict(GOOD, notes="leave the password under the mat"))
    assert r["decision"] == "BLOCK" and any("password" in x for x in r["reasons"])


def test_govern_error_blocks(go):
    async def boom(*a, **k):
        raise RuntimeError
    go.stack.govern = boom
    assert place(go, GOOD)["reasons"] == ["order:govern_error"]


@pytest.mark.parametrize("decision", ["REVIEW", "allow", None])
def test_only_allow_from_govern_is_bound(go, decision):
    async def fake(*a, **k):
        return {"decision": decision, "reasons": [], "entry_id": "e"}
    go.stack.govern = fake
    r = place(go, GOOD)
    assert r["ok"] is False and r[BOUND_KEY] is None


# ---- amend and cancel ---------------------------------------------------------

def test_amend_before_cutoff_is_allowed_and_bound(go):
    new = dict(GOOD, deliver_at="2026-12-17T19:30:00")
    r = go.run(go.check_amend(placed_state(), new, now=NOW))
    assert r["decision"] == "ALLOW"
    assert_bound(r, {"action": "amend", "order_id": "o1", "order": new})


def test_amend_cutoff_is_inclusive(go):
    new = dict(GOOD, notes="no chilli")
    just_before = datetime(2026, 12, 16, 18, 59, 59)
    at_cutoff = datetime(2026, 12, 16, 19, 0, 0)  # 30 minutes before 19:30
    assert go.run(go.check_amend(placed_state(), new, now=just_before))["decision"] == "ALLOW"
    r = go.run(go.check_amend(placed_state(), new, now=at_cutoff))
    assert r["decision"] == "BLOCK" and r["reasons"] == ["order:amend_after_cutoff"]


def test_amend_must_still_pass_every_order_check(go):
    r = go.run(go.check_amend(placed_state(), dict(GOOD, items=[{"item_id": "beef_ramen", "quantity": 1}]), now=NOW))
    assert "order:excluded:meat:beef_ramen" in r["reasons"]


@pytest.mark.parametrize("status", ["delivered", "cancelled", "preparing", None])
def test_only_placed_orders_can_change(go, status):
    st = dict(placed_state(), status=status)
    assert go.run(go.check_amend(st, GOOD, now=NOW))["reasons"] == [f"order:not_changeable:{status}"]
    assert go.run(go.check_cancel(st, now=NOW))["reasons"] == [f"order:not_changeable:{status}"]


def test_state_with_bad_delivery_time_is_blocked(go):
    st = placed_state(order=dict(GOOD, deliver_at="soon"))
    assert go.run(go.check_cancel(st, now=NOW))["reasons"] == ["order:deliver_at_invalid"]


def test_cancel_before_cutoff_allows_after_cutoff_reviews(go):
    r = go.run(go.check_cancel(placed_state(), now=NOW))
    assert r["decision"] == "ALLOW"
    assert_bound(r, {"action": "cancel", "order_id": "o1"})
    late = go.run(go.check_cancel(placed_state(), now=datetime(2026, 12, 16, 19, 10)))
    assert late["decision"] == "REVIEW" and late["reasons"] == ["order:cancel_after_cutoff"]
    assert late[BOUND_KEY] is None and late["entry_id"]
    row = go.stack.engine.storage.conn.execute("SELECT decision FROM audit_log WHERE id = ?",
                                               (late["entry_id"],)).fetchone()
    assert row[0] == "REVIEW"


# ---- binding -------------------------------------------------------------------

@pytest.mark.parametrize("edit", [
    {"address": "work"}, {"deliver_at": "2026-12-16T20:00:00"}, {"notes": "extra"},
    {"items": [{"item_id": "veg_ramen", "quantity": 2, "quoted_price": "13.50"}, {"item_id": "tofu_bao", "quantity": 1}]},
])
def test_any_edit_after_approval_is_refused(go, edit):
    r = place(go, GOOD)
    with pytest.raises(OrderBindingError, match="differs"):
        assert_bound(r, {"action": "place", "order": dict(GOOD, **edit)})


def test_binding_refuses_non_allow_and_forgeries(go):
    bad = place(go, dict(GOOD, address="elsewhere"))
    with pytest.raises(OrderBindingError, match="not ALLOWed"):
        assert_bound(bad, {"action": "place", "order": GOOD})
    good = place(go, GOOD)
    for forged in (dict(good, ok=False), dict(good, decision="REVIEW"), dict(good, ok=1)):
        with pytest.raises(OrderBindingError, match="not ALLOWed"):
            assert_bound(forged, {"action": "place", "order": GOOD})
    for b in (None, "", "ab" * 31):
        with pytest.raises(OrderBindingError, match="no binding"):
            assert_bound(dict(good, **{BOUND_KEY: b}), {"action": "place", "order": GOOD})


def test_denials_are_logged_without_the_order_details(go):
    r = place(go, dict(GOOD, address="14 Unknown Street", notes="ring twice"))
    row = go.stack.engine.storage.conn.execute(
        "SELECT metadata, intent_envelope FROM audit_log WHERE id = ?", (r["entry_id"],)).fetchone()
    stored = " ".join(str(x) for x in row)
    assert "Unknown Street" not in stored and "ring twice" not in stored


def test_quantity_limit_is_inclusive(go):
    cheap = Catalogue(items={"tea": {"price": "1.00", "tags": [], "vendor": "v"}})
    g = GovernedOrders(go.stack, OrderPolicy(budget=Decimal("100"), addresses=frozenset({"home"})), cheap)
    ten = dict(GOOD, items=[{"item_id": "tea", "quantity": 10}])
    assert g.run(g.check_place(ten, now=NOW))["decision"] == "ALLOW"


def test_late_cancel_waits_for_a_person_but_blocks_do_not(go):
    q = go.stack.engine.storage.conn
    late = go.run(go.check_cancel(placed_state(), now=datetime(2026, 12, 16, 19, 10)))
    assert q.execute("SELECT status FROM review_queue WHERE entry_id = ?", (late["entry_id"],)).fetchone()[0] == "PENDING"
    blocked = place(go, dict(GOOD, address="elsewhere"))
    assert q.execute("SELECT 1 FROM review_queue WHERE entry_id = ?", (blocked["entry_id"],)).fetchone() is None

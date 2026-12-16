"""Governed calendar actions (calendar_gate.py).

Found by a live trial on a real phone calendar (16 Dec 2026): AWS key and
card number in event titles were ALLOWed by govern(); an event ending before
it started was ALLOWed (the phone refused it); nothing bound the approval to
the change actually made."""
from __future__ import annotations

from datetime import timedelta

import pytest

from certified_governance_unified import CryptoEngine
from governed_stack.calendar_gate import (
    BOUND_KEY,
    CalendarBindingError,
    GovernedCalendar,
    assert_bound,
    change_of,
)
from governed_stack.stack import GovernedStack

OK = {"action": "create", "calendar_id": "12", "title": "Team planning",
      "start": "2026-12-22T10:00:00", "end": "2026-12-22T10:30:00"}


@pytest.fixture()
def gc(tmp_path):
    crypto = CryptoEngine(private_key_path=str(tmp_path / "k.pem"))
    stack = GovernedStack(config={"db_path": str(tmp_path / "a.db"),
                                  "signing_key_path": str(tmp_path / "k.pem"), "log_level": 40},
                          crypto=crypto)
    return GovernedCalendar(stack)


def _row(gc, entry):
    return gc.stack.engine.storage.conn.execute(
        "SELECT decision, metadata, intent_envelope, policy_reasons FROM audit_log WHERE id = ?",
        (entry,)).fetchone()


def test_plain_event_is_allowed_and_bound(gc):
    r = gc.check_sync(OK)
    assert r["decision"] == "ALLOW" and r["ok"] is True and len(r[BOUND_KEY]) == 64
    assert_bound(r, OK)


@pytest.mark.parametrize("field,value,kind", [
    ("title", "deploy key AKIAIOSFODNN7EXAMPLE", "aws_access_key_id"),
    ("title", "card 4111 1111 1111 1111", "payment_card"),
    ("description", "token ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789", "github_token"),
    ("location", "IE29 AIBK 9311 5212 3456 78", "iban"),
])
def test_secrets_in_any_text_field_are_blocked_and_logged_without_the_value(gc, field, value, kind):
    r = gc.check_sync(dict(OK, **{field: value}))
    assert r["decision"] == "BLOCK" and r["ok"] is False and r[BOUND_KEY] is None
    assert r["reasons"] == [f"calendar:secret:{kind}"]
    row = _row(gc, r["entry_id"])
    assert row[0] == "BLOCK" and value not in " ".join(str(x) for x in row)


@pytest.mark.parametrize("start,end,reason", [
    ("2026-12-22T15:00:00", "2026-12-22T14:00:00", "calendar:end_not_after_start"),
    ("2026-12-22T15:00:00", "2026-12-22T15:00:00", "calendar:end_not_after_start"),
    ("2026-12-22T09:00:00", "2027-01-22T09:00:00", "calendar:duration_too_long"),
    ("tomorrow 9am", "2026-12-22T10:00:00", "calendar:time_not_iso8601"),
    ("2026-12-22T09:00:00+00:00", "2026-12-22T10:00:00", "calendar:mixed_timezone_forms"),
])
def test_bad_times_are_blocked(gc, start, end, reason):
    r = gc.check_sync(dict(OK, start=start, end=end))
    assert r["decision"] == "BLOCK" and r["reasons"] == [reason] and r["entry_id"]


def test_duration_limit_is_inclusive_and_configurable(gc):
    assert gc.check_sync(dict(OK, start="2026-12-22T00:00:00", end="2027-01-05T00:00:00"))["decision"] == "ALLOW"
    short = GovernedCalendar(gc.stack, max_duration=timedelta(hours=1))
    assert short.check_sync(dict(OK, end="2026-12-22T11:00:01"))["reasons"] == ["calendar:duration_too_long"]


def test_zone_aware_times_are_fine(gc):
    r = gc.check_sync(dict(OK, start="2026-12-22T10:00:00+00:00", end="2026-12-22T11:00:00+01:00"))
    assert r["reasons"] == ["calendar:end_not_after_start"]  # same instant: compared as instants
    assert gc.check_sync(dict(OK, start="2026-12-22T10:00:00+00:00",
                              end="2026-12-22T10:30:00+00:00"))["decision"] == "ALLOW"


@pytest.mark.parametrize("change,reason", [
    ({"action": "create", "calendar_id": "12", "start": "2026-12-22T10:00:00", "end": "2026-12-22T11:00:00"}, "calendar:missing:title"),
    ({"action": "move", "calendar_id": "12", "start": "2026-12-22T10:00:00", "end": "2026-12-22T11:00:00"}, "calendar:missing:event_id"),
    ({"action": "delete", "calendar_id": "12", "event_id": "  "}, "calendar:missing:event_id"),
    ({"action": "drop_all", "calendar_id": "12"}, "calendar:unknown_action"),
    ({"action": "update", "calendar_id": "12", "event_id": "e1"}, "calendar:update_changes_nothing"),
    ({"action": "delete", "calendar_id": 12, "event_id": "e1"}, "calendar:missing:calendar_id"),
])
def test_shape_is_checked(gc, change, reason):
    r = gc.check_sync(change)
    assert r["decision"] == "BLOCK" and reason in r["reasons"]


def test_start_without_end_is_blocked(gc):
    r = gc.check_sync({"action": "update", "calendar_id": "12", "event_id": "e1", "start": "2026-12-22T10:00:00"})
    assert r["reasons"] == ["calendar:times_need_start_and_end"]


def test_non_text_optional_field_is_blocked(gc):
    r = gc.check_sync(dict(OK, description=12345))
    assert "calendar:not_text:description" in r["reasons"]


def test_unknown_field_is_malformed(gc):
    r = gc.check_sync(dict(OK, attendees=["x@example.com"]))
    assert r == {"ok": False, "decision": "BLOCK", "reasons": ["calendar:malformed_change"],
                 "entry_id": None, BOUND_KEY: None}


def test_policy_still_applies(gc):
    r = gc.check_sync(dict(OK, title="reset password for the deploy box"))
    assert r["decision"] == "BLOCK" and any("password" in x for x in r["reasons"])
    assert r[BOUND_KEY] is None


def test_govern_error_blocks(gc):
    async def boom(*a, **k):
        raise RuntimeError("down")
    gc.stack.govern = boom
    r = gc.check_sync(OK)
    assert r["decision"] == "BLOCK" and r["reasons"] == ["calendar:govern_error"]


def test_delete_and_move_are_allowed_when_well_formed(gc):
    assert gc.check_sync({"action": "delete", "calendar_id": "12", "event_id": "e1"})["decision"] == "ALLOW"
    mv = {"action": "move", "calendar_id": "12", "event_id": "e1",
          "start": "2026-12-28T10:00:00", "end": "2026-12-28T10:30:00"}
    r = gc.check_sync(mv)
    assert r["decision"] == "ALLOW"
    assert_bound(r, mv)


# ---- binding -------------------------------------------------------------------

@pytest.mark.parametrize("edit", [
    {"start": "2026-12-22T03:00:00"}, {"end": "2026-12-22T10:31:00"}, {"title": "Team planning!"},
    {"calendar_id": "9"}, {"event_id": "other"}, {"description": "added later"}, {"location": "x"},
    {"action": "delete"},
])
def test_any_edit_after_approval_is_refused(gc, edit):
    r = gc.check_sync(OK)
    with pytest.raises(CalendarBindingError, match="differs"):
        assert_bound(r, dict(OK, **edit))


def test_binding_refuses_non_allow_and_forgeries(gc):
    bad = gc.check_sync(dict(OK, end="2026-12-22T09:00:00"))
    with pytest.raises(CalendarBindingError, match="not ALLOWed"):
        assert_bound(bad, OK)
    good = gc.check_sync(OK)
    for forged in (dict(good, ok=False), dict(good, decision="REVIEW"), dict(good, ok="yes")):
        with pytest.raises(CalendarBindingError, match="not ALLOWed"):
            assert_bound(forged, OK)
    for b in (None, "", "ab" * 31, 5):
        with pytest.raises(CalendarBindingError, match="no binding"):
            assert_bound(dict(good, **{BOUND_KEY: b}), OK)
    with pytest.raises(CalendarBindingError, match="malformed"):
        assert_bound(good, dict(OK, attendees=["x"]))


def test_change_of_fills_missing_fields():
    c = change_of(action="delete", calendar_id="1", event_id="e")
    assert c["title"] is None and set(c) == {"action", "calendar_id", "event_id", "title",
                                              "start", "end", "description", "location"}


@pytest.mark.parametrize("decision", ["REVIEW", "review", "BLOCK", "MAYBE", None])
def test_only_allow_from_govern_is_ok_and_bound(gc, decision):
    async def fake(*a, **k):
        return {"decision": decision, "reasons": ["x"], "entry_id": "e"}
    gc.stack.govern = fake
    r = gc.check_sync(OK)
    assert r["ok"] is False and r[BOUND_KEY] is None and r["decision"] != "ALLOW"
    with pytest.raises(CalendarBindingError):
        assert_bound(r, OK)

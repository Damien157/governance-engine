"""SEND_BOUNCED: a committed send the provider later reported undeliverable.

Found by a live trial (16 Dec 2026): mail to haven-trial@example.invalid was
accepted by Gmail (committed) and bounced one second later with NXDOMAIN; the
ledger still showed it as committed and nothing more."""
from __future__ import annotations

import copy

import pytest

from governed_stack.send_ledger import classify_bounce, verify_two_phase_audit_log
from tests.test_send_ledger_extra import _intent, keyed  # noqa: F401  (fixture)
from tests.test_send_ledger_two_phase import SignedLedgerBuilder

GMAIL_NXDOMAIN = (
    "Address not found Your message wasn't delivered to haven-trial@example.invalid because "
    "the domain example.invalid couldn't be found. The response was: DNS Error: DNS type 'mx' "
    "lookup of example.invalid responded with code NXDOMAIN Domain name not found: example.invalid"
)


def _bounce(b, intent, commit, kind="hard", code="NXDOMAIN", **over):
    fields = {"event_type": "SEND_BOUNCED", "intent_id": intent["intent_id"],
              "intent_entry_hash": intent["entry_hash"], "commit_entry_hash": commit["entry_hash"],
              "provider": "gmail", "bounce": {"kind": kind, "code": code}}
    fields.update(over)
    return b.append(fields)


def _committed():
    b = SignedLedgerBuilder()
    i = b.append_intent("i1")
    c = b.append_commit(i, message_id="1a27ed03eac824b0", thread_id="1a27ed03eac824b0")
    return b, i, c


def test_bounce_after_commit_is_reported_and_log_stays_ok():
    b, i, c = _committed()
    i2 = b.append_intent("i2")
    b.append_commit(i2, message_id="m2")
    _bounce(b, i, c)
    r = verify_two_phase_audit_log(b.entries, b.verify_fn)
    assert r.ok and r.error is None
    assert [x["intent_id"] for x in r.committed_sends] == ["i1", "i2"]  # committed is unchanged
    assert r.bounced_sends == [{"intent_id": "i1", "commit_seq": 2, "bounce_seq": 5,
                                "message_id": "1a27ed03eac824b0", "kind": "hard", "code": "NXDOMAIN"}]
    assert [x["intent_id"] for x in r.delivered_sends] == ["i2"]


def test_bounce_does_not_settle_a_dangling_intent():
    b = SignedLedgerBuilder()
    i = b.append_intent("i1")
    b.append({"event_type": "SEND_BOUNCED", "intent_id": "i1", "intent_entry_hash": i["entry_hash"],
              "commit_entry_hash": "sha256:" + "0" * 64, "bounce": {"kind": "hard"}})
    assert verify_two_phase_audit_log(b.entries, b.verify_fn).error == "bounce without commit for i1"


def test_bounce_of_a_failed_send_is_rejected():
    b = SignedLedgerBuilder()
    i = b.append_intent("i1")
    f = b.append_failed(i)
    _bounce(b, i, f)
    assert verify_two_phase_audit_log(b.entries, b.verify_fn).error == "bounce without commit for i1"


def test_orphan_bounce():
    b = SignedLedgerBuilder()
    b.append({"event_type": "SEND_BOUNCED", "intent_id": "ghost", "bounce": {"kind": "hard"}})
    assert verify_two_phase_audit_log(b.entries, b.verify_fn).error == "orphan SEND_BOUNCED for intent ghost"


def test_double_bounce_is_rejected():
    b, i, c = _committed()
    _bounce(b, i, c)
    _bounce(b, i, c, kind="soft")
    assert verify_two_phase_audit_log(b.entries, b.verify_fn).error == "double bounce for intent i1"


def test_bounce_must_name_the_right_commit_and_intent():
    b, i, c = _committed()
    _bounce(b, i, c, commit_entry_hash="sha256:" + "e" * 64)
    assert verify_two_phase_audit_log(b.entries, b.verify_fn).error == "commit_entry_hash mismatch for i1"
    b, i, c = _committed()
    _bounce(b, i, c, intent_entry_hash="sha256:" + "e" * 64)
    assert verify_two_phase_audit_log(b.entries, b.verify_fn).error == "intent_entry_hash mismatch for i1"


@pytest.mark.parametrize("bounce", [None, {}, {"kind": "HARD"}, {"kind": "maybe"}, "hard"])
def test_bounce_kind_must_be_hard_or_soft(bounce):
    b, i, c = _committed()
    _bounce(b, i, c, bounce=bounce)
    assert verify_two_phase_audit_log(b.entries, b.verify_fn).error == "bounce without valid kind for i1"


def test_commit_after_bounce_is_still_double_settlement():
    b, i, c = _committed()
    _bounce(b, i, c)
    b.append_commit(i, message_id="again")
    assert verify_two_phase_audit_log(b.entries, b.verify_fn).error == "double settlement for intent i1"


def test_tampered_bounce_is_caught_by_the_chain():
    b, i, c = _committed()
    _bounce(b, i, c)
    e = copy.deepcopy(b.entries)
    e[2]["bounce"]["kind"] = "soft"
    assert verify_two_phase_audit_log(e, b.verify_fn).error == "entry_hash mismatch at seq 3"


def test_hard_failure_reports_no_bounces():
    b, i, c = _committed()
    _bounce(b, i, c)
    b.append({"event_type": "NOPE", "intent_id": "x"})
    r = verify_two_phase_audit_log(b.entries, b.verify_fn)
    assert not r.ok and r.bounced_sends == [] and r.delivered_sends == []


def test_dangling_report_keeps_bounces():
    b, i, c = _committed()
    _bounce(b, i, c)
    b.append_intent("i2")
    r = verify_two_phase_audit_log(b.entries, b.verify_fn)
    assert r.dangling_intents == ["i2"] and len(r.bounced_sends) == 1


# ---- classify_bounce ----------------------------------------------------------

@pytest.mark.parametrize("text,kind,code", [
    (GMAIL_NXDOMAIN, "hard", "NXDOMAIN"),
    ("550 5.1.1 The email account that you tried to reach does not exist.", "hard", "5.1.1"),
    ("452 4.2.2 The recipient's inbox is out of storage space.", "soft", "4.2.2"),
    ("421 4.7.0 Try again later", "soft", "4.7.0"),
    ("Delivery incomplete: message delayed", "soft", None),
    ("Address not found", "hard", None),
    ("Version 5.1.1.4 released", "soft", None),       # not a status code
    ("", "soft", None),
])
def test_classify_bounce(text, kind, code):
    assert classify_bounce(text) == {"kind": kind, "code": code}


def test_classify_non_string_is_soft():
    assert classify_bounce(None) == {"kind": "soft", "code": None}  # type: ignore[arg-type]


def test_status_code_beats_phrase():
    assert classify_bounce("address not found 4.4.1 retrying")["kind"] == "soft"


# ---- writer -------------------------------------------------------------------

def test_writer_bounce_round_trip_and_thread_matching(keyed):  # noqa: F811
    led, verify, _, path = keyed
    _intent(led, "a")
    led.commit("a", provider="gmail", message_id="m1", thread_id="t1")
    _intent(led, "b")
    led.commit("b", provider="gmail", message_id="m2", thread_id="t2")
    assert led.commit_for_thread("t2") == "b" and led.commit_for_thread("zz") is None
    assert led.commit_for_thread("") is None
    led.bounce("b", provider="gmail", kind="hard", code="NXDOMAIN", notice_message_id="n1")
    r = verify_two_phase_audit_log(led.load(path), verify)
    assert r.ok and [x["intent_id"] for x in r.bounced_sends] == ["b"]
    assert [x["intent_id"] for x in r.delivered_sends] == ["a"]


def test_writer_thread_match_refuses_ambiguity(keyed):  # noqa: F811
    led, _, _, _ = keyed
    for iid in ("a", "b"):
        _intent(led, iid)
        led.commit(iid, provider="gmail", message_id="m" + iid, thread_id="same")
    assert led.commit_for_thread("same") is None


def test_writer_refuses_bad_bounces(keyed):  # noqa: F811
    led, _, _, _ = keyed
    _intent(led, "a")
    with pytest.raises(ValueError, match="no commit"):
        led.bounce("a", provider="gmail", kind="hard")
    led.fail("a", provider="gmail", code="X")
    with pytest.raises(ValueError, match="no commit"):
        led.bounce("a", provider="gmail", kind="hard")
    _intent(led, "b")
    led.commit("b", provider="gmail", message_id="m")
    with pytest.raises(ValueError, match="kind"):
        led.bounce("b", provider="gmail", kind="permanent")
    led.bounce("b", provider="gmail", kind="soft")
    with pytest.raises(ValueError, match="already bounced"):
        led.bounce("b", provider="gmail", kind="hard")
    with pytest.raises(KeyError):
        led.bounce("nope", provider="gmail", kind="hard")


def test_soft_bounce_kind_and_code_are_reported():
    b, i, c = _committed()
    _bounce(b, i, c, kind="soft", code="4.2.2")
    r = verify_two_phase_audit_log(b.entries, b.verify_fn)
    assert r.bounced_sends[0]["kind"] == "soft" and r.bounced_sends[0]["code"] == "4.2.2"


def test_nxdomain_named_over_status_code():
    assert classify_bounce("550 5.1.2 NXDOMAIN bad destination") == {"kind": "hard", "code": "NXDOMAIN"}


@pytest.mark.parametrize("text", ["release 15.1.1", "ref 5.1.10.2", "v1.5.1.1"])
def test_status_codes_inside_longer_numbers_are_ignored(text):
    assert classify_bounce(text) == {"kind": "soft", "code": None}


def test_empty_thread_id_never_matches(keyed):  # noqa: F811
    led, _, _, _ = keyed
    _intent(led, "a")
    led.commit("a", provider="gmail", message_id="m1", thread_id="")
    assert led.commit_for_thread("") is None

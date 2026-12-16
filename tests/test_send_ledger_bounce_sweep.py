"""bounce_sweep: provider bounce notices matched to committed sends.

Live case (16 Dec 2026): Gmail bounced a message to example.invalid one
second after accepting it, in the same thread; it was matched by hand."""
from __future__ import annotations

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from governed_stack.bounce_sweep import sweep
from governed_stack.send_ledger import SendLedger, verify_two_phase_audit_log

NXDOMAIN = ("Address not found Your message wasn't delivered to x@example.invalid because the domain "
            "example.invalid couldn't be found. DNS Error: ... NXDOMAIN")
DSN = "Mail Delivery Subsystem <mailer-daemon@googlemail.com>"


@pytest.fixture()
def led(tmp_path):
    sk = Ed25519PrivateKey.generate()
    pk = sk.public_key()
    ledger = SendLedger(tmp_path / "s.jsonl", sk.sign)

    def verify(m, s):
        try:
            pk.verify(s, m)
            return True
        except Exception:
            return False
    for iid, thread in (("a", "t-a"), ("b", "t-b")):
        ledger.intent(iid, decision="ALLOW", payload_digest="sha256:" + "1" * 64,
                      policy_digest="sha256:" + "2" * 64, sender="me@example.com",
                      recipients=["you@example.com"], subject="s")
        ledger.commit(iid, provider="gmail", message_id="m-" + iid, thread_id=thread)
    ledger.verify = verify  # type: ignore[attr-defined]
    return ledger


def notice(thread="t-b", nid="n1", sender=DSN, text=NXDOMAIN):
    return {"message_id": nid, "thread_id": thread, "sender": sender, "text": text}


def test_bounce_notice_is_recorded_and_ledger_verifies(led):
    rep = sweep(led, [notice()])
    assert rep.recorded == [{"intent_id": "b", "notice_message_id": "n1", "kind": "hard", "code": "NXDOMAIN"}]
    assert rep.skipped == []
    r = verify_two_phase_audit_log(led.load(led.path), led.verify)
    assert r.ok and [x["intent_id"] for x in r.bounced_sends] == ["b"]
    assert [x["intent_id"] for x in r.delivered_sends] == ["a"]
    assert "Address not found" not in led.path.read_text()
    entry = [e for e in led.load(led.path) if e["event_type"] == "SEND_BOUNCED"][0]
    assert entry["bounce"] == {"kind": "hard", "code": "NXDOMAIN", "notice_message_id": "n1"}
    assert r.bounced_sends[0]["code"] == "NXDOMAIN"


def test_sweep_is_idempotent(led):
    sweep(led, [notice()])
    rep = sweep(led, [notice(nid="n2")])
    assert rep.recorded == [] and rep.skipped == [{"notice_message_id": "n2", "reason": "already_bounced"}]


def test_same_notice_twice_in_one_sweep_records_once(led):
    rep = sweep(led, [notice(), notice()])
    assert len(rep.recorded) == 1 and rep.skipped[0]["reason"] == "already_bounced"


@pytest.mark.parametrize("sender", [
    "accounts@vendor.example", "mailer-daemon@googlemail.com.evil.example",
    "Mail Delivery Subsystem <mailer-daemon@evil.example>", "", None, 42])
def test_only_the_provider_bounce_system_counts(led, sender):
    rep = sweep(led, [notice(sender=sender)])
    assert rep.recorded == [] and rep.skipped[0]["reason"] == "sender_not_a_bounce_system"


def test_sender_match_ignores_case_and_display_name(led):
    assert sweep(led, [notice(sender="MAILER-DAEMON@GoogleMail.com")]).recorded


def test_custom_dsn_senders(led):
    rep = sweep(led, [notice(sender="postmaster@corp.example")], dsn_senders=frozenset({"PostMaster@corp.example"}))
    assert rep.recorded


@pytest.mark.parametrize("thread,reason", [("t-zzz", "no_single_committed_send_in_thread"),
                                           ("", "no_thread"), (None, "no_thread")])
def test_unknown_or_missing_thread_is_skipped(led, thread, reason):
    assert sweep(led, [notice(thread=thread)]).skipped[0]["reason"] == reason


def test_ambiguous_thread_is_skipped(led):
    led.intent("c", decision="ALLOW", payload_digest="sha256:" + "1" * 64, policy_digest="sha256:" + "2" * 64,
               sender="me@example.com", recipients=["you@example.com"], subject="s")
    led.commit("c", provider="gmail", message_id="m-c", thread_id="t-b")
    assert sweep(led, [notice()]).skipped[0]["reason"] == "no_single_committed_send_in_thread"


@pytest.mark.parametrize("bad", [None, "x", {"thread_id": "t-b", "sender": DSN}, {"message_id": "", "thread_id": "t-b"}])
def test_malformed_notices_are_skipped(led, bad):
    assert sweep(led, [bad]).skipped[0]["reason"] == "malformed_notice"


def test_soft_bounce_and_unreadable_text(led):
    rep = sweep(led, [notice(text="452 4.2.2 mailbox full"), notice(thread="t-a", nid="n9", text=None)])
    assert [(r["intent_id"], r["kind"], r["code"]) for r in rep.recorded] == [("b", "soft", "4.2.2"), ("a", "soft", None)]


def test_skips_and_records_mix_in_order(led):
    rep = sweep(led, [notice(sender="x@y.example", nid="n0"), notice(), notice(thread="t-a", nid="n3")])
    assert [r["notice_message_id"] for r in rep.recorded] == ["n1", "n3"]
    assert [s["notice_message_id"] for s in rep.skipped] == ["n0"]

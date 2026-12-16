"""Send receipts: a signed row tying a sent message to the ALLOW behind it."""
from __future__ import annotations

import json

import pytest
from certified_governance_unified import CryptoEngine

from governed_stack.mail import GovernedMail, ReceiptRefused
from governed_stack.stack import GovernedStack

BODY = "Quarterly notes attached below. Nothing urgent."


@pytest.fixture()
def gm(tmp_path):
    crypto = CryptoEngine(private_key_path=str(tmp_path / "k.pem"))
    stack = GovernedStack(config={"db_path": str(tmp_path / "a.db"),
                                  "signing_key_path": str(tmp_path / "k.pem"), "log_level": 40},
                          crypto=crypto)
    return GovernedMail(stack)


def _allow(gm):
    r = gm.check_sync(to=["me@example.com"], subject="Notes", body=BODY, user="agent", role="user")
    assert r["decision"] == "ALLOW", r
    return r


def _row(gm, rid):
    return gm.stack.engine.storage.conn.execute(
        "SELECT decision, result, metadata, intent_envelope, policy_reasons FROM audit_log WHERE id = ?",
        (rid,)).fetchone()


def test_receipt_links_send_to_approval(gm):
    r = _allow(gm)
    rid = gm.record_sent(r, provider="gmail", message_id="1a27ba51d8ca4d14", thread_id="t1")
    dec, res, meta, intent, _ = _row(gm, rid)
    meta = json.loads(meta)
    assert dec == "ALLOW" and res == "governed_mail:sent"
    assert meta["approval_entry_id"] == r["entry_id"]
    assert meta["message_id"] == "1a27ba51d8ca4d14" and meta["provider"] == "gmail"
    assert meta["thread_id"] == "t1" and meta["recipient_count"] == 1
    assert meta["scanned_content_sha256"] == r["scanned_content_sha256"]
    stored = " ".join(str(x) for x in _row(gm, rid))
    assert BODY not in stored and "me@example.com" not in stored and "Notes" not in stored
    v = gm.stack.engine.storage.verify_chain()
    assert v["valid"] is True


def test_one_receipt_per_approval(gm):
    r = _allow(gm)
    gm.record_sent(r, provider="gmail", message_id="m1")
    with pytest.raises(ReceiptRefused, match="already"):
        gm.record_sent(r, provider="gmail", message_id="m2")


def test_two_approvals_get_two_receipts(gm):
    a = _allow(gm)
    b = gm.check_sync(to=["me@example.com"], subject="Notes 2", body=BODY, user="agent", role="user")
    assert b["decision"] == "ALLOW" and a["entry_id"] != b["entry_id"]
    gm.record_sent(a, provider="gmail", message_id="m1")
    gm.record_sent(b, provider="gmail", message_id="m2")


def test_content_changed_after_approval_is_refused(gm):
    r = dict(_allow(gm))
    r["body"] = BODY + " PS: wire the money."
    with pytest.raises(ReceiptRefused, match="differs"):
        gm.record_sent(r, provider="gmail", message_id="m1")


def test_blocked_result_gets_no_receipt(gm):
    r = gm.check_sync(to=["me@example.com"], subject="k", body="AKIAIOSFODNN7EXAMPLE")
    assert r["decision"] == "BLOCK"
    with pytest.raises(ReceiptRefused):
        gm.record_sent(r, provider="gmail", message_id="m1")


def test_forged_allow_is_refused(gm):
    r = dict(_allow(gm))
    r["ok"] = False
    with pytest.raises(ReceiptRefused):
        gm.record_sent(r, provider="gmail", message_id="m1")


def test_entry_id_that_is_not_an_allow_row_is_refused(gm):
    blocked = gm.check_sync(to=["me@example.com"], subject="k", body="AKIAIOSFODNN7EXAMPLE")
    r = dict(_allow(gm))
    r["entry_id"] = blocked["entry_id"]
    with pytest.raises(ReceiptRefused, match="not an ALLOW"):
        gm.record_sent(r, provider="gmail", message_id="m1")
    r["entry_id"] = "no-such-entry"
    with pytest.raises(ReceiptRefused, match="not an ALLOW"):
        gm.record_sent(r, provider="gmail", message_id="m1")


@pytest.mark.parametrize("kw", [{"provider": "", "message_id": "m"},
                                {"provider": "gmail", "message_id": "  "},
                                {"provider": "gmail", "message_id": None},
                                {"provider": "gmail", "message_id": "m", "thread_id": 7}])
def test_bad_arguments_are_refused(gm, kw):
    with pytest.raises(ReceiptRefused):
        gm.record_sent(_allow(gm), **kw)


def test_missing_entry_id_is_refused(gm):
    r = dict(_allow(gm))
    r["entry_id"] = None
    with pytest.raises(ReceiptRefused, match="entry id"):
        gm.record_sent(r, provider="gmail", message_id="m")


def test_receipts_do_not_disturb_decision_replay(gm):
    r = _allow(gm)
    gm.record_sent(r, provider="gmail", message_id="m1")
    rep = gm.stack.engine.storage.replay_decisions()
    assert rep["valid"] is True and not rep.get("looser")


def test_identical_resend_reusing_a_cached_approval_gets_no_second_receipt(gm):
    # The engine's decision cache hands back the same ALLOW row for an
    # identical message; one approval covers one send, so the resend is refused.
    a = _allow(gm)
    gm.record_sent(a, provider="gmail", message_id="m1")
    b = _allow(gm)
    if b["entry_id"] == a["entry_id"]:
        with pytest.raises(ReceiptRefused, match="already"):
            gm.record_sent(b, provider="gmail", message_id="m2")


def test_ok_flag_without_allow_decision_is_refused(gm):
    r = dict(_allow(gm))
    r["decision"] = "REVIEW"
    with pytest.raises(ReceiptRefused, match="ALLOW"):
        gm.record_sent(r, provider="gmail", message_id="m1")

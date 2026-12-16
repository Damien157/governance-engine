"""An attachment over the scan limit is held (REVIEW) and the sender is told why.

Found by a live trial (16 Dec 2026): a 26 MB attachment came back as REVIEW
mail:attachment_not_scannable, the same reason as a corrupt file, with
nothing telling the sender to share it as a link instead."""
from __future__ import annotations

import pytest

from certified_governance_unified import CryptoEngine
from governed_stack import mail_bio
from governed_stack.mail import GovernedMail, ReceiptRefused
from governed_stack.mail_bio import (
    REMEDY_SHARE_AS_LINK,
    AttachmentNotScannable,
    AttachmentTooLarge,
    mail_bio_check,
)
from governed_stack.stack import GovernedStack

LIMIT = mail_bio._MAX_ATTACHMENT_BYTES


@pytest.fixture()
def gm(tmp_path):
    crypto = CryptoEngine(private_key_path=str(tmp_path / "k.pem"))
    stack = GovernedStack(config={"db_path": str(tmp_path / "a.db"),
                                  "signing_key_path": str(tmp_path / "k.pem"), "log_level": 40},
                          crypto=crypto)
    return GovernedMail(stack)


BIG_BYTES = b"filler line\n" * (LIMIT // 12 + 1)          # just over the limit
BIG_TEXT = "filler line\n" * (LIMIT // 12 + 1)


@pytest.mark.parametrize("att", [
    BIG_BYTES,
    {"filename": "big.txt", "content": BIG_BYTES},
    BIG_TEXT,
    {"name": "big.txt", "text": BIG_TEXT},
], ids=["bytes", "dict-bytes", "str", "dict-str"])
def test_oversize_is_held_with_reason_and_remedy(gm, att):
    r = gm.check_sync(to=["me@example.com"], subject="Report", body="See attached.",
                      attachments=[att])
    assert r["decision"] == "REVIEW" and r["ok"] is False and r["blocked_send"] is True
    assert "mail:attachment_too_large" in r["reasons"]
    assert "mail:attachment_not_scannable" not in r["reasons"]
    rem = r["remedy"]
    assert rem["code"] == REMEDY_SHARE_AS_LINK and rem["limit_bytes"] == LIMIT
    assert "link" in rem["message"] and "10 MB" in rem["message"]
    assert r["entry_id"]  # the hold is in the signed log
    with pytest.raises(ReceiptRefused):
        gm.record_sent(r, provider="gmail", message_id="m")


def test_one_oversize_attachment_among_small_ones_holds_the_mail(gm):
    r = gm.check_sync(to=["me@example.com"], subject="Report", body="See attached.",
                      attachments=["small note", BIG_BYTES])
    assert r["decision"] == "REVIEW" and "mail:attachment_too_large" in r["reasons"]


def test_unreadable_but_small_keeps_the_old_reason_and_no_remedy(gm):
    r = gm.check_sync(to=["me@example.com"], subject="x", body="See attached.",
                      attachments=[b"\x00\x01binary"])
    assert r["decision"] == "REVIEW"
    assert "mail:attachment_not_scannable" in r["reasons"] and r["remedy"] is None


def test_limit_is_inclusive_for_bytes_and_text():
    ok_bytes = b"a" * LIMIT
    assert mail_bio._decode_bytes(ok_bytes) == "a" * LIMIT
    assert mail_bio._as_text("a" * LIMIT, "content") == "a" * LIMIT
    with pytest.raises(AttachmentTooLarge):
        mail_bio._decode_bytes(ok_bytes + b"a")
    with pytest.raises(AttachmentTooLarge):
        mail_bio._as_text("a" * (LIMIT + 1), "content")


def test_text_limit_counts_utf8_bytes_not_characters():
    text = "é" * (LIMIT // 2 + 1)  # under the limit in characters, over in UTF-8 bytes
    assert len(text) < LIMIT
    with pytest.raises(AttachmentTooLarge):
        mail_bio._as_text(text, "content")


def test_too_large_is_still_unscannable():
    assert issubclass(AttachmentTooLarge, AttachmentNotScannable)


def test_shared_check_carries_reason_and_remedy_for_every_mail_path():
    out = mail_bio_check("x", "See attached.", attachments=[BIG_BYTES], reason_prefix="seal")
    assert out["decision"] == "REVIEW"
    assert out["reasons"] == ["seal:bio_seal", "seal:attachment_too_large"]
    assert out["remedy"]["code"] == REMEDY_SHARE_AS_LINK


def test_audit_row_holds_no_attachment_content(gm):
    r = gm.check_sync(to=["me@example.com"], subject="Report", body="See attached.",
                      attachments=[BIG_BYTES])
    row = gm.stack.engine.storage.conn.execute(
        "SELECT metadata, intent_envelope, policy_reasons FROM audit_log WHERE id = ?",
        (r["entry_id"],)).fetchone()
    stored = " ".join(str(x) for x in row)
    assert "filler line" not in stored and "attachment_too_large" in stored


def test_remedy_code_is_a_stable_contract():
    # Callers branch on this string; changing it is a breaking change.
    assert REMEDY_SHARE_AS_LINK == "share_as_link"

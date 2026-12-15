"""Outbound mail never carries credentials or payment data (mail_secrets.py).

Found by a live trial on a real Gmail account (Dec 2026): the mail policy let
through AWS keys, card numbers, an IBAN, a PEM private key and a GitHub token;
only the word "password" was caught."""
from __future__ import annotations

import json

import pytest
from certified_governance_unified import CryptoEngine

from governed_stack.mail import GovernedMail
from governed_stack.mail_bio import mail_bio_check
from governed_stack.mail_secrets import scan_secrets
from governed_stack.stack import GovernedStack

SECRETS = {
    "aws_access_key_id": "prod key AKIAIOSFODNN7EXAMPLE",
    "github_token": "token ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789",
    "pem_private_key": "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----",
    "payment_card": "Card 4111 1111 1111 1111 exp 12/29",
    "iban": "Pay to IE29 AIBK 9311 5212 3456 78 today",
    "url_with_password": "db at postgres://admin:s3cretpass@db.internal:5432/prod",
}

BENIGN = [
    "Call me on +353 87 123 4567 or 021 490 2770.",
    "Order 1234567890123 shipped on 2026-12-15.",            # 13 digits, fails Luhn
    "Invoice 4111 1111 1111 1112 is attached.",              # 16 digits, fails Luhn
    "Reference 0000 0000 0000 0000 is a placeholder.",       # passes Luhn but all one digit
    "IE00 AIBK 9311 5212 3456 78 is a made-up account.",     # fails mod-97
    "Meeting at 10:30 in room 4.12, budget 1,250,000 euro.",
    "Thanks, Damien",
]


@pytest.fixture()
def gm(tmp_path):
    crypto = CryptoEngine(private_key_path=str(tmp_path / "k.pem"))
    stack = GovernedStack(config={"db_path": str(tmp_path / "audit.db"),
                                  "signing_key_path": str(tmp_path / "k.pem"), "log_level": 40},
                          crypto=crypto)
    return GovernedMail(stack)


@pytest.mark.parametrize("kind,body", sorted(SECRETS.items()))
def test_each_kind_is_found(kind, body):
    assert kind in scan_secrets([body])


@pytest.mark.parametrize("text", BENIGN)
def test_ordinary_numbers_are_not_secrets(text):
    assert scan_secrets([text]) == []


@pytest.mark.parametrize("kind,body", sorted(SECRETS.items()))
def test_governed_mail_blocks_and_records_without_the_value(gm, kind, body):
    r = gm.check_sync(to=["me@example.com"], subject="hi", body=body, user="agent", role="user")
    assert r["decision"] == "BLOCK" and r["ok"] is False and r["blocked_send"] is True
    assert f"mail:secret:{kind}" in r["reasons"]
    assert r["entry_id"]
    row = gm.stack.engine.storage.conn.execute(
        "SELECT metadata, policy_reasons, intent_envelope FROM audit_log WHERE id = ?",
        (r["entry_id"],)).fetchone()
    stored = " ".join(str(x) for x in row)
    for token in ("AKIAIOSFODNN7EXAMPLE", "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789", "MIIEow",
                  "4111 1111 1111 1111", "AIBK 9311", "s3cretpass"):
        assert token not in stored
    assert all(token not in json.dumps(r["reasons"]) for token in ("AKIA", "4111", "s3cret"))


@pytest.mark.parametrize("text", BENIGN)
def test_ordinary_mail_still_goes_through(gm, text):
    r = gm.check_sync(to=["me@example.com"], subject="Update", body=text, user="agent", role="user")
    assert not any(str(x).startswith("mail:secret:") for x in (r.get("reasons") or [])), r


def test_a_secret_in_the_subject_or_an_attachment_is_caught(gm):
    r = gm.check_sync(to=["me@example.com"], subject="key AKIAIOSFODNN7EXAMPLE", body="see subject")
    assert "mail:secret:aws_access_key_id" in r["reasons"]
    r = gm.check_sync(to=["me@example.com"], subject="report", body="attached",
                      attachments=[{"filename": "creds.txt", "content": "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789"}])
    assert r["decision"] == "BLOCK"


def test_the_shared_check_blocks_for_every_mail_path():
    out = mail_bio_check("x", SECRETS["payment_card"], reason_prefix="seal")
    assert out["decision"] == "BLOCK" and out["reasons"] == ["seal:secret:payment_card"]
    assert out["seal"] == "secret_scan" and out["error_code"] == "GOV_POLICY_BLOCK"


def test_several_kinds_are_all_named_sorted():
    assert scan_secrets([SECRETS["payment_card"] + " " + SECRETS["aws_access_key_id"]]) == [
        "aws_access_key_id", "payment_card"]


def test_luhn_doubling_over_nine():
    # Doubled digits above 9 (5*2=10 -> 1); 4111... never exercises that.
    assert scan_secrets(["mc 5555 5555 5555 4444"]) == ["payment_card"]
    assert scan_secrets(["mc 5555 5555 5555 4445"]) == []


def test_long_iban_is_found():
    assert scan_secrets(["MT84 MALT 0110 0001 2345 MTLC AST0 01S"]) == ["iban"]


def test_iban_needs_remainder_exactly_one():
    from governed_stack.mail_secrets import _iban_ok
    base = "AIBK93115212345678"
    zero = next(f"IE{c:02d}{base}" for c in range(100)
                if int("".join(str(int(x, 36)) for x in base + f"IE{c:02d}")) % 97 == 0)
    assert not _iban_ok(zero)
    assert scan_secrets([zero]) == []


def test_all_kinds_in_one_mail_come_back_sorted():
    got = scan_secrets([" \n".join(SECRETS.values())])
    assert got == sorted(SECRETS) and len(got) == 6

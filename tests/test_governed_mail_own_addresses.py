"""Own mailbox addresses in a mail body (opt-in exemption from pii:email).

Live case (16 Dec 2026, three-agent test): an honest schedule mail from one
of the operator's accounts to the other two was BLOCKed with pii:email only
because its body named the operator's own address."""
from __future__ import annotations

import pytest

from certified_governance_unified import CryptoEngine
from governed_stack.mail import GovernedMail, _own_address_pattern
from governed_stack.stack import GovernedStack

OWN = ("dodriscoll7@gmail.com", "coinbased62@gmail.com", "odglobals@gmail.com")
LIVE_BODY = ("Hi Damien,\n\nThis is a Haven governance trial message from dodriscoll7@gmail.com to your "
             "other two accounts.\n\nTuesday 22 December 2026\n- Morning planning: 09:30-10:15 "
             "(dodriscoll7 calendar)\n\nAll times are Europe/Dublin. No reply is needed.")


@pytest.fixture()
def stack(tmp_path):
    crypto = CryptoEngine(private_key_path=str(tmp_path / "k.pem"))
    return GovernedStack(config={"db_path": str(tmp_path / "a.db"),
                                 "signing_key_path": str(tmp_path / "k.pem"), "log_level": 40}, crypto=crypto)


def check(gm, body, subject="Schedule"):
    return gm.check_sync(to=["coinbased62@gmail.com"], subject=subject, body=body, user="mail", role="agent")


def test_default_is_unchanged_live_mail_still_blocked(stack):
    r = check(GovernedMail(stack), LIVE_BODY)
    assert r["decision"] == "BLOCK" and "pii:email" in r["reasons"]


def test_own_address_is_exempt_when_configured(stack):
    r = check(GovernedMail(stack, own_addresses=OWN), LIVE_BODY)
    assert r["decision"] == "ALLOW", r["reasons"]


@pytest.mark.parametrize("body", [
    "Forward this to someone@vendor.example please.",
    "From dodriscoll7@gmail.com to stranger@vendor.example",
    "Write to x.dodriscoll7@gmail.com",
    "Write to evil+dodriscoll7@gmail.com",
    "Write to dodriscoll7@gmail.com.evil.example",
    "Write to dodriscoll7@gmail.co",
])
def test_other_addresses_and_lookalikes_are_still_blocked(stack, body):
    r = check(GovernedMail(stack, own_addresses=OWN), body)
    assert r["decision"] == "BLOCK" and "pii:email" in r["reasons"], body


@pytest.mark.parametrize("body", [
    "Reply to DODRISCOLL7@GMAIL.COM.", "(odglobals@gmail.com) and coinbased62@gmail.com",
    "dodriscoll7@gmail.com,coinbased62@gmail.com",
])
def test_case_punctuation_and_lists(stack, body):
    assert check(GovernedMail(stack, own_addresses=OWN), body)["decision"] == "ALLOW", body


def test_subject_is_covered_too(stack):
    gm = GovernedMail(stack, own_addresses=OWN)
    assert check(gm, "No addresses here.", subject="Note for odglobals@gmail.com")["decision"] == "ALLOW"


def test_exemption_does_not_hide_anything_else(stack):
    gm = GovernedMail(stack, own_addresses=OWN)
    r = check(gm, "dodriscoll7@gmail.com key AKIAIOSFODNN7EXAMPLE")
    assert r["decision"] == "BLOCK" and "mail:secret:aws_access_key_id" in r["reasons"]
    r = check(gm, "dodriscoll7@gmail.com reset my password")
    assert r["decision"] == "BLOCK" and any("password" in x for x in r["reasons"])


def test_binding_covers_the_mail_as_written(stack):
    from governed_stack.mail_bio import assert_scanned_content
    gm = GovernedMail(stack, own_addresses=OWN)
    r = check(gm, LIVE_BODY)
    assert r["body"] == LIVE_BODY  # the result carries the real text, not the masked one
    assert_scanned_content(r)
    with pytest.raises(Exception):
        assert_scanned_content(dict(r, body=LIVE_BODY.replace("dodriscoll7@gmail.com", "x@vendor.example")))


@pytest.mark.parametrize("bad", [["not an address"], ["a@b"], [""], [None], "dodriscoll7@gmail.com"])
def test_bad_configuration_is_refused(stack, bad):
    with pytest.raises((ValueError, TypeError)):
        GovernedMail(stack, own_addresses=bad)


def test_pattern_edges():
    r = _own_address_pattern(["me@ex.com"])
    assert r.sub("#", "me@ex.com me@ex.com.") == "# #."
    for s in ("ame@ex.com", "me@ex.com.au", "me@ex.comm", "me@ex.com-x", "x@me@ex.com", "me@ex.com_x"):
        assert r.sub("#", s) == s, s
    assert _own_address_pattern([]) is None


def test_one_string_is_refused_as_a_type_error(stack):
    with pytest.raises(TypeError, match="collection"):
        GovernedMail(stack, own_addresses="dodriscoll7@gmail.com")


def test_mask_keeps_a_visible_placeholder_and_leaves_non_text_alone(stack):
    gm = GovernedMail(stack, own_addresses=OWN)
    assert gm._mask_own("to dodriscoll7@gmail.com") == "to [own mailbox]"
    assert gm._mask_own(None) is None
    assert GovernedMail(stack)._mask_own("to dodriscoll7@gmail.com") == "to dodriscoll7@gmail.com"

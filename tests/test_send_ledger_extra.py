"""Edge cases for the two-phase send ledger beyond the spec tests, plus the writer."""
from __future__ import annotations

import base64
import copy
import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from governed_stack.send_ledger import (
    GENESIS_HASH,
    SendLedger,
    compute_entry_hash,
    verify_two_phase_audit_log,
)
from tests.test_send_ledger_two_phase import SignedLedgerBuilder


def _ok_ledger():
    b = SignedLedgerBuilder()
    i1 = b.append_intent("a")
    b.append_commit(i1, message_id="m1")
    i2 = b.append_intent("b")
    b.append_failed(i2)
    return b


def test_empty_log_is_ok():
    r = verify_two_phase_audit_log([], lambda m, s: True)
    assert r.ok and r.total_entries == 0


def test_deleted_middle_entry_breaks_chain():
    b = _ok_ledger()
    r = verify_two_phase_audit_log(b.entries[:1] + b.entries[2:], b.verify_fn)
    assert not r.ok and r.error == "seq out of order at seq 2"


def test_reordered_entries_break_chain():
    b = _ok_ledger()
    e = copy.deepcopy(b.entries)
    e[2], e[3] = e[3], e[2]
    assert not verify_two_phase_audit_log(e, b.verify_fn).ok


def test_prev_hash_mismatch_is_named():
    b = _ok_ledger()
    e = copy.deepcopy(b.entries)
    e[1]["prev_hash"] = GENESIS_HASH
    assert verify_two_phase_audit_log(e, b.verify_fn).error == "prev_hash mismatch at seq 2"


def test_hard_failure_reports_no_lists():
    b = _ok_ledger()
    e = copy.deepcopy(b.entries)
    e[3]["error"]["code"] = "X"
    r = verify_two_phase_audit_log(e, b.verify_fn)
    assert r.error == "entry_hash mismatch at seq 4"
    assert r.committed_sends == [] and r.failed_sends == [] and r.dangling_intents == []


def test_signature_from_another_key_is_rejected():
    b, other = _ok_ledger(), SignedLedgerBuilder()
    assert verify_two_phase_audit_log(b.entries, other.verify_fn).error == "invalid signature at seq 1"


@pytest.mark.parametrize("sig", [None, "", "AAAA", "base64:!!!", "base64:"])
def test_malformed_signature_is_rejected(sig):
    b = _ok_ledger()
    e = copy.deepcopy(b.entries)
    e[0]["signature"] = sig
    assert verify_two_phase_audit_log(e, b.verify_fn).error == "invalid signature at seq 1"


def test_verify_fn_that_raises_or_returns_truthy_non_bool_fails_closed():
    b = _ok_ledger()
    def boom(m, s):
        raise RuntimeError
    assert verify_two_phase_audit_log(b.entries, boom).error == "invalid signature at seq 1"
    assert verify_two_phase_audit_log(b.entries, lambda m, s: 1).error == "invalid signature at seq 1"


def test_unknown_event_and_duplicate_intent():
    b = SignedLedgerBuilder()
    b.append({"event_type": "SEND_MAYBE", "intent_id": "x"})
    assert verify_two_phase_audit_log(b.entries, b.verify_fn).error == "unknown event_type at seq 1"
    b = SignedLedgerBuilder()
    b.append_intent("x")
    b.append_intent("x")
    assert verify_two_phase_audit_log(b.entries, b.verify_fn).error == "duplicate intent x"


@pytest.mark.parametrize("iid", [None, "", 5])
def test_missing_intent_id(iid):
    b = SignedLedgerBuilder()
    b.append({"event_type": "SEND_INTENT", "intent_id": iid, "decision": "ALLOW"})
    assert verify_two_phase_audit_log(b.entries, b.verify_fn).error == "missing intent_id at seq 1"


@pytest.mark.parametrize("mid", [None, "", 7])
def test_commit_needs_a_message_id(mid):
    b = SignedLedgerBuilder()
    i = b.append_intent("x")
    b.append({"event_type": "SEND_COMMITTED", "intent_id": "x",
              "intent_entry_hash": i["entry_hash"], "receipt": {"message_id": mid}})
    assert verify_two_phase_audit_log(b.entries, b.verify_fn).error == "commit without message_id for x"


def test_commit_without_receipt_object():
    b = SignedLedgerBuilder()
    i = b.append_intent("x")
    b.append({"event_type": "SEND_COMMITTED", "intent_id": "x", "intent_entry_hash": i["entry_hash"]})
    assert not verify_two_phase_audit_log(b.entries, b.verify_fn).ok


@pytest.mark.parametrize("seq", ["1", 1.0, True, 0])
def test_seq_must_be_the_exact_int(seq):
    b = _ok_ledger()
    e = copy.deepcopy(b.entries)
    e[0]["seq"] = seq
    assert verify_two_phase_audit_log(e, b.verify_fn).error == "seq out of order at seq 1"


def test_non_mapping_entry_and_garbage_input_fail_closed():
    b = _ok_ledger()
    assert verify_two_phase_audit_log([1], b.verify_fn).error == "malformed entry at seq 1"
    assert not verify_two_phase_audit_log(None, b.verify_fn).ok  # type: ignore[arg-type]


def test_nan_entry_is_unhashable():
    b = _ok_ledger()
    e = copy.deepcopy(b.entries)
    e[0]["x"] = float("nan")
    assert verify_two_phase_audit_log(e, b.verify_fn).error == "unhashable entry at seq 1"


def test_hash_ignores_only_entry_hash_and_signature():
    e = {"seq": 1, "a": 1, "entry_hash": "x", "signature": "y"}
    assert compute_entry_hash(e) == compute_entry_hash({"seq": 1, "a": 1})
    assert compute_entry_hash(e) != compute_entry_hash({"seq": 1, "a": 2})
    assert compute_entry_hash({"a": 1, "b": 2}) == compute_entry_hash({"b": 2, "a": 1})


def test_committed_entry_details():
    b = _ok_ledger()
    r = verify_two_phase_audit_log(b.entries, b.verify_fn)
    assert r.ok and r.failed_sends == ["b"] and [c["intent_id"] for c in r.committed_sends] == ["a"]


# ---- writer -----------------------------------------------------------------

@pytest.fixture()
def keyed(tmp_path):
    sk = Ed25519PrivateKey.generate()
    pk = sk.public_key()

    def verify(m, s):
        try:
            pk.verify(s, m)
            return True
        except Exception:
            return False
    ticks = iter(range(10_000))
    led = SendLedger(tmp_path / "sends.jsonl", sk.sign,
                     clock=lambda: f"2026-12-15T21:00:{next(ticks) % 60:02d}.000Z")
    return led, verify, sk, tmp_path / "sends.jsonl"


def _intent(led, iid, decision="ALLOW"):
    return led.intent(iid, decision=decision, payload_digest="sha256:" + "1" * 64,
                      policy_digest="sha256:" + "2" * 64, sender="Me@Example.com",
                      recipients=["you@example.com"], subject="Hello",
                      approval_entry_id="appr-1")


def test_writer_round_trip_through_the_file(keyed):
    led, verify, sk, path = keyed
    _intent(led, "a")
    led.commit("a", provider="gmail", message_id="m1", thread_id="t1", http_status=200)
    _intent(led, "b")
    led.fail("b", provider="gmail", code="HTTP_503", retryable=True)
    entries = SendLedger.load(path)
    r = verify_two_phase_audit_log(entries, verify)
    assert r.ok, r.error
    assert r.committed_sends[0]["message_id"] == "m1" and r.failed_sends == ["b"]
    raw = path.read_text()
    assert "example.com" not in raw.lower() and "Hello" not in raw
    reopened = SendLedger(path, sk.sign)
    _intent(reopened, "c")
    reopened.commit("c", provider="gmail", message_id="m3")
    assert verify_two_phase_audit_log(SendLedger.load(path), verify).ok


def test_writer_crash_between_phases_then_recovery(keyed):
    led, verify, sk, path = keyed
    _intent(led, "a")
    assert led.dangling() == ["a"]
    r = verify_two_phase_audit_log(SendLedger.load(path), verify)
    assert r.dangling_intents == ["a"] and not r.ok
    after = SendLedger(path, sk.sign)  # restart
    after.commit("a", provider="gmail", message_id="found-in-sent")
    assert after.dangling() == []
    assert verify_two_phase_audit_log(SendLedger.load(path), verify).ok


def test_writer_refuses_what_the_verifier_would_reject(keyed):
    led, _, _, _ = keyed
    _intent(led, "a")
    led.commit("a", provider="gmail", message_id="m1")
    with pytest.raises(ValueError, match="already settled"):
        led.commit("a", provider="gmail", message_id="m2")
    with pytest.raises(ValueError, match="already settled"):
        led.fail("a", provider="gmail", code="X")
    with pytest.raises(ValueError, match="already used"):
        _intent(led, "a")
    _intent(led, "blk", decision="BLOCK")
    with pytest.raises(ValueError, match="not ALLOW"):
        led.commit("blk", provider="gmail", message_id="m3")
    _intent(led, "e")
    with pytest.raises(ValueError, match="message_id"):
        led.commit("e", provider="gmail", message_id="")
    with pytest.raises(KeyError):
        led.commit("nope", provider="gmail", message_id="m")
    with pytest.raises(KeyError):
        led.fail("nope", provider="gmail", code="X")


def test_writer_signature_is_base64_of_ed25519_over_hash(keyed):
    led, verify, _, _ = keyed
    e = _intent(led, "a")
    sig = base64.b64decode(e["signature"][len("base64:"):])
    assert verify(e["entry_hash"].encode("ascii"), sig) and e["prev_hash"] == GENESIS_HASH
    f = led.fail("a", provider="gmail", code="X")
    assert f["prev_hash"] == e["entry_hash"] and f["intent_entry_hash"] == e["entry_hash"]
    assert json.loads(json.dumps(f)) == f


def test_signature_needs_the_exact_prefix():
    b = _ok_ledger()
    e = copy.deepcopy(b.entries)
    e[0]["signature"] = "base65:" + e[0]["signature"][len("base64:"):]
    assert verify_two_phase_audit_log(e, b.verify_fn).error == "invalid signature at seq 1"


def test_signature_with_stray_characters_is_rejected():
    b = _ok_ledger()
    e = copy.deepcopy(b.entries)
    s = e[0]["signature"]
    e[0]["signature"] = s[:12] + "!" + s[12:]  # lenient base64 would skip the "!"
    assert verify_two_phase_audit_log(e, b.verify_fn).error == "invalid signature at seq 1"


def test_writer_fsyncs_every_entry_and_keeps_retryable(keyed, monkeypatch):
    import governed_stack.send_ledger as sl
    calls = []
    real = sl.os.fsync
    monkeypatch.setattr(sl.os, "fsync", lambda fd: (calls.append(fd), real(fd)))
    led, _, _, _ = keyed
    _intent(led, "a")
    assert len(calls) == 1  # the intent is on disk before the send happens
    f = led.fail("a", provider="gmail", code="X", retryable=False)
    assert len(calls) == 2 and f["error"]["retryable"] is False

from __future__ import annotations

import base64
import copy
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from governed_stack.send_ledger import (
    AuditVerificationReport,
    compute_entry_hash,
    verify_two_phase_audit_log,
)

GENESIS_HASH = "sha256:" + ("0" * 64)


class SignedLedgerBuilder:
    """Helper to build valid hash-chained, Ed25519-signed two-phase log entries."""

    def __init__(self) -> None:
        self._sk = Ed25519PrivateKey.generate()
        self._pk = self._sk.public_key()
        self.entries: list[dict] = []
        self._prev_hash = GENESIS_HASH

    def verify_fn(self, message: bytes, signature: bytes) -> bool:
        try:
            self._pk.verify(signature, message)
            return True
        except Exception:
            return False

    def append(self, fields: dict) -> dict:
        entry = {
            "seq": len(self.entries) + 1,
            "timestamp_utc": f"2026-12-15T21:39:{len(self.entries):02d}.000Z",
            **fields,
            "prev_hash": self._prev_hash,
        }
        entry_hash = compute_entry_hash(entry)
        sig = self._sk.sign(entry_hash.encode("ascii"))
        entry["entry_hash"] = entry_hash
        entry["signature"] = "base64:" + base64.b64encode(sig).decode("ascii")
        self.entries.append(entry)
        self._prev_hash = entry_hash
        return entry

    def append_intent(
        self,
        intent_id: str,
        decision: str = "ALLOW",
        payload_digest: str = "sha256:4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
    ) -> dict:
        return self.append(
            {
                "event_type": "SEND_INTENT",
                "intent_id": intent_id,
                "decision": decision,
                "policy_digest": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
                "payload_digest": payload_digest,
                "envelope_meta": {
                    "from": "dodriscoll7@gmail.com",
                    "to": ["coinbased62@gmail.com"],
                    "subject_sha256": "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                },
            }
        )

    def append_commit(
        self,
        intent_entry: dict,
        message_id: str = "1a27ba51d8ca4d14",
        thread_id: str = "1a27ba51d8ca4d14",
    ) -> dict:
        return self.append(
            {
                "event_type": "SEND_COMMITTED",
                "intent_id": intent_entry["intent_id"],
                "intent_entry_hash": intent_entry["entry_hash"],
                "provider": "gmail",
                "receipt": {
                    "message_id": message_id,
                    "thread_id": thread_id,
                    "http_status": 200,
                },
            }
        )

    def append_failed(self, intent_entry: dict, code: str = "TRANSPORT_TIMEOUT") -> dict:
        return self.append(
            {
                "event_type": "SEND_FAILED",
                "intent_id": intent_entry["intent_id"],
                "intent_entry_hash": intent_entry["entry_hash"],
                "provider": "gmail",
                "error": {"code": code, "retryable": True},
            }
        )


def test_valid_two_phase_commit_and_failure_settlement():
    ledger = SignedLedgerBuilder()
    intent_ok = ledger.append_intent("intent-001", decision="ALLOW")
    ledger.append_commit(intent_ok, message_id="1a27ba51d8ca4d14", thread_id="1a27ba51d8ca4d14")

    intent_err = ledger.append_intent("intent-002", decision="ALLOW")
    ledger.append_failed(intent_err, code="HTTP_503")

    report = verify_two_phase_audit_log(ledger.entries, ledger.verify_fn)
    assert report.ok is True
    assert report.error is None
    assert report.total_entries == 4
    assert report.dangling_intents == []
    assert report.failed_sends == ["intent-002"]
    assert report.committed_sends == [
        {
            "intent_id": "intent-001",
            "intent_seq": 1,
            "commit_seq": 2,
            "payload_digest": intent_ok["payload_digest"],
            "message_id": "1a27ba51d8ca4d14",
            "thread_id": "1a27ba51d8ca4d14",
        }
    ]


def test_orphan_commit_without_prior_intent_rejected():
    """A signed SEND_COMMITTED referencing an unknown intent_id must fail closed."""
    ledger = SignedLedgerBuilder()
    fake_intent = {
        "intent_id": "intent-nonexistent",
        "entry_hash": "sha256:" + ("a" * 64),
    }
    ledger.append_commit(fake_intent)

    report = verify_two_phase_audit_log(ledger.entries, ledger.verify_fn)
    assert report.ok is False
    assert report.error == "orphan SEND_COMMITTED for intent intent-nonexistent"
    assert report.committed_sends == []


def test_commit_with_mismatched_intent_entry_hash_rejected():
    """A commit whose intent_entry_hash does not match the recorded SEND_INTENT hash fails."""
    ledger = SignedLedgerBuilder()
    intent = ledger.append_intent("intent-001", decision="ALLOW")
    forged_ref = {"intent_id": "intent-001", "entry_hash": "sha256:" + ("f" * 64)}
    ledger.append_commit(forged_ref)

    report = verify_two_phase_audit_log(ledger.entries, ledger.verify_fn)
    assert report.ok is False
    assert report.error == "intent_entry_hash mismatch for intent-001"
    assert intent["entry_hash"] != forged_ref["entry_hash"]


def test_double_settlement_rejected():
    """An intent settled once (committed or failed) cannot be settled a second time."""
    # Case 1: SEND_COMMITTED followed by duplicate SEND_COMMITTED
    ledger_dup_commit = SignedLedgerBuilder()
    intent1 = ledger_dup_commit.append_intent("intent-dup-1")
    ledger_dup_commit.append_commit(intent1, message_id="msg-1", thread_id="thr-1")
    ledger_dup_commit.append_commit(intent1, message_id="msg-2", thread_id="thr-2")

    rep1 = verify_two_phase_audit_log(ledger_dup_commit.entries, ledger_dup_commit.verify_fn)
    assert rep1.ok is False
    assert rep1.error == "double settlement for intent intent-dup-1"

    # Case 2: SEND_FAILED followed by retroactive SEND_COMMITTED replay
    ledger_fail_then_commit = SignedLedgerBuilder()
    intent2 = ledger_fail_then_commit.append_intent("intent-dup-2")
    ledger_fail_then_commit.append_failed(intent2)
    ledger_fail_then_commit.append_commit(intent2, message_id="msg-3", thread_id="thr-3")

    rep2 = verify_two_phase_audit_log(ledger_fail_then_commit.entries, ledger_fail_then_commit.verify_fn)
    assert rep2.ok is False
    assert rep2.error == "double settlement for intent intent-dup-2"


@pytest.mark.parametrize("bad_decision", ["BLOCK", "REVIEW", "block", "UNKNOWN"])
def test_settling_non_allow_intent_rejected(bad_decision: str):
    """Even if a valid key signs SEND_COMMITTED for a BLOCK/REVIEW intent, verification fails."""
    ledger = SignedLedgerBuilder()
    blocked_intent = ledger.append_intent("intent-blocked", decision=bad_decision)
    ledger.append_commit(blocked_intent)

    report = verify_two_phase_audit_log(ledger.entries, ledger.verify_fn)
    assert report.ok is False
    assert report.error == "settlement of non-ALLOW intent intent-blocked"
    assert report.committed_sends == []


def test_tampered_receipt_message_id_detected():
    """Mutating receipt.message_id post-signing breaks entry_hash (and Ed25519 signature)."""
    ledger = SignedLedgerBuilder()
    intent = ledger.append_intent("intent-tamper")
    ledger.append_commit(intent, message_id="1a27ba51d8ca4d14", thread_id="1a27ba51d8ca4d14")

    tampered = copy.deepcopy(ledger.entries)
    tampered[1]["receipt"]["message_id"] = "1a27ba51d8ca9999"

    report = verify_two_phase_audit_log(tampered, ledger.verify_fn)
    assert report.ok is False
    assert report.error == "entry_hash mismatch at seq 2"


def test_tampered_receipt_rehashed_without_valid_signature_detected():
    """Recomputing entry_hash after changing message_id without the signing key fails signature check."""
    ledger = SignedLedgerBuilder()
    intent = ledger.append_intent("intent-rehash")
    ledger.append_commit(intent, message_id="1a27ba51d8ca4d14", thread_id="1a27ba51d8ca4d14")

    tampered = copy.deepcopy(ledger.entries)
    tampered[1]["receipt"]["message_id"] = "1a27ba51d8ca9999"
    tampered[1]["entry_hash"] = compute_entry_hash(tampered[1])

    report = verify_two_phase_audit_log(tampered, ledger.verify_fn)
    assert report.ok is False
    assert report.error == "invalid signature at seq 2"


def test_dangling_intent_crash_detection_and_recovery_settlement():
    """Simulates a crash after SEND_INTENT fsync, then recovery reconciliation."""
    ledger = SignedLedgerBuilder()
    intent1 = ledger.append_intent("intent-crash-1")
    ledger.append_commit(intent1)
    intent2 = ledger.append_intent("intent-crash-2")  # Process crashes before phase 2

    # 1. Immediately after restart: verifier fails closed and pinpoints dangling intent
    crash_report = verify_two_phase_audit_log(ledger.entries, ledger.verify_fn)
    assert crash_report.ok is False
    assert crash_report.dangling_intents == ["intent-crash-2"]
    assert crash_report.error == "unsettled intents: ['intent-crash-2']"
    assert len(crash_report.committed_sends) == 1

    # 2. Recovery worker reconciles against Gmail Sent and appends terminal settlement
    ledger.append_failed(intent2, code="CRASH_BEFORE_SEND")

    recovered_report = verify_two_phase_audit_log(ledger.entries, ledger.verify_fn)
    assert recovered_report.ok is True
    assert recovered_report.dangling_intents == []
    assert recovered_report.failed_sends == ["intent-crash-2"]
    assert recovered_report.error is None

"""Minimal stand-in for the real certified_governance base engine, for tests only."""
import math
import sqlite3
import uuid

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

_PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)


class CryptoEngine:
    def __init__(self):
        self._key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.public_key = self._key.public_key()

    def sign(self, data: bytes) -> bytes:
        return self._key.sign(data, _PSS, hashes.SHA256())

    def verify(self, data: bytes, sig: bytes) -> bool:
        try:
            self.public_key.verify(sig, data, _PSS, hashes.SHA256())
            return True
        except InvalidSignature:
            return False


class _Storage:
    def __init__(self):
        self.conn = sqlite3.connect(":memory:")  # default check_same_thread=True


def _valid_risk(risk):
    return (isinstance(risk, (int, float)) and not isinstance(risk, bool)
            and math.isfinite(risk) and 0 <= risk <= 1)


class CertifiedGovernanceEngine:
    def __init__(self, config=None, crypto=None):
        # crypto= mirrors the real engine's injection point (shared/persisted key).
        self.config = {"risk_review_threshold": 0.5, **(config or {})}
        self.storage = _Storage()
        self.crypto = crypto if crypto is not None else CryptoEngine()

    async def execute_governed_action(self, intent, token, trace_id=None, environment_id="default",
                                      approval_voucher=None):
        if approval_voucher is not None:  # the stub has no voucher logic; never pretend to
            raise NotImplementedError("stub engine: vouchers are tested against the real engine")
        risk = intent.get("risk")
        if not _valid_risk(risk):
            decision = "BLOCK"  # missing or malformed risk fails closed
        else:
            # Same rule as the real engine: REVIEW only when risk is ABOVE the threshold.
            decision = "REVIEW" if risk > self.config["risk_review_threshold"] else "ALLOW"
        return {"result": {
            "entry_id": str(uuid.uuid4()),
            "decision": decision,
            "risk_signal": risk,
            "policy_reasons": intent.get("reasons", []),
        }}

    def resolve_review(self, entry_id, resolved_by, approve, notes=""):
        return {"final_decision": "ALLOW" if approve else "BLOCK",
                "resolution_entry_id": str(uuid.uuid4())}

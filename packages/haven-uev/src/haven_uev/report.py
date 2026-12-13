"""Assemble, sign and check a verification report.

The report is signed with the verifier's own Ed25519 key, which is separate
from every key of the system being verified (that system's keys are RSA for
audit rows and ECDSA P-256 for anchors, so they can't be confused).
"""
from __future__ import annotations

import base64
import hashlib
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from . import __version__
from .checks import IMPLEMENTED, overall, run_all
from .evidence import Evidence
from .trust import TrustInputs, key_id

REPORT_FORMAT = "haven-uev/report/v1"

DISCLAIMER = (
    "Separately implemented within Haven AI Systems; not independently reviewed. "
    "PASS on a check means the supplied evidence and trust inputs support it, nothing more. "
    "Overall PASS requires every check, including those not implemented in this version."
)


def _c14n(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def build_digest() -> str:
    """SHA-256 over this package's source files: which verifier code ran."""
    h = hashlib.sha256()
    root = Path(__file__).resolve().parent
    for p in sorted(root.glob("*.py")):
        h.update(p.name.encode() + b"\x00" + p.read_bytes() + b"\x00")
    return h.hexdigest()


def assess(ev: Evidence, trust: TrustInputs, *, clock: Callable[[], float] = time.time) -> Dict[str, Any]:
    now = float(clock())
    results = run_all(ev, trust, clock=lambda: now)
    return {
        "format": REPORT_FORMAT,
        "verifier": {"name": "haven-uev", "version": __version__, "build_digest": build_digest()},
        "created_at": datetime.fromtimestamp(now, timezone.utc).isoformat(),
        "inputs": {
            "evidence_source": ev.source,
            "evidence_file_sha256": ev.file_digests,
            "evidence_content_digest": ev.content_digest(),
            "audit_rows": len(ev.rows),
            "trust_inputs_digest": trust.digest(),
            "audit_key_ids": sorted(k.kid for k in trust.audit_keys),
            "anchor_key_ids": sorted(k.kid for k in trust.anchor_keys),
            "anchors_supplied": len(trust.anchors),
            "policy_registry_digest": trust.policy.digest if trust.policy else None,
        },
        "checks": [r.as_dict() for r in results],
        "overall": overall(results),
        "implemented_scope": {"checks": list(IMPLEMENTED), "status": overall(results, IMPLEMENTED)},
        "disclaimer": DISCLAIMER,
    }


def sign_report(report: Dict[str, Any], key: Ed25519PrivateKey) -> Dict[str, Any]:
    if not isinstance(key, Ed25519PrivateKey):
        raise TypeError("the report key must be an Ed25519 private key")
    body = {k: v for k, v in report.items() if k != "signature"}
    pub = key.public_key()
    return {**body, "signature": {
        "alg": "Ed25519",
        "key_id": key_id(pub),
        "value": base64.b64encode(key.sign(_c14n(body))).decode(),
    }}


def verify_report(report: Any, public_key: Ed25519PublicKey) -> bool:
    """True only for an untampered report signed by this verifier key."""
    if not isinstance(report, dict) or report.get("format") != REPORT_FORMAT:
        return False
    sig = report.get("signature")
    if not isinstance(sig, dict) or sig.get("alg") != "Ed25519" or sig.get("key_id") != key_id(public_key):
        return False
    try:
        raw = base64.b64decode(sig.get("value", ""), validate=True)
        public_key.verify(raw, _c14n({k: v for k, v in report.items() if k != "signature"}))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def load_signing_key(pem: bytes) -> Ed25519PrivateKey:
    k = serialization.load_pem_private_key(pem, password=None)
    if not isinstance(k, Ed25519PrivateKey):
        raise TypeError("the report key must be an Ed25519 private key")
    return k


def load_report_public_key(pem: bytes) -> Ed25519PublicKey:
    k = serialization.load_pem_public_key(pem)
    if not isinstance(k, Ed25519PublicKey):
        raise TypeError("the report verification key must be Ed25519")
    return k


def generate_keypair() -> Dict[str, bytes]:
    k = Ed25519PrivateKey.generate()
    return {
        "private": k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                   serialization.NoEncryption()),
        "public": k.public_key().public_bytes(serialization.Encoding.PEM,
                                              serialization.PublicFormat.SubjectPublicKeyInfo),
    }


def exit_code(status: Optional[str]) -> int:
    return {"PASS": 0, "FAIL": 1}.get(status or "", 2)

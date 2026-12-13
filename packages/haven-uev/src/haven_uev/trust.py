"""Trust inputs, supplied separately from the evidence.

Nothing here is read from the system being verified: audit public keys,
anchor public keys, trusted checkpoints and the policy registry all come from
the operator (who should obtain them independently: a key ceremony record,
a fresh Rekor query, a signed policy release).
"""
from __future__ import annotations

import base64
import hashlib
import json
import math
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa


class TrustInputError(ValueError):
    """A trust input is malformed. The verifier refuses to run on it."""


def key_id(public_key: Any) -> str:
    der = public_key.public_bytes(serialization.Encoding.DER,
                                  serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()[:16]


def _load_public(pem: bytes) -> Any:
    try:
        return serialization.load_pem_public_key(pem)
    except ValueError as exc:
        raise TrustInputError(f"not a PEM public key: {exc}") from None


@dataclass(frozen=True)
class AuditKey:
    """RSA public key the engine signs audit rows with (RSA-PSS, SHA-256)."""
    key: rsa.RSAPublicKey
    kid: str

    @classmethod
    def from_pem(cls, pem: bytes) -> "AuditKey":
        k = _load_public(pem)
        if not isinstance(k, rsa.RSAPublicKey):
            raise TrustInputError("audit key must be RSA")
        if k.key_size < 2048:
            raise TrustInputError("audit key must be at least 2048 bits")
        return cls(k, key_id(k))

    def verify(self, data: bytes, signature: bytes) -> bool:
        try:
            # AUTO accepts any salt length: local keys use MAX_LENGTH, KMS-style
            # signers use the digest length. Both are standard PSS.
            self.key.verify(signature, data,
                            padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                                        salt_length=padding.PSS.AUTO),
                            hashes.SHA256())
            return True
        except (InvalidSignature, ValueError):
            return False


@dataclass(frozen=True)
class RekorKey:
    """A Rekor transparency log's public key (ECDSA P-256), e.g. pinned from
    the Sigstore TUF trusted root."""
    key: ec.EllipticCurvePublicKey
    kid: str

    @classmethod
    def from_pem(cls, pem: bytes) -> "RekorKey":
        k = _load_public(pem)
        if not isinstance(k, ec.EllipticCurvePublicKey) or k.curve.name != "secp256r1":
            raise TrustInputError("Rekor key must be ECDSA P-256")
        return cls(k, key_id(k))


@dataclass(frozen=True)
class AnchorKey:
    """ECDSA P-256 public key that signs off-box anchor records."""
    key: ec.EllipticCurvePublicKey
    kid: str

    @classmethod
    def from_pem(cls, pem: bytes) -> "AnchorKey":
        k = _load_public(pem)
        if not isinstance(k, ec.EllipticCurvePublicKey) or k.curve.name != "secp256r1":
            raise TrustInputError("anchor key must be ECDSA P-256")
        return cls(k, key_id(k))

    def verify(self, data: bytes, signature: bytes) -> bool:
        try:
            self.key.verify(signature, data, ec.ECDSA(hashes.SHA256()))
            return True
        except (InvalidSignature, ValueError):
            return False


@dataclass(frozen=True)
class PolicyEntry:
    value: Any                      # a context digest (str) or a threshold set (dict)
    valid_from: Optional[float] = None
    valid_until: Optional[float] = None

    def effective_at(self, ts: Any) -> bool:
        if type(ts) not in (int, float):
            return False
        if self.valid_from is not None and ts < self.valid_from:
            return False
        if self.valid_until is not None and ts >= self.valid_until:
            return False
        return True


@dataclass(frozen=True)
class PolicyRegistry:
    """Which policies were approved, and when. Supplied by the operator."""
    engine_thresholds: Tuple[PolicyEntry, ...] = ()
    haven_rulesets: Tuple[PolicyEntry, ...] = ()
    approver_roles: Optional[frozenset] = None
    digest: str = ""

    @classmethod
    def from_json(cls, doc: Any) -> "PolicyRegistry":
        if not isinstance(doc, dict):
            raise TrustInputError("policy registry must be a JSON object")
        unknown = set(doc) - {"engine_thresholds", "haven_ruleset_hashes", "approver_roles"}
        if unknown:
            raise TrustInputError(f"unknown policy registry fields: {sorted(unknown)}")

        def entries(key: str, check) -> Tuple[PolicyEntry, ...]:
            out = []
            items = doc.get(key, [])
            if not isinstance(items, list):
                raise TrustInputError(f"{key} must be a list")
            for it in items:
                if isinstance(it, dict) and "value" in it:
                    vf, vu = it.get("valid_from"), it.get("valid_until")
                    for w in (vf, vu):
                        if w is not None and (type(w) not in (int, float) or not math.isfinite(w)):
                            raise TrustInputError(f"{key}: validity bounds must be numbers")
                    if vf is not None and vu is not None and vu <= vf:
                        raise TrustInputError(f"{key}: valid_until must be after valid_from")
                    check(it["value"])
                    out.append(PolicyEntry(it["value"], vf, vu))
                else:
                    check(it)
                    out.append(PolicyEntry(it))
            return tuple(out)

        def is_digest(v: Any) -> None:
            if not (isinstance(v, str) and len(v) == 64 and all(c in "0123456789abcdef" for c in v)):
                raise TrustInputError("rule-set hashes must be 64 lowercase hex characters")

        def is_thresholds(v: Any) -> None:
            if not isinstance(v, dict) or not v:
                raise TrustInputError("engine thresholds must be non-empty objects")

        roles = doc.get("approver_roles")
        if roles is not None:
            if (not isinstance(roles, list) or not roles
                    or not all(isinstance(r, str) and r.strip() for r in roles)):
                raise TrustInputError("approver_roles must be a non-empty list of role names")
            roles = frozenset(roles)
        canon = json.dumps(doc, sort_keys=True, separators=(",", ":"), allow_nan=False)
        return cls(entries("engine_thresholds", is_thresholds),
                   entries("haven_ruleset_hashes", is_digest),
                   roles, hashlib.sha256(canon.encode()).hexdigest())


@dataclass
class TrustInputs:
    audit_keys: List[AuditKey] = field(default_factory=list)
    anchor_keys: List[AnchorKey] = field(default_factory=list)
    anchors: List[Dict[str, Any]] = field(default_factory=list)
    policy: Optional[PolicyRegistry] = None
    expected_chain_id: Optional[str] = None
    anchor_mode: str = "exact"                  # "exact" or "prefix"
    max_unanchored_rows: int = 0                # prefix mode only
    max_unanchored_age_s: Optional[float] = None
    rekor_keys: List[RekorKey] = field(default_factory=list)
    require_rekor: bool = False

    def __post_init__(self) -> None:
        if self.anchor_mode not in ("exact", "prefix"):
            raise TrustInputError("anchor_mode must be 'exact' or 'prefix'")
        if (type(self.max_unanchored_rows) is not int or self.max_unanchored_rows < 0):
            raise TrustInputError("max_unanchored_rows must be an int >= 0")
        if self.anchor_mode == "exact" and self.max_unanchored_rows:
            raise TrustInputError("max_unanchored_rows applies to prefix mode only")
        a = self.max_unanchored_age_s
        if a is not None and (type(a) not in (int, float) or not math.isfinite(a) or a <= 0):
            raise TrustInputError("max_unanchored_age_s must be a positive number")
        if type(self.require_rekor) is not bool:
            raise TrustInputError("require_rekor must be true or false")
        if not all(isinstance(x, dict) for x in self.anchors):
            raise TrustInputError("each anchor must be a JSON object")
        audit_ids = {k.kid for k in self.audit_keys}
        if len(audit_ids) != len(self.audit_keys):
            raise TrustInputError("duplicate audit key")

    def digest(self) -> str:
        doc = {
            "audit_keys": sorted(k.kid for k in self.audit_keys),
            "anchor_keys": sorted(k.kid for k in self.anchor_keys),
            "anchors": [hashlib.sha256(_c14n(a)).hexdigest() for a in self.anchors],
            "policy": self.policy.digest if self.policy else None,
            "expected_chain_id": self.expected_chain_id,
            "anchor_mode": self.anchor_mode,
            "max_unanchored_rows": self.max_unanchored_rows,
            "max_unanchored_age_s": self.max_unanchored_age_s,
            "rekor_keys": sorted(k.kid for k in self.rekor_keys),
            "require_rekor": self.require_rekor,
        }
        return hashlib.sha256(_c14n(doc)).hexdigest()


def _c14n(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def b64(text: Any) -> Optional[bytes]:
    if not isinstance(text, str):
        return None
    try:
        return base64.b64decode(text, validate=True)
    except ValueError:
        return None


def load_pems(paths: Iterable[str]) -> List[bytes]:
    out = []
    for p in paths:
        with open(p, "rb") as fh:
            out.append(fh.read())
    return out

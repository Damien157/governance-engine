"""Dedicated anchor signing key (ECDSA P-256), separate from every other key.

The anchor key signs (a) each anchor record and (b) the Sigstore Rekor
``hashedrekord`` entry over the chain-head digest. It must NOT be the audit
signing key (RSA, ``GOVERNANCE_SIGNING_KEY_PEM`` / ``_PATH``) or the HMAC
error-digest key (``GOVERNANCE_ERROR_DIGEST_KEY`` / ``_FILE``). Sharing any of
them is a hard failure (``KeySeparationError`` / verifier reason
``shared_key:*``).

Where it comes from:

- ``GOVERNANCE_ANCHOR_SIGNING_KEY``: PEM text (literal ``\\n`` accepted), or
- ``GOVERNANCE_ANCHOR_SIGNING_KEY_FILE``: path to a PEM file.

Both belong only to the anchor publisher (a witness host / sidecar), never to
the agent's environment; they are listed so the no-raw-credentials forbidden
list (#45) can include them. ``RemoteAnchorSigner`` keeps the key off-process
entirely and checks every returned signature against the pinned public key.

ECDSA P-256 because Rekor ``hashedrekord`` verifies it over a prehashed SHA-256
digest, which is what lets us submit only the digest.
"""

from __future__ import annotations

import hashlib
import os
from typing import Any, Callable, List, Mapping, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed

ENV_ANCHOR_KEY = "GOVERNANCE_ANCHOR_SIGNING_KEY"
ENV_ANCHOR_KEY_FILE = "GOVERNANCE_ANCHOR_SIGNING_KEY_FILE"
ENV_AUDIT_KEY_PEM = "GOVERNANCE_SIGNING_KEY_PEM"
ENV_AUDIT_KEY_PATH = "GOVERNANCE_SIGNING_KEY_PATH"
ENV_DIGEST_KEY = "GOVERNANCE_ERROR_DIGEST_KEY"
ENV_DIGEST_KEY_FILE = "GOVERNANCE_ERROR_DIGEST_KEY_FILE"
ANCHOR_SECRET_ENV_VARS = (ENV_ANCHOR_KEY, ENV_ANCHOR_KEY_FILE)


class AnchorKeyError(RuntimeError):
    """Anchor key missing, wrong type, or a remote signature failed to verify."""


class KeySeparationError(AnchorKeyError):
    """The anchor key is shared with the audit key or the error-digest key."""


def _pub_der(pub: ec.EllipticCurvePublicKey) -> bytes:
    return pub.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _pub_pem(pub: Any) -> bytes:
    return pub.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _load_ec_public(pem: bytes) -> ec.EllipticCurvePublicKey:
    key = serialization.load_pem_public_key(pem)
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise AnchorKeyError("anchor public key must be ECDSA P-256")
    return key


class AnchorPublicKey:
    """Verify-only anchor key (pinned public PEM)."""

    def __init__(self, public_pem: bytes):
        self._pub = _load_ec_public(public_pem)
        self._pem = _pub_pem(self._pub)
        self._key_id = hashlib.sha256(_pub_der(self._pub)).hexdigest()[:16]

    def verify_digest(self, digest: bytes, signature: bytes) -> bool:
        try:
            self._pub.verify(signature, digest, ec.ECDSA(Prehashed(hashes.SHA256())))
            return True
        except (InvalidSignature, ValueError, TypeError):
            return False

    def verify(self, data: bytes, signature: bytes) -> bool:
        return self.verify_digest(hashlib.sha256(data).digest(), signature)

    def sign(self, data: bytes) -> bytes:
        raise AnchorKeyError("verify-only anchor key")

    @property
    def public_pem(self) -> bytes:
        return self._pem

    @property
    def key_id(self) -> str:
        return self._key_id


class AnchorSigningKey(AnchorPublicKey):
    """Local ECDSA P-256 anchor key. Production should use RemoteAnchorSigner."""

    def __init__(self, private_pem: bytes):
        key = serialization.load_pem_private_key(private_pem, password=None)
        if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(
            key.curve, ec.SECP256R1
        ):
            raise AnchorKeyError("anchor signing key must be ECDSA P-256")
        self._priv = key
        super().__init__(_pub_pem(key.public_key()))
        self._secret = key.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )

    @classmethod
    def generate(cls) -> "AnchorSigningKey":
        k = ec.generate_private_key(ec.SECP256R1())
        return cls(
            k.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )

    @classmethod
    def from_env(cls, env: Optional[Mapping[str, str]] = None) -> "AnchorSigningKey":
        e = os.environ if env is None else env
        val = e.get(ENV_ANCHOR_KEY)
        if val:
            return cls(val.replace("\\n", "\n").encode())
        path = e.get(ENV_ANCHOR_KEY_FILE)
        if path:
            with open(path, "rb") as fh:
                return cls(fh.read())
        raise AnchorKeyError(f"set {ENV_ANCHOR_KEY} or {ENV_ANCHOR_KEY_FILE}")

    def private_pem(self) -> bytes:
        """For writing a key file in tests/ops tooling only."""
        return self._priv.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )

    @property
    def secret_der(self) -> bytes:
        return self._secret

    def sign_digest(self, digest: bytes) -> bytes:
        if len(digest) != 32:
            raise AnchorKeyError("digest must be 32 bytes (sha256)")
        return self._priv.sign(digest, ec.ECDSA(Prehashed(hashes.SHA256())))

    def sign(self, data: bytes) -> bytes:
        return self.sign_digest(hashlib.sha256(data).digest())


class RemoteAnchorSigner(AnchorPublicKey):
    """Anchor signing through a remote signer (HSM / KMS / witness sidecar).

    ``sign_digest_fn(digest32) -> DER ECDSA signature``. Every reply is checked
    against the pinned public key; anything else raises (fail closed).
    """

    def __init__(self, public_pem: bytes, sign_digest_fn: Callable[[bytes], bytes]):
        super().__init__(public_pem)
        self._fn = sign_digest_fn

    def sign_digest(self, digest: bytes) -> bytes:
        try:
            sig = self._fn(bytes(digest))
        except Exception as e:
            raise AnchorKeyError(f"remote_anchor_signer_unavailable:{type(e).__name__}") from e
        if not isinstance(sig, (bytes, bytearray)) or not self.verify_digest(digest, bytes(sig)):
            raise AnchorKeyError("remote_anchor_signature_does_not_verify")
        return bytes(sig)

    def sign(self, data: bytes) -> bytes:
        return self.sign_digest(hashlib.sha256(data).digest())


def _norm_pem(pem: Any) -> Optional[bytes]:
    if not pem:
        return None
    try:
        return _pub_pem(serialization.load_pem_public_key(bytes(pem)))
    except Exception:
        return bytes(pem).strip()


def _real(p: Optional[str]) -> Optional[str]:
    return os.path.realpath(p) if p else None


def _file_bytes(p: Optional[str]) -> Optional[bytes]:
    if not p:
        return None
    try:
        with open(p, "rb") as fh:
            return fh.read().strip()
    except OSError:
        return None


def key_separation_problems(
    anchor_public_pem: bytes,
    audit_public_pem: Optional[bytes],
    *,
    anchor_secret: Optional[bytes] = None,
    error_digest_key: Optional[bytes] = None,
    env: Optional[Mapping[str, str]] = None,
) -> List[str]:
    """Reasons the anchor key is not separate; empty list means separate."""
    out: List[str] = []
    a_pub = _norm_pem(anchor_public_pem)
    if audit_public_pem is not None and a_pub == _norm_pem(audit_public_pem):
        out.append("shared_key:anchor_is_audit_key")
    if anchor_secret and error_digest_key:
        if error_digest_key == anchor_secret or error_digest_key in anchor_secret:
            out.append("shared_key:anchor_is_error_digest_key")
    e = os.environ if env is None else env
    a_val, a_file = e.get(ENV_ANCHOR_KEY), e.get(ENV_ANCHOR_KEY_FILE)
    a_bytes = (a_val or "").strip().encode() or _file_bytes(a_file)
    for name, val_var, file_var in (
        ("audit_key", ENV_AUDIT_KEY_PEM, ENV_AUDIT_KEY_PATH),
        ("error_digest_key", ENV_DIGEST_KEY, ENV_DIGEST_KEY_FILE),
    ):
        o_val, o_file = e.get(val_var), e.get(file_var)
        same = False
        if a_file and o_file and _real(a_file) == _real(o_file):
            same = True
        o_bytes = (o_val or "").strip().encode() or _file_bytes(o_file)
        if a_bytes and o_bytes and a_bytes == o_bytes:
            same = True
        if same:
            reason = f"shared_key:anchor_is_{name}"
            if reason not in out:
                out.append(reason)
    return out


def assert_key_separation(
    anchor_public_pem: bytes,
    audit_public_pem: Optional[bytes],
    **kw: Any,
) -> None:
    problems = key_separation_problems(anchor_public_pem, audit_public_pem, **kw)
    if problems:
        raise KeySeparationError(",".join(problems))


__all__ = [
    "ENV_ANCHOR_KEY",
    "ENV_ANCHOR_KEY_FILE",
    "ANCHOR_SECRET_ENV_VARS",
    "AnchorKeyError",
    "KeySeparationError",
    "AnchorPublicKey",
    "AnchorSigningKey",
    "RemoteAnchorSigner",
    "key_separation_problems",
    "assert_key_separation",
]

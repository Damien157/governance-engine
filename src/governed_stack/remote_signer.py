"""Key-provider seam for signing with a key the agent process cannot read.

``CryptoEngine(provider=...)`` already accepts any ``SigningKeyProvider``; this
module adds providers that keep private key bytes out of the agent's process,
plus a verify-only provider for verifiers:

- ``RemoteSignerKeyProvider``: delegates every signature to a caller-supplied
  transport (an HSM / KMS / signing sidecar on another host). It holds only the
  *pinned* public key and checks every returned signature against it before
  handing it back, so a misbehaving or substituted signer fails closed.
- ``HttpsRemoteSignerTransport``: a stdlib-only HTTPS-POST transport skeleton.
  **UNTESTED-LIVE**: unit tests drive it with an injected opener only; no live
  signer has been called. The wire format is a proposal, not a standard.
- ``PublicKeyOnlyProvider``: verify-only provider built from a pinned public
  PEM; ``sign()`` always raises. Used by the anchor verifier.

Default behaviour is unchanged: ``resolve_signing_key_provider`` still returns
LocalPEM / EnvKMS exactly as before. Nothing here is selected implicitly.
"""

from __future__ import annotations

import base64
import json
import urllib.request
from typing import Any, Callable, Dict, Optional

from .key_providers import (
    SigningKeyProvider,
    _fingerprint,
    _load_public,
    _public_pem_bytes,
    _verify_pss,
)


class RemoteSignerError(RuntimeError):
    """Remote signer unavailable or returned a signature that does not verify."""


def _pkcs1_ok(public_pem: bytes, data: bytes, signature: bytes) -> bool:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    try:
        _load_public(public_pem).verify(signature, data, padding.PKCS1v15(), hashes.SHA256())
        return True
    except Exception:
        return False


class PublicKeyOnlyProvider(SigningKeyProvider):
    """Verify-only provider from a pinned public key. Cannot sign."""

    def __init__(self, public_pem: bytes):
        self._public_key = _load_public(public_pem)
        self._public_pem = _public_pem_bytes(self._public_key)
        self._key_id = _fingerprint(self._public_pem)

    def sign(self, data: bytes) -> bytes:
        raise RemoteSignerError("PublicKeyOnlyProvider cannot sign (verify-only)")

    def verify(self, data: bytes, signature: bytes) -> bool:
        return _verify_pss(self._public_key, data, signature)

    @property
    def public_pem(self) -> bytes:
        return self._public_pem

    @property
    def key_id(self) -> str:
        return self._key_id


SignFn = Callable[[bytes, str], bytes]
"""Transport: ``sign_fn(data, scheme)`` -> raw signature bytes."""

SCHEME_PSS = "rsa-pss-sha256"
SCHEME_PKCS1 = "rsa-pkcs1v15-sha256"


class RemoteSignerKeyProvider(SigningKeyProvider):
    """Signs through a remote signer; the private key never enters this process.

    Fail closed: a transport exception, an empty / non-bytes reply, or a
    signature that does not verify under the pinned ``public_pem`` raises
    ``RemoteSignerError``.
    """

    def __init__(self, public_pem: bytes, sign_fn: SignFn, *, key_id: Optional[str] = None):
        self._verifier = PublicKeyOnlyProvider(public_pem)
        self._public_pem = self._verifier.public_pem
        self._sign_fn = sign_fn
        self._key_id = key_id or self._verifier.key_id

    def _remote(self, data: bytes, scheme: str) -> bytes:
        try:
            sig = self._sign_fn(bytes(data), scheme)
        except Exception as e:
            raise RemoteSignerError(f"remote_signer_unavailable:{type(e).__name__}") from e
        if not isinstance(sig, (bytes, bytearray)) or not sig:
            raise RemoteSignerError("remote_signer_bad_reply")
        return bytes(sig)

    def sign(self, data: bytes) -> bytes:
        sig = self._remote(data, SCHEME_PSS)
        if not self._verifier.verify(data, sig):
            raise RemoteSignerError("remote_signature_does_not_verify_under_pinned_key")
        return sig

    def sign_pkcs1(self, data: bytes) -> bytes:
        sig = self._remote(data, SCHEME_PKCS1)
        if not _pkcs1_ok(self._public_pem, data, sig):
            raise RemoteSignerError("remote_signature_does_not_verify_under_pinned_key")
        return sig

    def verify(self, data: bytes, signature: bytes) -> bool:
        return self._verifier.verify(data, signature)

    @property
    def public_pem(self) -> bytes:
        return self._public_pem

    @property
    def private_pem(self) -> None:
        return None

    @property
    def key_id(self) -> str:
        return self._key_id


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        raise RemoteSignerError(f"redirect_refused:{code}")


class HttpsRemoteSignerTransport:
    """UNTESTED-LIVE skeleton: POST ``{"scheme", "key_id", "data_b64"}`` to an
    HTTPS signer, expect ``{"signature_b64": ...}``.

    https only, redirects refused, fixed timeout. ``auth_header`` should be a
    credential held by the signing sidecar's deployment, not one the agent can
    read; this class cannot enforce that. Never called live in tests.
    """

    def __init__(
        self,
        url: str,
        *,
        key_id: str = "",
        auth_header: Optional[str] = None,
        timeout_s: float = 10.0,
        opener: Optional[Any] = None,
    ):
        if not url.startswith("https://"):
            raise ValueError("remote signer url must be https://")
        self.url = url
        self.key_id = key_id
        self._auth = auth_header
        self.timeout_s = timeout_s
        self._opener = opener or urllib.request.build_opener(_NoRedirect())

    def __call__(self, data: bytes, scheme: str) -> bytes:
        body = json.dumps(
            {"scheme": scheme, "key_id": self.key_id, "data_b64": base64.b64encode(data).decode()}
        ).encode()
        headers: Dict[str, str] = {"Content-Type": "application/json"}
        if self._auth:
            headers["Authorization"] = self._auth
        req = urllib.request.Request(self.url, data=body, headers=headers, method="POST")
        with self._opener.open(req, timeout=self.timeout_s) as resp:
            status = getattr(resp, "status", 200)
            if status != 200:
                raise RemoteSignerError(f"remote_signer_http_{status}")
            doc = json.loads(resp.read(65536).decode())
        return base64.b64decode(doc["signature_b64"], validate=True)


__all__ = [
    "RemoteSignerError",
    "PublicKeyOnlyProvider",
    "RemoteSignerKeyProvider",
    "HttpsRemoteSignerTransport",
    "SCHEME_PSS",
    "SCHEME_PKCS1",
]

"""Keyed, size-bucketed digest of exception text: the one helper for every path.

Exception and provider text can carry secrets (query values, one-time codes,
tokens with a known prefix). It is never stored, logged or returned in clear.
What is kept instead::

    {"error_class": "RuntimeError",
     "error_size_bucket": "<32" | "<256" | ">=256",
     "error_hmac": HMAC-SHA256(key, text)}   # only when a key is configured

Why keyed: an unkeyed ``sha256(text)`` plus the exact length is reversible
for short or predictable text (try every 6-digit code, or every suffix of a
known token prefix, and match the hash). HMAC under a key the log reader does
not hold makes a copy of the log alone useless for that. The exact length is
replaced by a coarse bucket.

Key: ``GOVERNANCE_ERROR_DIGEST_KEY`` (hex, at least 32 bytes) or
``GOVERNANCE_ERROR_DIGEST_KEY_FILE`` (path to a file holding at least 32 raw
bytes, or hex). It belongs to the process that writes audit rows (the stack /
sidecar / relay), never to the agent process; see docs/ERROR_DIGEST.md. With
no usable key the digest fails safe: class + bucket only, no hash of any kind.
The key itself never appears in a digest, a log line or an exception message
from this module (problems are reported by variable name only).

``error_digest`` and ``digest_text`` never raise.
"""

from __future__ import annotations

import binascii
import hashlib
import hmac
import logging
import os
import re
import threading
from typing import Any, Dict, Optional, Tuple

ENV_KEY = "GOVERNANCE_ERROR_DIGEST_KEY"
ENV_KEY_FILE = "GOVERNANCE_ERROR_DIGEST_KEY_FILE"
MIN_KEY_BYTES = 32
SIZE_BUCKETS = ("<32", "<256", ">=256")
DIGEST_KEYS = frozenset({"error_class", "error_size_bucket", "error_hmac"})

_UNPRINTABLE = "<unprintable>"
_NON_STR = "<non-str>"
_CLASS_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.:\-]{0,79}$")

_log = logging.getLogger("governed_stack.error_digest")
_lock = threading.Lock()
_file_cache: Dict[str, Tuple[int, Optional[bytes]]] = {}
_warned: set = set()


def _warn_once(what: str) -> None:
    if what in _warned:
        return
    _warned.add(what)
    # Variable names only, never a value.
    _log.warning("error digest key unusable (%s); storing error class + size bucket only", what)


def _decode_key(raw: bytes) -> Optional[bytes]:
    text = raw.strip()
    try:
        decoded = binascii.unhexlify(text) if text else b""
    except (binascii.Error, ValueError):
        decoded = raw  # raw bytes key (key file)
    return decoded if len(decoded) >= MIN_KEY_BYTES else None


def _key_from_file(path: str) -> Optional[bytes]:
    try:
        mtime = os.stat(path).st_mtime_ns
    except OSError:
        _warn_once(f"{ENV_KEY_FILE} unreadable")
        return None
    with _lock:
        cached = _file_cache.get(path)
        if cached is not None and cached[0] == mtime:
            return cached[1]
    try:
        with open(path, "rb") as fh:
            key = _decode_key(fh.read(4096))
    except OSError:
        key = None
    if key is None:
        _warn_once(f"{ENV_KEY_FILE} unreadable or shorter than {MIN_KEY_BYTES} bytes")
    with _lock:
        _file_cache[path] = (mtime, key)
    return key


def current_key(environ: Optional[Any] = None) -> Optional[bytes]:
    """The configured digest key, or None (fail safe: no hash at all)."""
    env = os.environ if environ is None else environ
    try:
        val = env.get(ENV_KEY)
        if val:
            key = _decode_key(val.encode("utf-8", "surrogatepass"))
            if key is None:
                _warn_once(f"{ENV_KEY} is not hex of at least {MIN_KEY_BYTES} bytes")
            return key
        path = env.get(ENV_KEY_FILE)
        if path:
            return _key_from_file(path)
    except Exception:
        return None
    return None


def size_bucket(n: int) -> str:
    if n < 32:
        return "<32"
    if n < 256:
        return "<256"
    return ">=256"


def _safe_class(error_class: Any) -> str:
    try:
        if isinstance(error_class, str) and _CLASS_RE.match(error_class):
            return error_class
    except Exception:
        pass
    return "<unnamed>"


def digest_text(error_class: Any, text: Any, *, key: Optional[bytes] = None,
                environ: Optional[Any] = None) -> Dict[str, Any]:
    """Digest of ``text`` labelled ``error_class``. Never raises."""
    try:
        if not isinstance(text, str):
            text = _NON_STR
        out: Dict[str, Any] = {
            "error_class": _safe_class(error_class),
            "error_size_bucket": size_bucket(len(text)),
        }
        k = key if key is not None else current_key(environ)
        if k:
            out["error_hmac"] = hmac.new(
                k, text.encode("utf-8", "surrogatepass"), hashlib.sha256
            ).hexdigest()
        return out
    except Exception:
        return {"error_class": "<unnamed>", "error_size_bucket": "<32"}


def error_digest(exc: BaseException, detail: Optional[str] = None, *,
                 key: Optional[bytes] = None, environ: Optional[Any] = None) -> Dict[str, Any]:
    """Digest of an exception: type name + bucket (+ keyed HMAC). Never raises.

    Only ``str(exc)`` (or ``detail``) is digested; repr, args, ``__cause__``,
    ``__context__`` and tracebacks are never read.
    """
    try:
        cls = type(exc).__name__
    except Exception:
        cls = "<unnamed>"
    if detail is None:
        try:
            text: Any = str(exc)
        except Exception:  # crafted __str__ that raises / returns non-str
            text = _UNPRINTABLE
    else:
        text = detail
    return digest_text(cls, text, key=key, environ=environ)


def short_tag(digest: Dict[str, Any]) -> str:
    """Compact ``class[:hmac16]`` for notes; no hash if there is no key."""
    try:
        h = digest.get("error_hmac")
        return f"{digest.get('error_class', '<unnamed>')}" + (f":{h[:16]}" if h else "")
    except Exception:
        return "<unnamed>"


__all__ = [
    "ENV_KEY",
    "ENV_KEY_FILE",
    "MIN_KEY_BYTES",
    "SIZE_BUCKETS",
    "DIGEST_KEYS",
    "current_key",
    "digest_text",
    "error_digest",
    "short_tag",
    "size_bucket",
]

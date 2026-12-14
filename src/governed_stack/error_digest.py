"""Keyed, size-bucketed digest of exception text: the one helper for every path.

Exception and provider text can carry secrets (query values, one-time codes,
tokens with a known prefix). It is never stored, logged or returned in clear.
What is kept instead::

    with a key:  {"error_class": "RuntimeError", "error_size_bucket": "<32"|"<256"|">=256",
                  "error_hmac": HMAC-SHA256(key, text), "key_id": "<8 hex>"}
    no key:      {"error_class": ..., "error_size_bucket": ...,
                  "error_hmac": None, "error_hmac_reason": "no_key" | "bad_key"}
    internal failure (never expected):
                 {"error_class": "<unknown>", "error_size_bucket": "<unknown>", "digest_failed": True}

Why keyed: an unkeyed ``sha256(text)`` plus the exact length is reversible
for short or predictable text (try every 6-digit code, or every suffix of a
known token prefix, and match the hash). HMAC under a key the log reader does
not hold makes a copy of the log alone useless for that. The exact length is
replaced by a coarse bucket.

Key: ``GOVERNANCE_ERROR_DIGEST_KEY`` (hex text, at least 32 bytes decoded) or
``GOVERNANCE_ERROR_DIGEST_KEY_FILE`` (path to a file holding at least 32 raw
bytes, or hex text). It is converted to ``bytes`` exactly once, in
``key_status``; anything else is a misconfiguration (``bad_key``), never a
silent fallback. It belongs to the process that writes audit rows (the stack /
sidecar / relay), never to the agent process; see docs/ERROR_DIGEST.md: until
that separation is enforced, any process that can read the variable can read
the key, and the brute-force protection depends on that.

``key_id`` is the first 8 hex of HMAC-SHA256(key, KEY_ID_LABEL), so a rotation
is visible in the log without revealing anything about the key.

``GOVERNANCE_ERROR_DIGEST_REQUIRED=1`` makes a missing or bad key a start-up
error (``require_key_at_startup``, called by GovernedStack and MailRelay).

``error_digest`` and ``digest_text`` never raise. The key itself never appears
in a digest, a log line or an exception message from this module (problems are
reported by variable name only).
"""

from __future__ import annotations

import binascii
import builtins
import hashlib
import hmac
import logging
import os
import re
import sqlite3
import sys
import threading
from typing import Any, Dict, Optional, Tuple

ENV_KEY = "GOVERNANCE_ERROR_DIGEST_KEY"
ENV_KEY_FILE = "GOVERNANCE_ERROR_DIGEST_KEY_FILE"
ENV_REQUIRED = "GOVERNANCE_ERROR_DIGEST_REQUIRED"
MIN_KEY_BYTES = 32
SIZE_BUCKETS = ("<32", "<256", ">=256")
KEY_ID_LABEL = b"governance-error-digest-key-id"
DIGEST_KEYS = frozenset({"error_class", "error_size_bucket", "error_hmac", "key_id"})
NO_KEY_FIELDS = frozenset({"error_class", "error_size_bucket", "error_hmac", "error_hmac_reason"})
FAILED_DIGEST: Dict[str, Any] = {
    "error_class": "<unknown>",
    "error_size_bucket": "<unknown>",
    "digest_failed": True,
}
REASON_NO_KEY = "no_key"
REASON_BAD_KEY = "bad_key"
CLASS_MAX = 40

_UNPRINTABLE = "<unprintable>"
_NON_STR = "<non-str>"
# fullmatch only: with re.match, "$" also matches before a trailing "\n".
_CLASS_RE = re.compile(r"[A-Za-z0-9_.]{1,%d}" % CLASS_MAX)

# --- Exception class allowlist -------------------------------------------
# A class label is stored only for (a) Python built-in exceptions (the
# BaseException subclasses in ``builtins``) and (b) exception classes defined
# in this repo, listed explicitly as (module, name). From a class OBJECT the
# check is by identity (``builtins.<name> is cls`` / ``sys.modules[mod].<name>
# is cls``), so a run-time ``type("ValueError", ...)`` or a class with a
# spoofed ``__module__`` never passes as the real one. Everything else,
# including any name that could carry a secret, is "<invalid>".
BUILTIN_EXCEPTIONS = frozenset(
    o for o in vars(builtins).values() if isinstance(o, type) and issubclass(o, BaseException)
)
BUILTIN_EXCEPTION_NAMES = frozenset(c.__name__ for c in BUILTIN_EXCEPTIONS)
REPO_EXCEPTIONS = frozenset({
    ("certified_governance_unified", "AuditWriterLockTimeout"),
    ("certified_governance_unified", "GovernanceAuthError"),
    ("certified_governance_unified", "VoucherMismatchError"),
    ("governed_stack.bio_semantic_judge", "StubScorerError"),
    ("governed_stack.connectors", "ContentBindingError"),
    ("governed_stack.contracts", "IntentValidationError"),
    ("governed_stack.error_digest", "ErrorDigestKeyError"),
    ("governed_stack.mail", "SendBlocked"),
    ("governed_stack.mail_relay", "_StopRun"),
    ("governed_stack.mail_relay_providers", "ProviderError"),
})
REPO_EXCEPTION_NAMES = frozenset(n for _, n in REPO_EXCEPTIONS)
# The only third-party (stdlib, non-builtin) classes: the audit write path
# raises these, and "audit write failed: <invalid>" is where the type matters
# most. Matched by identity only; labelled with their dotted name.
STDLIB_EXCEPTIONS: Dict[type, str] = {
    sqlite3.OperationalError: "sqlite3.OperationalError",
    sqlite3.IntegrityError: "sqlite3.IntegrityError",
}
STDLIB_EXCEPTION_NAMES = frozenset(STDLIB_EXCEPTIONS.values())
# ProviderError digests are labelled "ProviderError.<kind>" (mail_relay_providers.KIND_*).
PROVIDER_KINDS = frozenset({
    "credential_missing", "credential_scope_refused", "unreachable", "rate_limited",
    "rejected", "server_error", "timeout", "bad_response", "refused_endpoint",
})
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")

_log = logging.getLogger("governed_stack.error_digest")
_lock = threading.Lock()
_file_cache: Dict[str, Tuple[int, Optional[bytes]]] = {}
_warned: set = set()


class ErrorDigestKeyError(RuntimeError):
    """Required digest key missing or unusable (message names variables only)."""


def _warn_once(what: str) -> None:
    if what in _warned:
        return
    _warned.add(what)
    # Variable names only, never a value.
    _log.warning("error digest key unusable (%s); storing error_hmac=null with a reason", what)


def coerce_key(raw: Any) -> Optional[bytes]:
    """The one key conversion: hex ``str`` -> bytes; raw ``bytes`` as-is.

    Returns None for anything else (wrong type, non-hex text, too short): a
    misconfiguration, reported as ``bad_key``, never silently used.
    """
    if isinstance(raw, (bytes, bytearray, memoryview)):
        key = bytes(raw)
    elif isinstance(raw, str):
        text = raw.strip()
        if not text or len(text) % 2 or not _HEX_RE.match(text):
            return None
        try:
            key = binascii.unhexlify(text)
        except (binascii.Error, ValueError):
            return None
    else:
        return None
    return key if len(key) >= MIN_KEY_BYTES else None


def _key_from_file(path: str) -> Optional[bytes]:
    try:
        mtime = os.stat(path).st_mtime_ns
    except (OSError, TypeError, ValueError):
        return None
    with _lock:
        cached = _file_cache.get(path)
        if cached is not None and cached[0] == mtime:
            return cached[1]
    try:
        with open(path, "rb") as fh:
            data = fh.read(4096)
    except OSError:
        data = b""
    stripped = data.strip()
    key: Optional[bytes] = None
    if stripped and _HEX_RE.match(stripped.decode("latin-1")):
        key = coerce_key(stripped.decode("ascii"))  # hex text in the file
    if key is None:
        key = coerce_key(data)  # raw bytes
    with _lock:
        _file_cache[path] = (mtime, key)
    return key


def key_status(environ: Optional[Any] = None) -> Tuple[Optional[bytes], Optional[str]]:
    """``(key_bytes, None)`` or ``(None, "no_key" | "bad_key")``. Never raises."""
    env = os.environ if environ is None else environ
    try:
        val = env.get(ENV_KEY)
        if val is not None and val != "" and val != b"":
            key = coerce_key(val)
            if key is None:
                _warn_once(f"{ENV_KEY} is not hex text / raw bytes of at least {MIN_KEY_BYTES} bytes")
                return None, REASON_BAD_KEY
            return key, None
        path = env.get(ENV_KEY_FILE)
        if path:
            if isinstance(path, bytes):
                path = os.fsdecode(path)
            key = _key_from_file(path)
            if key is None:
                _warn_once(f"{ENV_KEY_FILE} unreadable or shorter than {MIN_KEY_BYTES} bytes")
                return None, REASON_BAD_KEY
            return key, None
    except Exception:
        return None, REASON_BAD_KEY
    return None, REASON_NO_KEY


def current_key(environ: Optional[Any] = None) -> Optional[bytes]:
    """The configured digest key as ``bytes``, or None."""
    return key_status(environ)[0]


def key_id(key: bytes) -> str:
    """First 8 hex of HMAC-SHA256(key, KEY_ID_LABEL): stable per key, not a hash of it."""
    return hmac.new(key, KEY_ID_LABEL, hashlib.sha256).hexdigest()[:8]


def _truthy(v: Any) -> bool:
    if isinstance(v, bytes):
        v = v.decode("latin-1")
    return str(v or "").strip().lower() in ("1", "true", "yes", "on")


def require_key_at_startup(environ: Optional[Any] = None, *, required: Optional[bool] = None) -> None:
    """Fail start-up when a key is required (``GOVERNANCE_ERROR_DIGEST_REQUIRED=1``) but
    missing or unusable. Names variables only, never a value."""
    env = os.environ if environ is None else environ
    if required is None:
        required = _truthy(env.get(ENV_REQUIRED))
    if not required:
        return
    key, reason = key_status(env)
    if key is None:
        what = "missing" if reason == REASON_NO_KEY else "unusable (not hex / too short / unreadable)"
        raise ErrorDigestKeyError(
            f"{ENV_REQUIRED} is set but the error digest key is {what}: set {ENV_KEY} "
            f"(hex, >= {MIN_KEY_BYTES} bytes) or {ENV_KEY_FILE} in this (sidecar) process; "
            "refusing to start"
        )


def size_bucket(n: int) -> str:
    if n < 32:
        return "<32"
    if n < 256:
        return "<256"
    return ">=256"


def _allowed_name(name: str) -> bool:
    if name in BUILTIN_EXCEPTION_NAMES or name in REPO_EXCEPTION_NAMES or name in STDLIB_EXCEPTION_NAMES:
        return True
    mod, _, leaf = name.rpartition(".")
    if mod == "ProviderError":
        return leaf in PROVIDER_KINDS
    return bool(mod) and (mod, leaf) in REPO_EXCEPTIONS  # dotted module.Class form


def safe_class(error_class: Any) -> str:
    """A class label only if it is an allowlisted exception name, at most 40
    chars of [A-Za-z0-9_.] (fullmatch); else '<invalid>'.

    Built-in exception names, this repo's exception classes (bare or as
    ``module.Class``) and ``ProviderError.<kind>`` pass; any other string,
    however clean it looks (e.g. ``sk_live_...``), is dropped whole.
    """
    if isinstance(error_class, str) and _CLASS_RE.fullmatch(error_class) and _allowed_name(error_class):
        return error_class
    return "<invalid>"


def class_label(cls: Any) -> str:
    """Label for an exception CLASS, decided by identity, not by its name.

    A class whose name matches a built-in or repo class but is not that very
    object (a run-time ``type("ValueError", (Exception,), {})``, a spoofed
    ``__module__``) gets "<invalid>", never the real class's label.
    """
    try:
        for known, label in STDLIB_EXCEPTIONS.items():
            if cls is known:
                return label
        name = cls.__name__
        if not isinstance(name, str) or not _CLASS_RE.fullmatch(name):
            return "<invalid>"
        if cls in BUILTIN_EXCEPTIONS and getattr(builtins, name, None) is cls:
            return name
        mod = cls.__module__
        if (mod, name) in REPO_EXCEPTIONS:
            m = sys.modules.get(mod)
            if m is not None and vars(m).get(name) is cls:
                return name
    except Exception:
        pass
    return "<invalid>"


_safe_class = safe_class  # backward-compatible alias


def _resolve_key(key: Any, environ: Optional[Any]) -> Tuple[Optional[bytes], Optional[str]]:
    if key is None:
        return key_status(environ)
    k = coerce_key(key)
    return (k, None) if k is not None else (None, REASON_BAD_KEY)


def digest_text(error_class: Any, text: Any, *, key: Any = None,
                environ: Optional[Any] = None) -> Dict[str, Any]:
    """Digest of ``text`` labelled ``error_class``. Never raises."""
    try:
        if not isinstance(text, str):
            text = _NON_STR
        out: Dict[str, Any] = {
            "error_class": safe_class(error_class),
            "error_size_bucket": size_bucket(len(text)),
        }
        k, reason = _resolve_key(key, environ)
        if k is not None:
            out["error_hmac"] = hmac.new(
                k, text.encode("utf-8", "surrogatepass"), hashlib.sha256
            ).hexdigest()
            out["key_id"] = key_id(k)
        else:
            out["error_hmac"] = None
            out["error_hmac_reason"] = reason or REASON_BAD_KEY
        return out
    except Exception:
        return dict(FAILED_DIGEST)


def error_digest(exc: BaseException, detail: Optional[str] = None, *,
                 key: Any = None, environ: Optional[Any] = None) -> Dict[str, Any]:
    """Digest of an exception: type name + bucket (+ keyed HMAC). Never raises.

    Only ``str(exc)`` (or ``detail``) is digested; repr, args, ``__cause__``,
    ``__context__`` and tracebacks are never read.
    """
    try:
        try:
            cls: Any = class_label(type(exc))
        except Exception:
            cls = None
        if detail is None:
            try:
                text: Any = str(exc)
            except Exception:  # crafted __str__ that raises / returns non-str
                text = _UNPRINTABLE
        else:
            text = detail
        return digest_text(cls, text, key=key, environ=environ)
    except Exception:
        return dict(FAILED_DIGEST)


def short_tag(digest: Dict[str, Any]) -> str:
    """Compact ``class[:hmac16]`` for notes; no hash if there is no key."""
    try:
        h = digest.get("error_hmac")
        return f"{digest.get('error_class', '<unknown>')}" + (f":{h[:16]}" if h else "")
    except Exception:
        return "<unknown>"


__all__ = [
    "ENV_KEY",
    "ENV_KEY_FILE",
    "ENV_REQUIRED",
    "MIN_KEY_BYTES",
    "SIZE_BUCKETS",
    "KEY_ID_LABEL",
    "DIGEST_KEYS",
    "NO_KEY_FIELDS",
    "FAILED_DIGEST",
    "ErrorDigestKeyError",
    "coerce_key",
    "current_key",
    "digest_text",
    "error_digest",
    "key_id",
    "key_status",
    "require_key_at_startup",
    "safe_class",
    "class_label",
    "BUILTIN_EXCEPTIONS",
    "REPO_EXCEPTIONS",
    "PROVIDER_KINDS",
    "STDLIB_EXCEPTIONS",
    "short_tag",
    "size_bucket",
]

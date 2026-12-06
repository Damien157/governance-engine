"""Customer-operable HTTP sidecar over the live govern gate (check-only).

Stdlib ``http.server`` only — no FastAPI / heavy web deps.
Never sends mail/calendar/social/algorithm/bio; ``POST /v1/check`` runs govern/adapters
in check mode only (algorithm includes QUANTUM + spectrum audit fields). Sketches stay off this path.

There is intentionally **no** ``POST /v1/execute``: remote arbitrary side
effects are unsafe. Mutations go through in-process ``GovernedActionBus``
(library-side only); this sidecar remains check-only.

0.4.1: multi-tenant lite (API-key → tenant + isolated audit DB) and
in-memory rate limits per tenant on ``/v1/*``.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import hmac
import http.client
import json
import os
import socket
import socketserver
import stat
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

from .algorithm import intent_for_scan as algorithm_intent_for_scan
from .bio import intent_for_scan as bio_intent_for_scan
from .bio_semantic_judge import (
    DEFAULT_JUDGE,
    BioRequest,
    BioSemanticJudge,
    govern_bio_request,
)
from .calendar import intent_for_scan as calendar_intent_for_scan
from .contracts import (
    ALGORITHM_SCAN_FORBIDDEN,
    BIO_SCAN_REJECT_KEYS,
    BIO_VOUCHER_TTL_DEFAULT,
    GOV_INTENT_INVALID,
    GOV_RATE_LIMIT,
    IntentValidationError,
    _reject_forbidden_scan_keys,
)
from .mail import intent_for_scan as mail_intent_for_scan
from .mail_bio import mail_bio_check_async, record_mail_bio_denial
from .quantum_line import attach_quantum
from .social import intent_for_scan as social_intent_for_scan
from .spectral_audit import attach_spectrum
from .stack import GovernedStack, ensure_import_paths

ensure_import_paths()

try:
    from certified_governance_unified import CryptoEngine
except Exception:  # pragma: no cover
    CryptoEngine = None  # type: ignore

# Package version (customer ops milestone bumps __init__.__version__).
try:
    from . import __version__ as _PKG_VERSION
except Exception:  # pragma: no cover
    _PKG_VERSION = "0.0.0"

_REPO_ROOT = Path(__file__).resolve().parents[2]
_DEFAULT_ARTIFACTS = _REPO_ROOT / "artifacts" / "customer"
_DEFAULT_DB = _DEFAULT_ARTIFACTS / "audit.db"
_DEFAULT_KEY = _DEFAULT_ARTIFACTS / "signing_key.pem"
_DEFAULT_TENANTS_ROOT = _REPO_ROOT / "artifacts" / "tenants"

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8080
DEFAULT_RATE_LIMIT_PER_MIN = 60


def _env(name: str, default: Optional[str] = None) -> Optional[str]:
    val = os.environ.get(name)
    if val is None or val == "":
        return default
    return val


def load_sidecar_config(
    *,
    db_path: Optional[str] = None,
    signing_key_path: Optional[str] = None,
    host: Optional[str] = None,
    port: Optional[int] = None,
    api_key: Optional[str] = None,
    rate_limit_per_min: Optional[int] = None,
) -> Dict[str, Any]:
    """Resolve sidecar config from explicit args + env (explicit wins)."""
    db = db_path or _env("GOVERNANCE_DB_PATH") or str(_DEFAULT_DB)
    key = signing_key_path or _env("GOVERNANCE_SIGNING_KEY_PATH") or str(_DEFAULT_KEY)
    h = host or _env("GOVERNANCE_HOST") or DEFAULT_HOST
    p_raw = port if port is not None else _env("GOVERNANCE_PORT")
    if p_raw is None:
        p = DEFAULT_PORT
    else:
        p = int(p_raw)
    key_hdr = api_key if api_key is not None else _env("GOVERNANCE_API_KEY")
    require_persisted = _env("GOVERNANCE_REQUIRE_PERSISTED_KEY", "0") == "1"
    if rate_limit_per_min is not None:
        rl = int(rate_limit_per_min)
    else:
        rl = int(_env("GOVERNANCE_RATE_LIMIT_PER_MIN", str(DEFAULT_RATE_LIMIT_PER_MIN)) or str(DEFAULT_RATE_LIMIT_PER_MIN))
    return {
        "db_path": db,
        "signing_key_path": key,
        "host": h,
        "port": p,
        "api_key": key_hdr,
        "require_persisted_key": require_persisted,
        "rate_limit_per_min": rl,
        "master_api_key": _env("GOVERNANCE_MASTER_API_KEY"),
        # deploy/no-creds: the sidecar (not the agent) runs the sealed draft
        # adapter and writes the spool, so the audit signing key never needs
        # to be in the agent's container. Unset = POST /v1/mail/draft disabled.
        "draft_spool_dir": _env("GOVERNANCE_DRAFT_SPOOL_DIR"),
        "draft_allowlist": _env("GOVERNANCE_DRAFT_ALLOWLIST"),
        # Empty allowlist refuses every draft (same rule as mail_relay) unless
        # this dev-only opt-out is explicitly set.
        "draft_allow_any_recipient": (_env("GOVERNANCE_DRAFT_ALLOW_ANY_RECIPIENT") or "")
        .strip()
        .lower()
        in ("1", "true", "yes", "on"),
    }


def _run_coro(coro: Any) -> Any:
    """Run an async coroutine from a sync HTTP handler thread."""

    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()


# ---------------------------------------------------------------------------
# Rate limiting (sliding window, in-memory, per tenant / bucket key)
# ---------------------------------------------------------------------------


class RateLimiter:
    """Thread-safe sliding-window limiter: ``limit`` requests per ``window_s``.

    ``limit <= 0`` disables limiting (always allow).
    """

    def __init__(self, limit: int = DEFAULT_RATE_LIMIT_PER_MIN, window_s: float = 60.0) -> None:
        self.limit = int(limit)
        self.window_s = float(window_s)
        self._lock = threading.Lock()
        self._hits: Dict[str, Deque[float]] = defaultdict(deque)

    def allow(self, key: str) -> bool:
        if self.limit <= 0:
            return True
        now = time.monotonic()
        cutoff = now - self.window_s
        with self._lock:
            q = self._hits[key]
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= self.limit:
                return False
            q.append(now)
            return True

    def reset(self, key: Optional[str] = None) -> None:
        with self._lock:
            if key is None:
                self._hits.clear()
            else:
                self._hits.pop(key, None)


# ---------------------------------------------------------------------------
# Multi-tenant lite
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TenantSpec:
    """One tenant's bind: API key + isolated audit DB (+ optional signing key)."""

    tenant_id: str
    api_key: str
    db_path: str
    signing_key_path: str


def _parse_api_keys_csv(raw: str) -> Dict[str, str]:
    """Parse ``tenant1:key1,tenant2:key2`` → {tenant_id: api_key}."""
    out: Dict[str, str] = {}
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        if ":" not in part:
            raise ValueError(f"GOVERNANCE_API_KEYS entry missing ':': {part!r}")
        tid, key = part.split(":", 1)
        tid = tid.strip()
        key = key.strip()
        if not tid or not key:
            raise ValueError(f"GOVERNANCE_API_KEYS empty tenant or key in {part!r}")
        out[tid] = key
    return out



def _resolve_tenant_signing_key(
    tenant_id: str,
    *,
    explicit: str,
    per_tenant_path: Path,
    default_signing_key: str,
    require_persisted: bool,
) -> str:
    """Pick a tenant signing PEM path.

    Under ``require_persisted`` (GOVERNANCE_REQUIRE_PERSISTED_KEY=1), never fall
    back to the shared default key — missing per-tenant PEM fails closed.
    """
    sk = (explicit or "").strip()
    if sk:
        if require_persisted and not Path(sk).is_file():
            raise FileNotFoundError(
                f"tenant {tenant_id!r}: require_persisted_key is set but "
                f"signing_key_path {sk!r} does not exist — refusing to start "
                "with a missing tenant PEM."
            )
        return sk
    if per_tenant_path.is_file():
        return str(per_tenant_path)
    if require_persisted:
        raise FileNotFoundError(
            f"tenant {tenant_id!r}: require_persisted_key is set but per-tenant "
            f"PEM {str(per_tenant_path)!r} is missing — refusing shared default "
            f"signing key fallback ({default_signing_key!r})."
        )
    return default_signing_key


def _tenant_specs_from_env(
    *,
    default_signing_key: str,
    tenants_root: Optional[Path] = None,
    require_persisted_key: bool = False,
) -> Optional[Dict[str, TenantSpec]]:
    """Build tenant specs from GOVERNANCE_TENANTS_JSON or GOVERNANCE_API_KEYS.

    Returns None when neither multi-tenant env var is set (single-tenant mode).
    When ``require_persisted_key`` is true, each tenant must have its own PEM
    (explicit path or ``tenants/<id>/signing_key.pem``); shared default fallback
    is refused.
    """
    root = tenants_root or _DEFAULT_TENANTS_ROOT
    json_raw = _env("GOVERNANCE_TENANTS_JSON")
    if json_raw:
        data = json.loads(json_raw)
        if not isinstance(data, dict):
            raise ValueError("GOVERNANCE_TENANTS_JSON must be a JSON object")
        specs: Dict[str, TenantSpec] = {}
        for tid, cfg in data.items():
            tid_s = str(tid).strip()
            if not tid_s:
                continue
            if not isinstance(cfg, dict):
                raise ValueError(f"tenant {tid_s!r} config must be an object")
            api_key = str(cfg.get("api_key") or "").strip()
            if not api_key:
                raise ValueError(f"tenant {tid_s!r} missing api_key")
            db_path = str(cfg.get("db_path") or (root / tid_s / "audit.db"))
            sk = _resolve_tenant_signing_key(
                tid_s,
                explicit=str(cfg.get("signing_key_path") or ""),
                per_tenant_path=root / tid_s / "signing_key.pem",
                default_signing_key=default_signing_key,
                require_persisted=require_persisted_key,
            )
            specs[tid_s] = TenantSpec(
                tenant_id=tid_s,
                api_key=api_key,
                db_path=db_path,
                signing_key_path=sk,
            )
        return specs or None

    csv_raw = _env("GOVERNANCE_API_KEYS")
    if csv_raw:
        mapping = _parse_api_keys_csv(csv_raw)
        specs = {}
        for tid, api_key in mapping.items():
            sk = _resolve_tenant_signing_key(
                tid,
                explicit="",
                per_tenant_path=root / tid / "signing_key.pem",
                default_signing_key=default_signing_key,
                require_persisted=require_persisted_key,
            )
            specs[tid] = TenantSpec(
                tenant_id=tid,
                api_key=api_key,
                db_path=str(root / tid / "audit.db"),
                signing_key_path=sk,
            )
        return specs or None

    return None


class TenantRegistry:
    """Resolve ``X-API-Key`` → tenant id + ``SidecarService`` (isolated DB).

    Optional master key (``GOVERNANCE_MASTER_API_KEY``) + ``X-Tenant-Id`` selects
    any configured tenant. Primary auth remains a tenant-mapped API key.
    """

    def __init__(
        self,
        specs: Dict[str, TenantSpec],
        *,
        master_api_key: Optional[str] = None,
        rate_limit_per_min: int = DEFAULT_RATE_LIMIT_PER_MIN,
        base_config: Optional[Dict[str, Any]] = None,
        crypto_factory: Optional[Callable[[str], Any]] = None,
        service_factory: Optional[Callable[[TenantSpec], "SidecarService"]] = None,
    ) -> None:
        if not specs:
            raise ValueError("TenantRegistry requires at least one tenant")
        self.specs = dict(specs)
        self.master_api_key = master_api_key or None
        self.base_config = dict(base_config or {})
        self.rate_limiter = RateLimiter(rate_limit_per_min)
        self._crypto_factory = crypto_factory
        self._service_factory = service_factory
        self._services: Dict[str, SidecarService] = {}
        self._lock = threading.Lock()
        self._api_key_index: Dict[str, str] = {}
        for spec in self.specs.values():
            if spec.api_key in self._api_key_index:
                raise ValueError(f"duplicate API key for tenants {self._api_key_index[spec.api_key]!r} and {spec.tenant_id!r}")
            self._api_key_index[spec.api_key] = spec.tenant_id

    @classmethod
    def from_env(
        cls,
        base_config: Optional[Dict[str, Any]] = None,
        *,
        crypto_factory: Optional[Callable[[str], Any]] = None,
        service_factory: Optional[Callable[[TenantSpec], "SidecarService"]] = None,
    ) -> Optional["TenantRegistry"]:
        cfg = dict(base_config or load_sidecar_config())
        default_key = str(cfg.get("signing_key_path") or _DEFAULT_KEY)
        require = bool(cfg.get("require_persisted_key")) or (
            _env("GOVERNANCE_REQUIRE_PERSISTED_KEY", "0") == "1"
        )
        cfg["require_persisted_key"] = require
        specs = _tenant_specs_from_env(
            default_signing_key=default_key,
            require_persisted_key=require,
        )
        if specs is None:
            return None
        reg = cls(
            specs,
            master_api_key=cfg.get("master_api_key") or _env("GOVERNANCE_MASTER_API_KEY"),
            rate_limit_per_min=int(cfg.get("rate_limit_per_min") or DEFAULT_RATE_LIMIT_PER_MIN),
            base_config=cfg,
            crypto_factory=crypto_factory,
            service_factory=service_factory,
        )
        if require:
            # Fail at registry construction, not on first /v1/check.
            reg.preflight_stacks()
        return reg

    def tenant_ids(self) -> List[str]:
        return sorted(self.specs.keys())

    def get_service(self, tenant_id: str) -> "SidecarService":
        with self._lock:
            svc = self._services.get(tenant_id)
            if svc is not None:
                return svc
            spec = self.specs[tenant_id]
            Path(spec.db_path).parent.mkdir(parents=True, exist_ok=True)
            Path(spec.signing_key_path).parent.mkdir(parents=True, exist_ok=True)
            if self._service_factory is not None:
                svc = self._service_factory(spec)
            else:
                svc = self._build_service(spec)
            self._services[tenant_id] = svc
            return svc

    def preflight_stacks(self) -> None:
        """Eager-build every tenant stack (fail-closed under require_persisted_key)."""
        for tid in self.tenant_ids():
            self.get_service(tid)

    def _build_service(self, spec: TenantSpec) -> "SidecarService":
        crypto = None
        if self._crypto_factory is not None:
            crypto = self._crypto_factory(spec.signing_key_path)
        cfg = {
            **self.base_config,
            "db_path": spec.db_path,
            "signing_key_path": spec.signing_key_path,
            "api_key": spec.api_key,
            # Per-tenant services do not nest another registry.
            "_skip_registry": True,
        }
        return SidecarService(config=cfg, crypto=crypto)

    def resolve(
        self,
        api_key: Optional[str],
        tenant_header: Optional[str] = None,
    ) -> Tuple[Optional[str], Optional["SidecarService"], Optional[str]]:
        """Return ``(tenant_id, service, error_reason)``."""
        if not api_key:
            return None, None, "missing or invalid X-API-Key"
        if self.master_api_key and hmac.compare_digest(api_key, self.master_api_key):
            tid = (tenant_header or "").strip()
            if not tid:
                return None, None, "X-Tenant-Id required with master key"
            if tid not in self.specs:
                return None, None, f"unknown tenant {tid!r}"
            return tid, self.get_service(tid), None
        mapped = self._api_key_index.get(api_key)
        if mapped is None:
            return None, None, "missing or invalid X-API-Key"
        tid = mapped
        if tenant_header and tenant_header.strip() and tenant_header.strip() != tid:
            return None, None, "X-Tenant-Id mismatch for API key"
        return tid, self.get_service(tid), None

    def readiness(self) -> Tuple[bool, List[str]]:
        reasons: List[str] = []
        require = bool(self.base_config.get("require_persisted_key"))
        default_key = str(self.base_config.get("signing_key_path") or _DEFAULT_KEY)
        default_abs = os.path.abspath(default_key)
        for tid in self.tenant_ids():
            spec = self.specs[tid]
            key_path = Path(spec.signing_key_path)
            if require and os.path.abspath(str(key_path)) == default_abs:
                reasons.append(
                    f"tenant {tid}: signing key is shared default under "
                    "require_persisted_key — per-tenant PEM required"
                )
            if not key_path.is_file() and not _env("GOVERNANCE_SIGNING_KEY_PEM"):
                reasons.append(f"tenant {tid}: signing key path missing: {key_path}")
            db_parent = Path(spec.db_path).parent
            try:
                db_parent.mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                reasons.append(f"tenant {tid}: audit db parent not creatable: {exc}")
                continue
            if not os.access(db_parent, os.W_OK):
                reasons.append(f"tenant {tid}: audit db parent not writable: {db_parent}")
        return (len(reasons) == 0), reasons

    def metrics_prometheus(self) -> str:
        parts: List[str] = []
        for tid in self.tenant_ids():
            parts.append(f"# tenant={tid}")
            try:
                parts.append(self.get_service(tid).metrics_prometheus())
            except Exception as exc:  # pragma: no cover
                parts.append(f"# metrics_error tenant={tid}: {exc}\n")
        return "\n".join(parts) if parts else "# no metrics\n"


class SidecarService:
    """Holds one GovernedStack + readiness / check helpers for the HTTP layer.

    When multi-tenant env is set (or ``registry=`` passed), HTTP resolves a
    per-tenant service via ``TenantRegistry``; otherwise single-tenant behavior
    is unchanged.
    """

    def __init__(
        self,
        config: Optional[Dict[str, Any]] = None,
        stack: Optional[GovernedStack] = None,
        *,
        crypto: Any = None,
        registry: Optional[TenantRegistry] = None,
        bio_semantic_judge: Optional[BioSemanticJudge] = None,
    ) -> None:
        # Bio semantic judge for channel=bio (default: offline stub classifier).
        # Multi-tenant: inject per tenant via TenantRegistry(service_factory=...).
        if bio_semantic_judge is None:
            bio_semantic_judge = DEFAULT_JUDGE
        if not isinstance(bio_semantic_judge, BioSemanticJudge):
            raise TypeError("bio_semantic_judge must be a BioSemanticJudge")
        self.bio_semantic_judge = bio_semantic_judge
        self.config = dict(config or load_sidecar_config())
        self.api_key: Optional[str] = self.config.get("api_key")
        skip_registry = bool(self.config.pop("_skip_registry", False))
        if registry is not None:
            self.registry: Optional[TenantRegistry] = registry
        elif skip_registry:
            self.registry = None
        else:
            self.registry = TenantRegistry.from_env(self.config)
        rl = int(self.config.get("rate_limit_per_min") or DEFAULT_RATE_LIMIT_PER_MIN)
        if self.registry is not None:
            self.rate_limiter = self.registry.rate_limiter
        else:
            self.rate_limiter = RateLimiter(rl)
        if stack is not None:
            self.stack = stack
        elif self.registry is not None:
            # Default stack = first tenant (issue_token / metrics fallback).
            first = self.registry.tenant_ids()[0]
            self.stack = self.registry.get_service(first).stack
        else:
            self.stack = self._build_stack(crypto=crypto)

    def _build_stack(self, crypto: Any = None) -> GovernedStack:
        db_path = str(self.config["db_path"])
        key_path = str(self.config["signing_key_path"])
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        Path(key_path).parent.mkdir(parents=True, exist_ok=True)
        eng_crypto = crypto
        if eng_crypto is None and CryptoEngine is not None:
            # Honor require_persisted_key: LocalPEM refuses missing PEM under require.
            eng_crypto = CryptoEngine(
                private_key_path=key_path,
                require_persisted_key=bool(self.config.get("require_persisted_key")),
            )
        return GovernedStack(
            config={
                "db_path": db_path,
                "signing_key_path": key_path,
                "log_level": int(self.config.get("log_level", 40)),
                "require_persisted_key": bool(self.config.get("require_persisted_key")),
            },
            crypto=eng_crypto,
        )

    # ------------------------------------------------------------------
    # Readiness
    # ------------------------------------------------------------------

    def _signing_configured(self) -> Tuple[bool, str]:
        key_path = self.config.get("signing_key_path")
        if key_path and Path(str(key_path)).is_file():
            return True, "signing_key_path exists"
        if _env("GOVERNANCE_SIGNING_KEY_PEM"):
            return True, "GOVERNANCE_SIGNING_KEY_PEM configured"
        env_path = _env("GOVERNANCE_SIGNING_KEY_PATH")
        if env_path and Path(env_path).is_file():
            return True, "GOVERNANCE_SIGNING_KEY_PATH exists"
        return False, "signing key path missing / provider not configured"

    def _db_parent_writable(self) -> Tuple[bool, str]:
        db_path = Path(str(self.config["db_path"]))
        parent = db_path.parent
        try:
            parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            return False, f"audit db parent not creatable: {exc}"
        if not os.access(parent, os.W_OK):
            return False, f"audit db parent not writable: {parent}"
        return True, f"audit db parent writable: {parent}"

    def readiness(self) -> Tuple[bool, List[str]]:
        if self.registry is not None:
            return self.registry.readiness()
        reasons: List[str] = []
        ok_key, msg_key = self._signing_configured()
        if not ok_key:
            reasons.append(msg_key)
        ok_db, msg_db = self._db_parent_writable()
        if not ok_db:
            reasons.append(msg_db)
        draft_err = self._draft_policy_error()
        if draft_err:
            reasons.append(draft_err)
        return (len(reasons) == 0), reasons

    def _draft_recipient_policy(self) -> Optional[List[str]]:
        """Parsed draft allowlist (``None`` = dev opt-out, any recipient).
        Raises ``RecipientPolicyError`` when empty/malformed without opt-out."""
        from .sealed_mail import parse_recipient_allowlist

        return parse_recipient_allowlist(
            self.config.get("draft_allowlist"),
            allow_any=bool(self.config.get("draft_allow_any_recipient")),
            source="GOVERNANCE_DRAFT_ALLOWLIST",
        )

    def _draft_policy_error(self) -> Optional[str]:
        """Readiness reason when drafts are enabled but the recipient policy is unusable."""
        if not self.config.get("draft_spool_dir"):
            return None
        from .sealed_mail import RecipientPolicyError

        try:
            self._draft_recipient_policy()
        except RecipientPolicyError as exc:
            return f"drafts enabled but recipient policy unusable: {exc}"
        return None

    # ------------------------------------------------------------------
    # Check (never send)
    # ------------------------------------------------------------------

    # ------------------------------------------------------------------
    # Sealed drafts (spool only; never sends)
    # ------------------------------------------------------------------

    def propose_draft(self, body: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
        """Gate + seal + spool one draft via ``SealedMailAdapter`` in THIS
        process (it holds the audit key). Returns ``(http_status, payload)``.
        The payload never echoes subject/body/recipients."""
        spool_dir = self.config.get("draft_spool_dir")
        if not spool_dir:
            return 404, {"error": "drafts_disabled"}
        if not isinstance(body, dict):
            return 400, {"error": "bad_request"}
        to, subject, text, cc = body.get("to"), body.get("subject"), body.get("body"), body.get("cc")
        if not isinstance(subject, str) or not isinstance(text, str) or not to:
            return 400, {"error": "bad_request", "reason": "to, subject, body required"}
        from .mail import GovernedMail
        from .sealed_mail import SealedMailAdapter, spool_backend

        from .sealed_mail import RecipientPolicyError

        try:
            allow = self._draft_recipient_policy()
        except RecipientPolicyError:
            # Misconfigured operator policy: refuse, write nothing (fail closed).
            return 503, {"ok": False, "decision": "BLOCK", "written": False,
                         "error": "drafts_misconfigured",
                         "reasons": ["sidecar_draft:recipient_policy_unset_or_invalid"]}
        adapter = SealedMailAdapter(
            spool_backend(str(spool_dir)),
            mail=GovernedMail(stack=self.stack),
            recipient_allowlist=allow,
            bio_judge=self.bio_semantic_judge,
        )
        try:
            out = adapter.propose_draft_sync(to=to, subject=subject, body=text, cc=cc)
        except Exception as exc:  # content-binding refusal or bad input: fail closed
            return 200, {"ok": False, "decision": "BLOCK", "written": False,
                         "reasons": [f"sidecar_draft:{type(exc).__name__}"]}
        draft = out.get("draft") or {}
        return 200, {
            "ok": bool(out.get("ok")),
            "decision": out.get("decision"),
            "written": bool(out.get("written")),
            "stage": out.get("stage"),
            "reasons": list(out.get("reasons") or []),
            "entry_id": out.get("entry_id"),
            "seal_entry_id": out.get("seal_entry_id"),
            "content_sha256": draft.get("content_sha256"),
        }

    async def check_async(self, body: Dict[str, Any]) -> Dict[str, Any]:
        channel = str(body.get("channel") or "").strip().lower()
        token = body.get("token")
        if not isinstance(token, str) or not token.strip():
            return {
                "decision": "BLOCK",
                "reasons": ["sidecar: missing token"],
                "error_code": "GOV_AUTH_FAILED",
                "latency_ms": 0.0,
                "entry_id": None,
            }
        if channel == "mail":
            subject = str(body.get("subject") or "")
            # Prefer body; accept text as alias. Never require to/cc for scan.
            mail_body = body.get("body")
            if mail_body is None:
                mail_body = body.get("text") or ""
            intent = mail_intent_for_scan(subject, str(mail_body))
            # Shared mail bio check (same function as GovernedMail / sealed
            # mail). Recipients never scanned. BLOCK/REVIEW is terminal.
            sealed = await mail_bio_check_async(
                subject,
                str(mail_body),
                attachments=body.get("attachments"),
                judge=self.bio_semantic_judge,
                reason_prefix="sidecar_mail",
            )
            if sealed is not None:
                return self._mail_bio_denied(sealed, subject, str(mail_body), body)
        elif channel == "calendar":
            intent = calendar_intent_for_scan(
                summary=str(body.get("summary") or ""),
                description=str(body.get("description") or ""),
                location=str(body.get("location") or ""),
            )
        elif channel == "social":
            intent = social_intent_for_scan(
                text=str(body.get("text") or body.get("body") or ""),
                platform=str(body.get("platform") or ""),
            )

        elif channel == "bio":
            scan_view = {
                k: v for k, v in body.items() if k not in ("channel", "token")
            }
            try:
                _reject_forbidden_scan_keys(
                    scan_view, BIO_SCAN_REJECT_KEYS, where="bio"
                )
                purpose = body.get("purpose")
                domain = body.get("domain")
                intervention_class = body.get("intervention_class")
                if not isinstance(purpose, str) or not purpose.strip():
                    raise IntentValidationError(
                        "bio purpose required",
                        errors=[{
                            "loc": ["bio", "purpose"],
                            "msg": "purpose required",
                            "type": "missing",
                        }],
                    )
                if not isinstance(domain, str) or not domain.strip():
                    raise IntentValidationError(
                        "bio domain required",
                        errors=[{
                            "loc": ["bio", "domain"],
                            "msg": "domain required",
                            "type": "missing",
                        }],
                    )
                if not isinstance(intervention_class, str) or not intervention_class.strip():
                    raise IntentValidationError(
                        "bio intervention_class required",
                        errors=[{
                            "loc": ["bio", "intervention_class"],
                            "msg": "intervention_class required",
                            "type": "missing",
                        }],
                    )
                summary = str(body.get("summary") or "")
                risk_notes = str(body.get("risk_notes") or "")
                authority_role = str(body.get("authority_role") or "")
                irreversible = bool(body.get("irreversible") or False)
                human_subjects = bool(body.get("human_subjects") or False)
                dual_use_flag = bool(body.get("dual_use_flag") or False)
                intent = bio_intent_for_scan(
                    purpose=purpose.strip(),
                    domain=domain.strip(),
                    intervention_class=intervention_class.strip(),
                    summary=summary,
                    subject_scope=str(body.get("subject_scope") or ""),
                    risk_notes=risk_notes,
                    authority_role=authority_role,
                    irreversible=irreversible,
                    human_subjects=human_subjects,
                    dual_use_flag=dual_use_flag,
                )
            except IntentValidationError as exc:
                return {
                    "decision": "BLOCK",
                    "ok": False,
                    "reasons": [str(exc)],
                    "error_code": getattr(exc, "code", None) or GOV_INTENT_INVALID,
                    "latency_ms": 0.0,
                    "entry_id": None,
                }
            voucher = body.get("approval_voucher")
            request = BioRequest(
                purpose=str(body.get("purpose") or ""),
                domain=str(body.get("domain") or ""),
                intervention_class=str(body.get("intervention_class") or ""),
                summary=str(body.get("summary") or ""),
                subject_scope=str(body.get("subject_scope") or ""),
                risk_notes=str(body.get("risk_notes") or ""),
                authority_role=str(body.get("authority_role") or ""),
                irreversible=bool(body.get("irreversible") or False),
                human_subjects=bool(body.get("human_subjects") or False),
                dual_use_flag=bool(body.get("dual_use_flag") or False),
            )
            # Same single bio pipeline as GovernedBio.check: semantic judge runs
            # before govern / voucher honor; judgement recorded in the audit chain.
            out = await govern_bio_request(
                self.stack,
                intent,
                token,
                request,
                approval_voucher=(
                    voucher.strip() if isinstance(voucher, str) and voucher.strip() else None
                ),
                judge=self.bio_semantic_judge,
            )
            env = out.env
            decision = out.decision
            bio_reasons = out.bio_reasons
            bio_code = out.error_code
            slim = self._slim_envelope(env)
            slim["decision"] = decision
            slim["ok"] = decision == "ALLOW"
            reasons = list(slim.get("reasons") or [])
            for r in bio_reasons:
                if r not in reasons:
                    reasons.append(r)
            slim["reasons"] = reasons
            slim["bio_policy"] = out.policy.as_dict()
            slim["bio_semantic"] = out.semantic
            if bio_code:
                slim["error_code"] = bio_code
            slim["domain"] = str(body.get("domain") or "")
            slim["intervention_class"] = str(body.get("intervention_class") or "")
            slim["review_enqueued"] = out.review_enqueued
            slim["voucher_honored"] = out.voucher_honored
            return slim

        elif channel == "algorithm":
            # Auth JWT stays in body["token"]; scan must not smuggle secrets.
            # Exclude channel + JWT from the forbidden-key view (JWT is not a
            # scan secret — ALGORITHM_SCAN_FORBIDDEN includes "token").
            scan_view = {
                k: v for k, v in body.items() if k not in ("channel", "token")
            }
            try:
                _reject_forbidden_scan_keys(
                    scan_view, ALGORITHM_SCAN_FORBIDDEN, where="algorithm"
                )
                purpose = body.get("purpose")
                if not isinstance(purpose, str) or not purpose.strip():
                    raise IntentValidationError(
                        "algorithm purpose required",
                        errors=[{
                            "loc": ["algorithm", "purpose"],
                            "msg": "purpose required",
                            "type": "missing",
                        }],
                    )
                intent = algorithm_intent_for_scan(
                    purpose=purpose.strip(),
                    summary=str(body.get("summary") or ""),
                    time_cost=body.get("time_cost"),
                    space_cost=body.get("space_cost"),
                    energy_cost=body.get("energy_cost"),
                    speedup=body.get("speedup"),
                    risk_notes=str(body.get("risk_notes") or ""),
                    security_margin=body.get("security_margin"),
                )
            except IntentValidationError as exc:
                return {
                    "decision": "BLOCK",
                    "ok": False,
                    "reasons": [str(exc)],
                    "error_code": getattr(exc, "code", None) or GOV_INTENT_INVALID,
                    "latency_ms": 0.0,
                    "entry_id": None,
                }
            env = await self.stack.govern(intent, token)
            # Same QUANTUM + spectrum attach path as GovernedAlgorithm.check
            # (FIX 1–4 honesty preserved via attach_spectrum).
            return self._algorithm_envelope(env)
        elif channel == "raw":
            raw_intent = body.get("intent")
            if raw_intent is None and isinstance(body.get("action"), str):
                # Allow flattened raw: action + other fields at top level.
                raw_intent = {
                    k: v
                    for k, v in body.items()
                    if k not in ("channel", "token")
                }
            # Gravity: bio-shaped payloads cannot slingshot around bio_policy via raw.
            probe = raw_intent if isinstance(raw_intent, dict) else {
                k: v for k, v in body.items() if k not in ("channel", "token")
            }
            if isinstance(probe, dict) and self._bio_shaped_probe(probe):
                return {
                    "decision": "BLOCK",
                    "ok": False,
                    "reasons": [
                        "sidecar:bio_backdoor_blocked:use_channel_bio",
                    ],
                    "error_code": GOV_INTENT_INVALID,
                    "latency_ms": 0.0,
                    "entry_id": None,
                }
            if not isinstance(raw_intent, dict):
                env = await self.stack.govern({"action": ""}, token)
                return self._slim_envelope(env)
            intent = raw_intent
        else:
            return {
                "decision": "BLOCK",
                "reasons": [f"sidecar: unknown channel {channel!r}"],
                "error_code": "GOV_INTENT_INVALID",
                "latency_ms": 0.0,
                "entry_id": None,
            }

        env = await self.stack.govern(intent, token)
        return self._slim_envelope(env)

    def check(self, body: Dict[str, Any]) -> Dict[str, Any]:
        return _run_coro(self.check_async(body))

    def _mail_bio_denied(
        self,
        sealed: Dict[str, Any],
        subject: str,
        mail_body: str,
        req: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Slim BLOCK/REVIEW for a mail bio denial, audited (digests only)."""
        decision = sealed.get("decision")
        decision = decision if decision in ("BLOCK", "REVIEW") else "BLOCK"
        reasons = list(sealed.get("reasons") or [])
        atts = req.get("attachments")
        att_count = 0 if atts is None else (len(atts) if isinstance(atts, list) else 1)
        entry_id: Optional[str] = None
        try:
            entry_id = record_mail_bio_denial(
                getattr(self.stack, "engine", None),
                source="sidecar_mail",
                decision=decision,
                reasons=reasons,
                subject=subject,
                body=mail_body,
                attachment_count=att_count,
                recipient_count=0,
                error_code=sealed.get("error_code"),
                bio_semantic=sealed.get("bio_semantic"),
            )
        except Exception:
            reasons.append("sidecar_mail:bio_audit_write_failed")
        return {
            "decision": decision,
            "ok": False,
            "reasons": reasons,
            "error_code": sealed.get("error_code"),
            "latency_ms": 0.0,
            "entry_id": entry_id,
            "stage": "bio_seal",
            "bio_semantic": sealed.get("bio_semantic"),
        }

    @staticmethod
    def _bio_shaped_probe(payload: Dict[str, Any]) -> bool:
        """True if payload should use channel bio (no raw/other slingshot).

        Sits on ``channel=raw`` after JSON→dict parse and *before*
        ``stack.govern`` — not after BioScanIntent. Raw never hits
        ``_reject_forbidden_scan_keys`` / Pydantic, so this probe must
        mirror nested ``payload`` depth itself.
        """
        if not isinstance(payload, dict):
            return False
        layers = [payload]
        nested = payload.get("payload")
        if isinstance(nested, dict):
            layers.append(nested)
        for layer in layers:
            keys = layer.keys()
            # dict_keys supports & with frozenset natively (no set() copy needed).
            if keys & BIO_SCAN_REJECT_KEYS:
                return True
            if {"purpose", "domain", "intervention_class"}.issubset(keys):
                return True
            action = str(layer.get("action") or "").strip().lower()
            if action in {"bio_govern", "bio", "bio_check"}:
                return True
        return False

    @staticmethod
    def _slim_envelope(env: Dict[str, Any]) -> Dict[str, Any]:
        """Slim response for mail/calendar/social/raw — additive-safe for old clients."""
        out: Dict[str, Any] = {
            "decision": env.get("decision", "BLOCK"),
            "reasons": env.get("reasons"),
            "error_code": env.get("error_code"),
            "latency_ms": env.get("latency_ms"),
        }
        if env.get("entry_id") is not None:
            out["entry_id"] = env.get("entry_id")
        return out

    @staticmethod
    def _slim_hais(hais: Any) -> Optional[Dict[str, Any]]:
        if not isinstance(hais, dict):
            return None
        keys = ("cap", "risk", "instability", "S", "r_prime", "delta_r_prime")
        return {k: hais[k] for k in keys if k in hais}

    @staticmethod
    def _slim_haven2(haven2: Any) -> Optional[Dict[str, Any]]:
        if not isinstance(haven2, dict):
            return None
        out: Dict[str, Any] = {}
        for k in ("realm", "open", "p_hat"):
            if k in haven2:
                out[k] = haven2[k]
        if "zeta_error" in haven2:
            out["zeta_error"] = haven2["zeta_error"]
        return out

    def _algorithm_envelope(self, env: Dict[str, Any]) -> Dict[str, Any]:
        """Buyer-facing algorithm check response (QUANTUM + spectrum)."""
        decision = env.get("decision", "BLOCK")
        out: Dict[str, Any] = {
            "decision": decision,
            "ok": decision == "ALLOW",
            "reasons": env.get("reasons"),
            "entry_id": env.get("entry_id"),
            "error_code": env.get("error_code"),
            "latency_ms": env.get("latency_ms"),
            "hais": self._slim_hais(env.get("hais")),
            "haven2": self._slim_haven2(env.get("haven2")),
        }
        # attach_quantum reads result["hais"]; spectrum uses full env + engine.
        attach_quantum(out)
        return attach_spectrum(
            out,
            env,
            engine=getattr(self.stack, "haven2", None),
        )

    def list_pending_reviews(self, limit: int = 50) -> List[Dict[str, Any]]:
        eng = getattr(self.stack, "engine", None)
        if eng is None or not hasattr(eng, "list_pending_reviews"):
            return []
        return list(eng.list_pending_reviews(limit=limit))

    def resolve_review(
        self,
        entry_id: str,
        *,
        resolved_by: str,
        approve: bool,
        notes: str = "",
        voucher_ttl_seconds: int = BIO_VOUCHER_TTL_DEFAULT,
    ) -> Dict[str, Any]:
        """Human resolve pending REVIEW → audit trail + optional approval voucher."""
        eng = getattr(self.stack, "engine", None)
        if eng is None or not hasattr(eng, "resolve_review"):
            raise RuntimeError("review resolve unavailable on this stack engine")
        return eng.resolve_review(
            entry_id,
            resolved_by=resolved_by,
            approve=approve,
            notes=notes,
            voucher_ttl_seconds=voucher_ttl_seconds,
        )

    def metrics_prometheus(self) -> str:
        if self.registry is not None:
            return self.registry.metrics_prometheus()
        metrics = getattr(self.stack, "metrics", None)
        if metrics is None:
            return "# no metrics\n"
        return metrics.prometheus_text()

    def issue_token(self, user: str = "customer", role: str = "user") -> str:
        return self.stack.issue_token(user, role)


def make_handler(service: SidecarService) -> type:
    """Build a BaseHTTPRequestHandler subclass bound to ``service``."""

    class SidecarHandler(BaseHTTPRequestHandler):
        server_version = f"GovernedSidecar/{_PKG_VERSION}"

        def log_message(self, fmt: str, *args: Any) -> None:  # quieter tests
            if os.environ.get("GOVERNANCE_SIDECAR_VERBOSE") == "1":
                super().log_message(fmt, *args)

        def _send(
            self,
            code: int,
            body: Any,
            *,
            content_type: str = "application/json",
        ) -> None:
            if isinstance(body, (dict, list)):
                raw = json.dumps(body).encode("utf-8")
            elif isinstance(body, str):
                raw = body.encode("utf-8")
            else:
                raw = bytes(body)
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
            length = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(length) if length > 0 else b"{}"
            try:
                data = json.loads(raw.decode("utf-8") or "{}")
            except json.JSONDecodeError as exc:
                return None, f"invalid JSON: {exc}"
            if not isinstance(data, dict):
                return None, "JSON body must be an object"
            return data, None

        def _api_key_header(self) -> Optional[str]:
            return self.headers.get("X-API-Key") or self.headers.get("x-api-key")

        def _tenant_header(self) -> Optional[str]:
            return self.headers.get("X-Tenant-Id") or self.headers.get("x-tenant-id")

        def _authorize_v1(self) -> Tuple[Optional[SidecarService], Optional[str]]:
            """Auth + rate-limit for ``/v1/*``. Returns (tenant_service, tenant_id) or sends error."""
            registry = service.registry
            if registry is not None:
                tid, tenant_svc, err = registry.resolve(
                    self._api_key_header(),
                    self._tenant_header(),
                )
                if err or tenant_svc is None or tid is None:
                    self._send(
                        401,
                        {
                            "error": "unauthorized",
                            "reason": err or "missing or invalid X-API-Key",
                        },
                    )
                    return None, None
                if not service.rate_limiter.allow(tid):
                    self._send(
                        429,
                        {"error": "rate_limited", "error_code": GOV_RATE_LIMIT},
                    )
                    return None, None
                return tenant_svc, tid

            # Single-tenant: optional API key gate.
            expected = service.api_key
            if expected:
                got = self._api_key_header() or ""
                if not got or not hmac.compare_digest(got, expected):
                    self._send(
                        401,
                        {
                            "error": "unauthorized",
                            "reason": "missing or invalid X-API-Key",
                        },
                    )
                    return None, None
            bucket = "default"
            if not service.rate_limiter.allow(bucket):
                self._send(
                    429,
                    {"error": "rate_limited", "error_code": GOV_RATE_LIMIT},
                )
                return None, None
            return service, None

        def do_GET(self) -> None:  # noqa: N802
            path = urlparse(self.path).path.rstrip("/") or "/"
            if path == "/health":
                self._send(
                    200,
                    {"status": "ok", "version": _PKG_VERSION},
                )
                return
            if path == "/ready":
                ok, reasons = service.readiness()
                if ok:
                    self._send(200, {"status": "ready", "reasons": []})
                else:
                    self._send(
                        503,
                        {"status": "not_ready", "reasons": reasons},
                    )
                return
            if path == "/metrics":
                text = service.metrics_prometheus()
                self._send(200, text, content_type="text/plain; version=0.0.4")
                return
            self._send(404, {"error": "not_found", "path": path})

        def do_POST(self) -> None:  # noqa: N802
            path = urlparse(self.path).path.rstrip("/") or "/"
            if path.startswith("/v1"):
                tenant_svc, tenant_id = self._authorize_v1()
                if tenant_svc is None:
                    return
            else:
                tenant_svc, tenant_id = service, None
            if path == "/v1/execute":
                # Library GovernedActionBus only — refuse remote side effects.
                self._send(
                    405,
                    {
                        "error": "execute_not_supported",
                        "reason": (
                            "sidecar is check-only; mutations must use "
                            "in-process GovernedActionBus.execute; "
                            "bio channel has no execute path"
                        ),
                    },
                )
                return
            if path == "/v1/check":
                body, err = self._read_json()
                if err:
                    self._send(400, {"error": "bad_request", "reason": err})
                    return
                assert body is not None
                try:
                    result = tenant_svc.check(body)
                except Exception as exc:  # pragma: no cover
                    self._send(
                        500,
                        {
                            "decision": "ERROR",
                            "reasons": [f"sidecar_internal:{exc}"],
                            "error_code": "GOV_INTERNAL",
                            "latency_ms": None,
                        },
                    )
                    return
                if tenant_id is not None:
                    result = dict(result)
                    result["tenant_id"] = tenant_id
                self._send(200, result)
                return
            if path == "/v1/mail/draft":
                body, err = self._read_json()
                if err:
                    self._send(400, {"error": "bad_request", "reason": err})
                    return
                assert body is not None
                status, draft_out = tenant_svc.propose_draft(body)
                self._send(status, draft_out)
                return
            if path == "/v1/review/list":
                length = int(self.headers.get("Content-Length") or "0")
                qs = parse_qs(urlparse(self.path).query)
                limit = 50
                if length > 0:
                    body, err = self._read_json()
                    if err:
                        self._send(400, {"error": "bad_request", "reason": err})
                        return
                    assert body is not None
                    limit = int(body.get("limit") or qs.get("limit", ["50"])[0])
                else:
                    limit = int((qs.get("limit") or ["50"])[0])
                pending = tenant_svc.list_pending_reviews(limit=limit)
                payload: Dict[str, Any] = {
                    "ok": True,
                    "pending": pending,
                    "count": len(pending),
                }
                if tenant_id is not None:
                    payload["tenant_id"] = tenant_id
                self._send(200, payload)
                return
            if path == "/v1/review/resolve":
                body, err = self._read_json()
                if err:
                    self._send(400, {"error": "bad_request", "reason": err})
                    return
                assert body is not None
                entry_id = str(body.get("entry_id") or "").strip()
                resolved_by = str(body.get("resolved_by") or "").strip()
                if not entry_id or not resolved_by:
                    self._send(
                        400,
                        {
                            "error": "bad_request",
                            "reason": "entry_id and resolved_by required",
                        },
                    )
                    return
                if "approve" not in body:
                    self._send(
                        400,
                        {
                            "error": "bad_request",
                            "reason": "approve required (true|false)",
                        },
                    )
                    return
                approve = bool(body.get("approve"))
                notes = str(body.get("notes") or "")
                try:
                    result = tenant_svc.resolve_review(
                        entry_id,
                        resolved_by=resolved_by,
                        approve=approve,
                        notes=notes,
                        voucher_ttl_seconds=int(body.get("voucher_ttl_seconds") or BIO_VOUCHER_TTL_DEFAULT),
                    )
                except Exception as exc:
                    self._send(
                        400,
                        {
                            "ok": False,
                            "error": "review_resolve_failed",
                            "reason": str(exc),
                        },
                    )
                    return
                payload = dict(result)
                payload["ok"] = True
                if tenant_id is not None:
                    payload["tenant_id"] = tenant_id
                self._send(200, payload)
                return
            self._send(404, {"error": "not_found", "path": path})

    return SidecarHandler


def create_server(
    service: Optional[SidecarService] = None,
    *,
    host: Optional[str] = None,
    port: Optional[int] = None,
    config: Optional[Dict[str, Any]] = None,
) -> Tuple[ThreadingHTTPServer, SidecarService]:
    """Construct a ThreadingHTTPServer bound to host:port."""
    svc = service or SidecarService(config=config)
    h = host or svc.config.get("host") or DEFAULT_HOST
    p = int(port if port is not None else svc.config.get("port") or DEFAULT_PORT)
    handler = make_handler(svc)
    httpd = ThreadingHTTPServer((str(h), int(p)), handler)
    return httpd, svc


class UnixSidecarServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    """HTTP/1.1 sidecar over an ``AF_UNIX`` stream socket.

    Lets the agent reach the sidecar with **no network interface at all**
    (e.g. ``network_mode: none``): access is by filesystem permission on the
    socket (owner + group, mode ``0o660`` by default). Serving over a socket
    is a transport choice; the isolation itself comes from the deployment
    (separate users, no shared network) — see ``deploy/no-creds/``.
    """

    daemon_threads = True
    allow_reuse_address = False

    def server_bind(self) -> None:
        socketserver.UnixStreamServer.server_bind(self)
        self.server_name = "localhost"
        self.server_port = 0


class UnixHTTPConnection(http.client.HTTPConnection):
    """``http.client`` connection to a sidecar on a Unix socket (agent side).

    Example::

        conn = UnixHTTPConnection(os.environ["GOVERNANCE_SOCKET"])
        conn.request("POST", "/v1/check", body=json.dumps(intent),
                     headers={"Content-Type": "application/json"})
    """

    def __init__(self, socket_path: str, timeout: float = 10.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._socket_path)
        self.sock = sock


def create_unix_server(
    path: str,
    service: Optional[SidecarService] = None,
    *,
    mode: int = 0o660,
    config: Optional[Dict[str, Any]] = None,
) -> Tuple[UnixSidecarServer, SidecarService]:
    """Construct the sidecar bound to a Unix socket at ``path``.

    A stale *socket* at ``path`` is replaced; any other existing file is a
    refusal (never unlink something that is not ours). The socket is
    ``chmod``-ed to ``mode`` after bind; put it in a directory only the
    sidecar and agent groups can traverse so the brief pre-chmod window is
    not reachable by other users.
    """
    svc = service or SidecarService(config=config)
    sock_path = Path(path)
    if sock_path.exists() or sock_path.is_symlink():
        if not stat.S_ISSOCK(sock_path.lstat().st_mode):
            raise FileExistsError(f"refusing to replace non-socket path {sock_path}")
        sock_path.unlink()
    base = make_handler(svc)

    class _UnixHandler(base):  # type: ignore[misc, valid-type]
        def address_string(self) -> str:
            return "unix"

    httpd = UnixSidecarServer(str(sock_path), _UnixHandler)
    os.chmod(sock_path, mode)
    return httpd, svc


def serve_forever(
    *,
    host: Optional[str] = None,
    port: Optional[int] = None,
    config: Optional[Dict[str, Any]] = None,
    service: Optional[SidecarService] = None,
    unix_socket: Optional[str] = None,
) -> None:
    """Block serving the sidecar (used by ``scripts/run_sidecar.py``).

    With ``unix_socket`` the sidecar listens on that path only (no TCP port).
    """
    httpd: Any
    if unix_socket:
        httpd, svc = create_unix_server(unix_socket, service=service, config=config)
        where = f"unix:{unix_socket}"
    else:
        httpd, svc = create_server(service=service, host=host, port=port, config=config)
        addr = httpd.server_address
        where = f"http://{addr[0]!s}:{addr[1]}"
    tenants = ""
    if svc.registry is not None:
        tenants = f" tenants={svc.registry.tenant_ids()}"
    print(
        f"governed sidecar listening on {where} "
        f"(version={_PKG_VERSION} db={svc.config.get('db_path')}{tenants})"
    )
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nshutting down sidecar")
    finally:
        httpd.server_close()


__all__ = [
    "SidecarService",
    "TenantRegistry",
    "TenantSpec",
    "RateLimiter",
    "load_sidecar_config",
    "make_handler",
    "create_server",
    "create_unix_server",
    "UnixHTTPConnection",
    "UnixSidecarServer",
    "serve_forever",
    "DEFAULT_HOST",
    "DEFAULT_PORT",
    "DEFAULT_RATE_LIMIT_PER_MIN",
]

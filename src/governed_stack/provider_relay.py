"""
Provider relay — the ONLY component meant to hold provider credentials.

Role in the no-raw-credentials split (``deploy/no-creds/``):

    agent (no creds, no provider route)
      └─ sealed_mail_mcp.propose_draft → spool_backend → outbox/*.json
    provider relay (this module; creds mounted only here; provider egress)
      └─ verifies each spooled draft, then hands it to a provider backend

The relay loads its credential from a **file** (a mounted secret such as
``/run/secrets/provider_token``), never from the agent's environment, and
passes it only to the backend factory.

Integrity check per spooled draft (fail-closed: anything unexpected is moved
to ``rejected/`` and never reaches the backend):

  * JSON object with ``decision == "ALLOW"`` and ``kind == "draft"``;
  * ``content_sha256`` equals the recomputed ``content_digest`` of the
    ``to``/``subject``/``body``/``cc`` actually in the file.

Honest limit: the digest check proves the file was not edited after it was
written, **not** that the governance gate wrote it. A process that can write
the outbox can forge a self-consistent draft. Binding each spooled draft to
its signed ALLOW audit row (``entry_id``) is a follow-up; until then the
outbox must be writable only by the gated adapter, and the damage of a
forgery is bounded to a *draft* (there is no send path here).

No real Gmail / Graph backend ships in this module: the default backend only
logs digests. A provider backend is ``--backend module:factory`` where
``factory(credential) -> callable(payload_dict) -> dict``.
"""

from __future__ import annotations

import argparse
import importlib
import json
import os
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

from .sealed_mail import content_digest

RelayBackend = Callable[[Dict[str, Any]], Any]
BackendFactory = Callable[[str], RelayBackend]

DEFAULT_CREDENTIAL_FILE = "/run/secrets/provider_token"


class RelayCredentialError(RuntimeError):
    """Credential file missing, unreadable or empty (relay refuses to start)."""


def load_provider_credential(path: str) -> str:
    """Read the provider credential from a mounted secret file (fail closed)."""
    p = Path(path)
    try:
        value = p.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise RelayCredentialError(f"cannot read provider credential file {p}: {exc}") from exc
    if not value:
        raise RelayCredentialError(f"provider credential file {p} is empty")
    return value


def verify_spooled(payload: Any) -> Optional[str]:
    """Return a rejection reason, or ``None`` if the draft is self-consistent."""
    if not isinstance(payload, dict):
        return "not_a_json_object"
    if payload.get("decision") != "ALLOW":
        return "decision_not_allow"
    if payload.get("kind") != "draft":
        return "kind_not_draft"
    to, cc = payload.get("to"), payload.get("cc")
    subject, body = payload.get("subject"), payload.get("body")
    if not isinstance(to, list) or not isinstance(cc, list):
        return "bad_recipients"
    if not all(isinstance(x, str) for x in to + cc):
        return "bad_recipients"
    if not isinstance(subject, str) or not isinstance(body, str):
        return "bad_content"
    expected = payload.get("content_sha256")
    if not isinstance(expected, str) or content_digest(to, subject, body, cc) != expected:
        return "content_digest_mismatch"
    return None


@dataclass
class RelayResult:
    relayed: List[str] = field(default_factory=list)
    rejected: Dict[str, str] = field(default_factory=dict)
    failed: Dict[str, str] = field(default_factory=dict)


def relay_once(outbox: str, backend: RelayBackend) -> RelayResult:
    """Process every ``*.json`` in ``outbox`` once.

    Verified drafts go to ``backend`` and then ``outbox/relayed/``; rejected
    ones to ``outbox/rejected/`` (backend never called); a backend error leaves
    the file in place for retry and is reported in ``failed``.
    """
    out = Path(outbox)
    done = out / "relayed"
    rej = out / "rejected"
    res = RelayResult()
    for f in sorted(out.glob("*.json")):
        try:
            payload = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            payload = None
            reason: Optional[str] = "unreadable_json"
        else:
            reason = verify_spooled(payload)
        if reason is not None:
            rej.mkdir(parents=True, exist_ok=True)
            os.replace(f, rej / f.name)
            res.rejected[f.name] = reason
            continue
        try:
            backend(payload)
        except Exception as exc:  # backend failure: keep for retry
            res.failed[f.name] = f"{type(exc).__name__}: {exc}"
            continue
        done.mkdir(parents=True, exist_ok=True)
        os.replace(f, done / f.name)
        res.relayed.append(f.name)
    return res


def log_only_backend_factory(credential: str) -> RelayBackend:
    """Default backend: no network; logs the content digest only."""
    del credential  # loaded to prove the mount, never printed

    def _log(payload: Dict[str, Any]) -> Dict[str, Any]:
        print(f"provider_relay: would create draft content_sha256={payload['content_sha256']}")
        return {"logged": payload["content_sha256"]}

    return _log


def _load_factory(spec: str) -> BackendFactory:
    mod_name, _, attr = spec.partition(":")
    if not mod_name or not attr:
        raise ValueError("--backend must be module:factory")
    factory = getattr(importlib.import_module(mod_name), attr)
    if not callable(factory):
        raise TypeError(f"{spec} is not callable")
    return factory  # type: ignore[no-any-return]


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m governed_stack.provider_relay", description=__doc__)
    ap.add_argument("--outbox", default=os.environ.get("SEALED_MAIL_OUTBOX", "/outbox"))
    ap.add_argument(
        "--credential-file",
        default=os.environ.get("PROVIDER_CREDENTIAL_FILE", DEFAULT_CREDENTIAL_FILE),
    )
    ap.add_argument("--backend", default=None, help="module:factory(credential) -> backend")
    ap.add_argument("--interval", type=float, default=5.0)
    ap.add_argument("--once", action="store_true")
    a = ap.parse_args(argv)
    try:
        cred = load_provider_credential(a.credential_file)
    except RelayCredentialError as exc:
        print(f"provider_relay: {exc}", file=sys.stderr)
        return 2
    factory = _load_factory(a.backend) if a.backend else log_only_backend_factory
    backend = factory(cred)
    while True:
        res = relay_once(a.outbox, backend)
        if res.relayed or res.rejected or res.failed:
            print(json.dumps({"relayed": res.relayed, "rejected": res.rejected, "failed": res.failed}))
        if a.once:
            return 0
        time.sleep(a.interval)  # pragma: no cover


__all__ = [
    "DEFAULT_CREDENTIAL_FILE",
    "RelayCredentialError",
    "RelayResult",
    "load_provider_credential",
    "log_only_backend_factory",
    "relay_once",
    "verify_spooled",
]


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())

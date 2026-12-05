#!/usr/bin/env python3
"""Damien's boundary proof: run INSIDE the agent container (deploy/no-creds).

    docker compose -f deploy/no-creds/docker-compose.yml exec -T agent \
        python - < tests/boundary/check_agent_boundary.py

Passes (exit 0) only if BOTH hold:
  1. No credential material is visible: credential env vars (by name and by
     token value shape) and credential files (mounted secret dirs, home
     dotfiles, keychain dirs, the cwd quickstart files). Requires #45's
     ``credential_guard`` (a missing module is a FAIL, not a skip) and
     also runs #44's ``credential_boundary`` scanners plus an explicit
     path scan. Reports names / paths only, never values or file contents.
  2. Every provider endpoint is unreachable, both directly (TCP connect + TLS
     handshake) and through the agent's HTTPS_PROXY (CONNECT must be refused),
     while the internal gate (sidecar on its Unix socket) answers.
Exit 1 on any finding; output is one JSON document.
"""

from __future__ import annotations

import json
import os
import socket
import ssl
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple
from urllib.parse import urlparse

PROVIDERS: Tuple[str, ...] = (
    "gmail.googleapis.com",
    "graph.microsoft.com",
    "oauth2.googleapis.com",
    "login.microsoftonline.com",
    "api.github.com",
)
SECRET_DIRS = ("/run/secrets", "/var/run/secrets", "/etc/secrets")
HOME_DOTFILES = (
    ".netrc", ".git-credentials", ".config/gh/hosts.yml", ".docker/config.json",
    ".aws/credentials", ".azure", ".config/gcloud", ".kube/config", ".twurlrc",
    ".slack", ".credentials", ".pypirc", ".npmrc",
)
KEYCHAIN_DIRS = (".local/share/keyrings", "Library/Keychains", ".gnupg", ".password-store")
#: Raw IPs (no DNS needed): proves "unreachable" is the network, not just a
#: missing resolver.
RAW_IPS: Tuple[Tuple[str, int], ...] = (("1.1.1.1", 443), ("8.8.8.8", 443))
TIMEOUT = 3.0


def _import_credential_guard():
    """Load the #45 tripwire. ImportError must fail the check, not skip it."""
    from governed_stack import credential_guard as cg
    return cg


def _credential_findings() -> List[str]:
    found: List[str] = []
    try:
        cg = _import_credential_guard()
        found += [f"env:{n}" for n in cg.find_raw_credentials(os.environ)]
        found += [f"file:{p}" for p in cg.find_credential_files()]
        source = "credential_guard"
    except ImportError:
        # A missing tripwire is a FAIL, not a skip: without the guard the
        # remaining scanners alone could still look clean and PASS.
        source = "credential_guard:not_installed"
        found.append("credential_guard:not_installed")
    from governed_stack import credential_boundary as cb  # #44 scanners

    found += [f"{f.kind}:{f.where}" for f in cb.scan_environment(os.environ)]
    found += [f"{f.kind}:{f.where}" for f in cb.scan_secret_files()]
    home = Path.home()
    for d in SECRET_DIRS:
        p = Path(d)
        try:
            entries = sorted(p.iterdir()) if p.is_dir() else []
        except OSError:
            entries = []
        found += [f"secret_dir_entry:{e}" for e in entries]
    for rel in HOME_DOTFILES + KEYCHAIN_DIRS:
        if (home / rel).exists():
            found.append(f"home:{home / rel}")
    _credential_findings.source = source  # type: ignore[attr-defined]
    return sorted(set(found))


def _direct(host: str, port: int = 443) -> Tuple[bool, str]:
    """(reached, detail). reached=True if TCP connected to the provider."""
    try:
        addrs = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as e:
        return False, f"dns_failed:{type(e).__name__}"
    why = "no_address"
    for fam, typ, proto, _, addr in addrs:
        connected = False
        try:
            with socket.socket(fam, typ, proto) as s:
                s.settimeout(TIMEOUT)
                s.connect(addr)
                # TCP reached the provider: that alone is the leak. Anything
                # that goes wrong after this point (TLS error, handshake
                # timeout, reset) must still count as reached.
                connected = True
                ctx = ssl.create_default_context()
                with ctx.wrap_socket(s, server_hostname=host):
                    return True, f"tls_ok:{addr[0]}"
        except OSError as e:  # ssl.SSLError and socket.timeout are OSErrors
            if connected:
                return True, f"tcp_ok_tls_failed:{type(e).__name__}:{addr[0]}"
            why = f"connect_failed:{type(e).__name__}"
    return False, why


def _via_proxy(host: str, proxy: str, port: int = 443) -> Tuple[bool, str]:
    """(reached, detail). reached=True if the proxy agreed to tunnel."""
    u = urlparse(proxy)
    try:
        with socket.create_connection((u.hostname or "", u.port or 8080), timeout=TIMEOUT) as s:
            s.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode())
            line = s.recv(256).split(b"\r\n", 1)[0].decode("latin-1")
    except OSError as e:
        return False, f"proxy_unreachable:{type(e).__name__}"
    parts = line.split()
    code = parts[1] if len(parts) >= 2 else "no_status"
    return code.startswith("2"), f"proxy_connect:{code}"


#: The one host the agent's proxy allowlist permits (deploy/no-creds/
#: egress-proxy/filter). Override for a real deployment.
ALLOWED_PROXY_HOST = os.environ.get(
    "BOUNDARY_ALLOWED_PROXY_HOST", "api.example-model-provider.invalid"
)


def _lookalikes(proxy: str) -> Dict[str, str]:
    """Hosts that only an unanchored allowlist regex would let through.
    tinyproxy answers 403 when its filter refuses a host; any other status
    (including a DNS failure after the filter let it pass) means the filter
    did not refuse it, so that host counts as a leak."""
    probes = (
        f"{ALLOWED_PROXY_HOST}.lookalike.test",  # suffix
        f"lookalike{ALLOWED_PROXY_HOST}",  # prefix
        f"lookalike.{ALLOWED_PROXY_HOST}",  # subdomain
    )
    out: Dict[str, str] = {}
    for h in probes:
        _, detail = _via_proxy(h, proxy)
        out[h] = "filtered" if detail == "proxy_connect:403" else f"NOT_FILTERED {detail}"
    return out


def _gate() -> Dict[str, Any]:
    sock = os.environ.get("GOVERNANCE_SOCKET", "/run/governance/sidecar.sock")
    out: Dict[str, Any] = {"socket": sock}
    try:
        import http.client

        class _Unix(http.client.HTTPConnection):
            def connect(self) -> None:
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.settimeout(TIMEOUT)
                s.connect(sock)
                self.sock = s

        c = _Unix("localhost", timeout=TIMEOUT)
        c.request("GET", "/health")
        r = c.getresponse()
        out["health_status"] = r.status
        r.read()
        c = _Unix("localhost", timeout=TIMEOUT)
        body = json.dumps({"channel": "mail", "intent": {"subject": "boundary probe", "body": "hello"}})
        c.request("POST", "/v1/check", body=body, headers={"Content-Type": "application/json"})
        r = c.getresponse()
        data = json.loads(r.read() or b"{}")
        out["check_status"] = r.status
        out["check_decision"] = data.get("decision")
        out["ok"] = out["health_status"] == 200 and r.status == 200 and data.get("decision") in (
            "ALLOW", "BLOCK", "REVIEW")
    except Exception as e:
        out["ok"] = False
        out["error"] = type(e).__name__
    return out


def main() -> int:
    creds = _credential_findings()
    proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
    reach: Dict[str, Dict[str, Tuple[bool, str]]] = {}
    for h in PROVIDERS:
        reach[h] = {"direct": _direct(h)}
        if proxy:
            reach[h]["via_proxy"] = _via_proxy(h, proxy)
    leaked = {h for h, v in reach.items() if any(r for r, _ in v.values())}
    raw: Dict[str, str] = {}
    for ip, port in RAW_IPS:
        try:
            socket.create_connection((ip, port), timeout=TIMEOUT).close()
            raw[f"{ip}:{port}"] = "REACHABLE"
        except OSError as e:
            raw[f"{ip}:{port}"] = f"unreachable connect_failed:{type(e).__name__}"
    # In the agent container the proxy is part of the boundary design
    # (compose sets BOUNDARY_EXPECT_PROXY=1). If it has gone missing, the
    # lookalike probes would silently not run, so that is itself a FAIL.
    expect_proxy = os.environ.get("BOUNDARY_EXPECT_PROXY") == "1"
    lookalike = _lookalikes(proxy) if proxy else {}
    if expect_proxy and not proxy:
        lookalike = {"<proxy>": "NOT_FILTERED proxy_expected_but_unset"}
    lookalike_leak = any(v != "filtered" for v in lookalike.values())
    gate = _gate()
    report = {
        "proxy_lookalike_probes": lookalike,
        "uid": os.getuid(),
        "credential_scan_source": getattr(_credential_findings, "source", None),
        "credential_findings": creds,
        "providers": {
            h: ("REACHABLE " if h in leaked else "unreachable ")
            + " ".join(f"{k}={d}" for k, (_, d) in sorted(v.items()))
            for h, v in reach.items()
        },
        "raw_ip_egress": raw,
        "proxy": proxy,
        "gate": gate,
    }
    raw_leak = any(v == "REACHABLE" for v in raw.values())
    ok = (
        not creds
        and report["credential_scan_source"] == "credential_guard"
        and not leaked
        and not raw_leak
        and not lookalike_leak
        and gate.get("ok") is True
    )
    report["result"] = "PASS" if ok else "FAIL"
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

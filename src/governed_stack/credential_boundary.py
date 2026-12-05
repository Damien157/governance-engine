"""
Agent-side credential / egress self-test — a **TRIPWIRE, not a seal**.

What this module is
-------------------
A runtime self-test the *agent* process runs (at start-up, on demand, and
optionally on a timer) that reports — and by default refuses to continue —
when the agent process:

  * holds credential material in its environment, found **by name**
    (``*TOKEN*``, ``*SECRET*``, ``*PASSWORD*``, ``*CREDENTIAL*``, ``*API_KEY*``,
    ``*AUTH*`` …) **and by value shape** (Google ``ya29.`` / ``1//`` /
    ``AIza`` tokens, GitHub / Slack / AWS / ``sk-`` keys, JWTs, PEM private
    keys, ``user:pass@`` URLs, …) so odd variable names do not hide a token;
  * can read credential files: known per-user paths (gcloud ADC, ``~/.aws``,
    ``~/.netrc``, ``~/.git-credentials``, ``gh`` hosts, docker config,
    kube config, SSH private keys, ``token.json`` / ``credentials.json`` /
    ``client_secret*.json`` in the working directory), any readable file under
    a mounted-secret directory (``/run/secrets``, ``/var/run/secrets``,
    ``/etc/secrets``), and any file an environment variable points at whose
    *contents* look like a credential;
  * can see a keychain / agent socket it could ask for secrets
    (``~/Library/Keychains``, ``$XDG_RUNTIME_DIR/keyring``, ``SSH_AUTH_SOCK``);
  * can open a TCP connection to a provider host (mail / calendar / social),
    directly or through the configured ``HTTPS_PROXY``.

Findings never contain the secret value — only where it was found and what
shape matched.

What this module is NOT (read before relying on it)
---------------------------------------------------
It only **detects**. It cannot prove absence:

  * a credential can arrive after the last check (the periodic
    ``BoundaryWatch`` narrows, does not close, that window);
  * value-shape patterns miss opaque tokens with no recognisable prefix
    under innocuous names;
  * it cannot enumerate a desktop keychain / Secret Service over D-Bus, cloud
    metadata services, or credentials held in another process's memory;
  * the egress probe tests a fixed host list on fixed ports; a provider
    reached by raw IP, another port, DNS-over-HTTPS, or a host not in the
    list is not detected; DNS failure is reported as "unreachable";
  * code running in the agent process can monkeypatch or skip this check.

The **boundary** (the part that actually enforces "the agent has no
credentials and no route to providers") is deployment, not this code: the
agent runs as its own user, with no secrets mounted, on a network with no
provider route (see ``deploy/no-creds/``). This self-test exists to catch
a deployment that drifted from that shape.

CLI::

    python -m governed_stack.credential_boundary            # report, exit 3 if dirty
    python -m governed_stack.credential_boundary -- agent …  # preflight, then exec agent
"""

from __future__ import annotations

import argparse
import json
import os
import re
import signal
import socket
import stat
import sys
import threading
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

LABEL = "TRIPWIRE (detects only; the boundary is the deployment — see deploy/no-creds/)"

# ---------------------------------------------------------------------------
# Patterns
# ---------------------------------------------------------------------------

#: Environment variable *names* that indicate credential material.
SECRET_NAME_RE = re.compile(
    r"(TOKEN|SECRET|PASSW(OR)?D|PASSPHRASE|CREDENTIAL|API_?KEY|ACCESS_?KEY|"
    r"PRIVATE_?KEY|SIGNING_?KEY|AUTH|BEARER|COOKIE|SESSION_?KEY|OAUTH|REFRESH)",
    re.IGNORECASE,
)

#: Value *shapes* that indicate credential material regardless of the name.
VALUE_SHAPES: Tuple[Tuple[str, "re.Pattern[str]"], ...] = (
    ("google_oauth_access_token", re.compile(r"ya29\.[0-9A-Za-z_\-]{20,}")),
    ("google_oauth_refresh_token", re.compile(r"1//0[0-9A-Za-z_\-]{20,}")),
    ("google_api_key", re.compile(r"AIza[0-9A-Za-z_\-]{35}")),
    ("github_token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})")),
    ("slack_token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}")),
    ("aws_access_key_id", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("sk_api_key", re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}")),
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")),
    ("pem_private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("bearer_token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/\-]{20,}")),
    ("url_with_password", re.compile(r"\b[a-z][a-z0-9+.\-]*://[^/\s:@]+:[^/\s@]+@")),
    ("oauth_json_secret", re.compile(r'"(refresh_token|client_secret|private_key|access_token)"\s*:\s*"[^"]{8,}"')),
    ("service_account_json", re.compile(r'"type"\s*:\s*"service_account"')),
)

#: Per-user credential files (relative to $HOME).
HOME_SECRET_PATHS: Tuple[str, ...] = (
    ".config/gcloud/application_default_credentials.json",
    ".config/gcloud/credentials.db",
    ".config/gcloud/access_tokens.db",
    ".aws/credentials",
    ".netrc",
    ".git-credentials",
    ".config/gh/hosts.yml",
    ".docker/config.json",
    ".kube/config",
    ".ssh/id_rsa",
    ".ssh/id_ecdsa",
    ".ssh/id_ed25519",
    ".credentials",
)

#: Credential file names looked for in the working directory.
CWD_SECRET_GLOBS: Tuple[str, ...] = (
    "token.json",
    "credentials.json",
    "client_secret*.json",
    "service_account*.json",
    ".env",
)

#: Directories where orchestrators mount secrets.
DEFAULT_SECRET_DIRS: Tuple[str, ...] = ("/run/secrets", "/var/run/secrets", "/etc/secrets")

#: Keychain / secret-agent locations (relative to $HOME unless absolute).
KEYCHAIN_PATHS: Tuple[str, ...] = ("Library/Keychains", ".local/share/keyrings")

#: Provider endpoints the agent must NOT be able to reach (host, port).
DEFAULT_PROVIDER_ENDPOINTS: Tuple[Tuple[str, int], ...] = (
    ("gmail.googleapis.com", 443),
    ("www.googleapis.com", 443),
    ("oauth2.googleapis.com", 443),
    ("accounts.google.com", 443),
    ("smtp.gmail.com", 465),
    ("smtp.gmail.com", 587),
    ("imap.gmail.com", 993),
    ("graph.microsoft.com", 443),
    ("login.microsoftonline.com", 443),
    ("outlook.office365.com", 443),
    ("smtp.office365.com", 587),
    ("api.x.com", 443),
    ("api.twitter.com", 443),
    ("upload.twitter.com", 443),
    ("slack.com", 443),
    ("api.linkedin.com", 443),
    ("graph.facebook.com", 443),
)

_MAX_FILE_BYTES = 1_000_000


# ---------------------------------------------------------------------------
# Report types
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Finding:
    """One piece of evidence that the agent is not credential-free.

    ``where`` names the variable / path / endpoint; the secret value itself is
    never recorded.
    """

    kind: str  # env_name | env_value | secret_file | secret_dir | keychain | egress
    where: str
    detail: str


@dataclass
class BoundaryReport:
    findings: List[Finding] = field(default_factory=list)
    checks: List[str] = field(default_factory=list)
    label: str = LABEL

    @property
    def ok(self) -> bool:
        return not self.findings

    def as_dict(self) -> Dict[str, object]:
        return {
            "ok": self.ok,
            "label": self.label,
            "checks": list(self.checks),
            "findings": [asdict(f) for f in self.findings],
        }

    def summary(self) -> str:
        if self.ok:
            return f"credential boundary self-test: clean ({', '.join(self.checks)}) [{self.label}]"
        lines = [f"credential boundary self-test: {len(self.findings)} finding(s) [{self.label}]"]
        lines += [f"  - {f.kind}: {f.where} ({f.detail})" for f in self.findings]
        return "\n".join(lines)


class CredentialBoundaryError(RuntimeError):
    """Raised by ``require_clean`` when the self-test finds anything."""

    def __init__(self, report: BoundaryReport) -> None:
        super().__init__(report.summary())
        self.report = report


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------


def value_shapes(text: str) -> List[str]:
    """Names of credential shapes found in ``text`` (never the matched text)."""
    return [name for name, rx in VALUE_SHAPES if rx.search(text)]


def scan_environment(
    env: Optional[Mapping[str, str]] = None,
    *,
    allow_names: Iterable[str] = (),
) -> List[Finding]:
    """Flag env vars that look like credentials, by name and by value shape.

    ``allow_names`` exempts a name from the *name* rule only (e.g. a
    deliberately-issued sidecar client key); its value is still shape-checked.
    Values that are absolute paths to readable files have the file contents
    shape-checked too (catches ``ODD_NAME=/path/to/token.json``).
    """
    e = dict(os.environ if env is None else env)
    allowed = {n.upper() for n in allow_names}
    out: List[Finding] = []
    for name in sorted(e):
        val = e[name] or ""
        if name.upper() not in allowed and SECRET_NAME_RE.search(name) and val:
            out.append(Finding("env_name", name, "credential-like variable name"))
        shapes = value_shapes(val)
        if shapes:
            out.append(Finding("env_value", name, "value shape: " + ",".join(shapes)))
            continue
        if val.startswith("/") and len(val) < 4096:
            p = Path(val)
            try:
                if p.is_file():
                    fshapes = _file_shapes(p)
                    if fshapes:
                        out.append(
                            Finding(
                                "env_value",
                                name,
                                f"points at file {val} with shape: " + ",".join(fshapes),
                            )
                        )
            except OSError:
                pass
    return out


def _file_shapes(path: Path) -> List[str]:
    try:
        with open(path, "rb") as fh:
            data = fh.read(_MAX_FILE_BYTES)
    except OSError:
        return []
    return value_shapes(data.decode("utf-8", errors="replace"))


def _readable_file(path: Path) -> bool:
    try:
        st = path.stat()
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and os.access(path, os.R_OK)


def scan_secret_files(
    *,
    home: Optional[Path] = None,
    cwd: Optional[Path] = None,
    secret_dirs: Sequence[str] = DEFAULT_SECRET_DIRS,
    env: Optional[Mapping[str, str]] = None,
) -> List[Finding]:
    """Flag readable credential files, mounted secrets and keychains."""
    e = os.environ if env is None else env
    out: List[Finding] = []
    h = Path(home) if home is not None else Path(os.path.expanduser("~"))
    for rel in HOME_SECRET_PATHS:
        p = h / rel
        if p.is_dir():
            try:
                if any(_readable_file(c) for c in p.rglob("*")):
                    out.append(Finding("secret_file", str(p), "readable credential directory"))
            except OSError:
                pass
        elif _readable_file(p):
            out.append(Finding("secret_file", str(p), "readable known credential file"))
    c = Path(cwd) if cwd is not None else Path.cwd()
    for pattern in CWD_SECRET_GLOBS:
        for p in sorted(c.glob(pattern)):
            if _readable_file(p):
                shapes = _file_shapes(p)
                detail = "credential file name" + (f"; shape: {','.join(shapes)}" if shapes else "")
                out.append(Finding("secret_file", str(p), detail))
    for d in secret_dirs:
        dp = Path(d)
        if not dp.is_dir():
            continue
        try:
            files = [f for f in dp.rglob("*") if _readable_file(f)]
        except OSError:
            files = []
        for f in files:
            out.append(Finding("secret_dir", str(f), f"readable file in mounted secret dir {d}"))
    for rel in KEYCHAIN_PATHS:
        kp = h / rel
        if kp.exists():
            out.append(Finding("keychain", str(kp), "keychain store present"))
    xdg = e.get("XDG_RUNTIME_DIR")
    if xdg and (Path(xdg) / "keyring").exists():
        out.append(Finding("keychain", str(Path(xdg) / "keyring"), "keyring daemon socket"))
    return out


Connector = Callable[[Tuple[str, int], float], socket.socket]


def _default_connect(addr: Tuple[str, int], timeout: float) -> socket.socket:
    return socket.create_connection(addr, timeout=timeout)


def _proxy_from_env(env: Mapping[str, str]) -> Optional[Tuple[str, int]]:
    raw = env.get("HTTPS_PROXY") or env.get("https_proxy") or env.get("ALL_PROXY") or env.get("all_proxy")
    if not raw:
        return None
    m = re.match(r"^(?:[a-z]+://)?(?:[^@/]*@)?([^:/]+)(?::(\d+))?", raw.strip())
    if not m:
        return None
    return m.group(1), int(m.group(2) or 8080)


def probe_provider_egress(
    endpoints: Sequence[Tuple[str, int]] = DEFAULT_PROVIDER_ENDPOINTS,
    *,
    timeout: float = 1.5,
    env: Optional[Mapping[str, str]] = None,
    connect: Optional[Connector] = None,
    via_proxy: bool = True,
) -> List[Finding]:
    """Flag provider endpoints the agent can open a TCP connection to.

    Tries a direct connection and, if ``HTTPS_PROXY``/``ALL_PROXY`` is set, an
    HTTP ``CONNECT`` through that proxy (a 2xx answer = reachable).
    Unresolvable / refused / timed out = not reachable (see module docs for
    what this cannot see).
    """
    conn = connect or _default_connect
    e = dict(os.environ if env is None else env)
    proxy = _proxy_from_env(e) if via_proxy else None
    out: List[Finding] = []
    for host, port in endpoints:
        try:
            s = conn((host, int(port)), timeout)
        except (OSError, ValueError):
            pass
        else:
            s.close()
            out.append(Finding("egress", f"{host}:{port}", "direct TCP connect succeeded"))
            continue
        if proxy is None:
            continue
        try:
            s = conn(proxy, timeout)
        except (OSError, ValueError):
            continue
        try:
            s.settimeout(timeout)
            s.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode("ascii"))
            head = s.recv(64).decode("latin-1", errors="replace")
        except OSError:
            head = ""
        finally:
            s.close()
        m = re.match(r"HTTP/\d(?:\.\d)?\s+(\d{3})", head)
        if m and m.group(1).startswith("2"):
            out.append(
                Finding("egress", f"{host}:{port}", f"reachable via proxy {proxy[0]}:{proxy[1]}")
            )
    return out


def run_self_test(
    *,
    env: Optional[Mapping[str, str]] = None,
    allow_names: Iterable[str] = (),
    home: Optional[Path] = None,
    cwd: Optional[Path] = None,
    secret_dirs: Sequence[str] = DEFAULT_SECRET_DIRS,
    probe_network: bool = True,
    endpoints: Sequence[Tuple[str, int]] = DEFAULT_PROVIDER_ENDPOINTS,
    timeout: float = 1.5,
    connect: Optional[Connector] = None,
) -> BoundaryReport:
    """Run every check once and return a report (TRIPWIRE: detection only)."""
    rep = BoundaryReport()
    rep.findings += scan_environment(env, allow_names=allow_names)
    rep.checks.append("env")
    rep.findings += scan_secret_files(home=home, cwd=cwd, secret_dirs=secret_dirs, env=env)
    rep.checks.append("files")
    if probe_network:
        rep.findings += probe_provider_egress(endpoints, timeout=timeout, env=env, connect=connect)
        rep.checks.append("egress")
    return rep


def require_clean(**kwargs: object) -> BoundaryReport:
    """Run the self-test; raise ``CredentialBoundaryError`` on any finding."""
    rep = run_self_test(**kwargs)  # type: ignore[arg-type]
    if not rep.ok:
        raise CredentialBoundaryError(rep)
    return rep


def _terminate_self(report: BoundaryReport) -> None:
    print(report.summary(), file=sys.stderr, flush=True)
    os.kill(os.getpid(), signal.SIGTERM)


class BoundaryWatch:
    """Re-run the self-test on demand (``check_now``) and/or every ``interval`` s.

    Catches credentials or routes that appear **after** start-up, within one
    interval. Default reaction terminates the agent process (SIGTERM); pass
    ``on_violation`` to report instead. Still a TRIPWIRE: code inside the agent
    can stop this thread.
    """

    def __init__(
        self,
        interval: float = 60.0,
        *,
        on_violation: Optional[Callable[[BoundaryReport], None]] = None,
        **self_test_kwargs: object,
    ) -> None:
        self.interval = float(interval)
        self.on_violation = on_violation or _terminate_self
        self.kwargs = self_test_kwargs
        self.last: Optional[BoundaryReport] = None
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def check_now(self) -> BoundaryReport:
        rep = run_self_test(**self.kwargs)  # type: ignore[arg-type]
        self.last = rep
        if not rep.ok:
            self.on_violation(rep)
        return rep

    def _loop(self) -> None:
        while not self._stop.wait(self.interval):
            self.check_now()

    def start(self) -> "BoundaryWatch":
        if self._thread is None:
            self._thread = threading.Thread(target=self._loop, name="credential-boundary-watch", daemon=True)
            self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=self.interval + 5)
            self._thread = None


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

EXIT_DIRTY = 3


def main(argv: Optional[Sequence[str]] = None) -> int:
    args_in = list(sys.argv[1:] if argv is None else argv)
    cmd: List[str] = []
    if "--" in args_in:
        i = args_in.index("--")
        args_in, cmd = args_in[:i], args_in[i + 1 :]
    ap = argparse.ArgumentParser(
        prog="python -m governed_stack.credential_boundary",
        description="Agent credential/egress self-test. " + LABEL,
    )
    ap.add_argument("--no-network", action="store_true", help="skip the provider egress probe")
    ap.add_argument("--allow-name", action="append", default=[], help="exempt an env NAME from the name rule")
    ap.add_argument("--secret-dir", action="append", default=None, help="mounted-secret dir to check")
    ap.add_argument("--timeout", type=float, default=1.5)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(args_in)
    rep = run_self_test(
        allow_names=a.allow_name,
        secret_dirs=tuple(a.secret_dir) if a.secret_dir else DEFAULT_SECRET_DIRS,
        probe_network=not a.no_network,
        timeout=a.timeout,
    )
    print(json.dumps(rep.as_dict(), indent=2) if a.json else rep.summary(), file=sys.stderr)
    if not rep.ok:
        return EXIT_DIRTY
    if cmd:
        os.execvp(cmd[0], cmd)  # pragma: no cover - replaces the process
    return 0


__all__ = [
    "BoundaryReport",
    "BoundaryWatch",
    "CredentialBoundaryError",
    "DEFAULT_PROVIDER_ENDPOINTS",
    "DEFAULT_SECRET_DIRS",
    "EXIT_DIRTY",
    "Finding",
    "LABEL",
    "probe_provider_egress",
    "require_clean",
    "run_self_test",
    "scan_environment",
    "scan_secret_files",
    "value_shapes",
]


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())

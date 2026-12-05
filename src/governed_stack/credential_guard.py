"""
No raw provider credentials in the agent process -- a TRIPWIRE, not a seal.

Provider tokens (Gmail / Google OAuth, Microsoft Graph / Outlook, X / Twitter,
Slack, and the draft relay's ``HAVEN_RELAY_*`` tokens) must live only in the
sealed sidecar / connector process. The agent process -- anything that builds a
``GovernedStack`` or ``GovernedActionBus`` -- must not hold one, because a token
the agent can see lets it call the provider directly and skip the gate.

``assert_agent_environment()`` runs at stack / bus construction AND again
before every bus side_effect (tokens can arrive after startup), and can be
called at any time. It fails closed with ``RawCredentialError`` listing
variable NAMES / file PATHS only (never values, never file contents). It checks:

* the process environment (provider-named vars, plus known token value shapes
  under any name);
* well-known provider credential files the agent can read (gcloud ADC, Azure
  MSAL cache, Slack CLI, twurl, Google quickstart token.json in the cwd) and
  provider-named entries in mounted secret dirs (/run/secrets,
  /var/run/secrets). Existence + readability only; contents are never opened.

Governance secrets: ``AGENT_FORBIDDEN_NAMES`` (the error-digest HMAC key,
see docs/ERROR_DIGEST.md, and the audit anchor signing key) are not provider tokens, but the agent must not hold
them either. They trip the same check by name (env var) or path (the file the
``*_KEY_FILE`` var names, or a ``governance_error_digest_key*`` /
``governance_anchor_signing_key*`` entry in a mounted secret dir).

Sidecar allowlist: a process that is meant to hold tokens declares
``HAVEN_PROCESS_ROLE=sidecar`` in its own launch environment. Any other role
value is refused (fail closed); unset means ``agent``. The role is read ONCE,
when this module is first imported, and cached: a later ``os.environ`` change
cannot switch the tripwire off, and an explicit mapping passed to
``process_role`` / ``assert_agent_environment`` can only make it stricter. If the live value no longer matches an
``agent`` startup role, the check refuses (tamper signal).

Honest scope: this inspects the agent's own process environment and a fixed
list of paths. It raises the bar against misconfiguration and casual bypass;
it does not stop an agent with shell access from finding tokens elsewhere
(other paths, keychains, odd encodings), reading them between checks, or
setting the role flag in a process it launches itself (or in its own env
before ``governed_stack`` is first imported, or by patching the cached value
from code; the lint rejects the obvious forms in src). The real boundary is
that the agent process holds no credentials and has no network route to
providers (separate OS user / container + egress block), so only the sidecar
can reach them. See docs/NO_RAW_CREDENTIALS.md.

Stdlib only: ``scripts/lint_no_bypass.py`` loads this file directly to share
``is_provider_credential_name``.
"""

from __future__ import annotations

import logging
import os
import re
from pathlib import Path
from typing import Iterable, List, Mapping, Optional

ROLE_ENV = "HAVEN_PROCESS_ROLE"
ROLE_AGENT = "agent"
ROLE_SIDECAR = "sidecar"
KNOWN_ROLES = frozenset({ROLE_AGENT, ROLE_SIDECAR})

_log = logging.getLogger("governed_stack.credential_guard")

# First name segment(s) that identify a provider whose token skips the gate.
PROVIDER_PREFIXES: tuple[str, ...] = (
    "GMAIL_", "GOOGLE_", "GCAL_", "GDRIVE_", "GSUITE_", "GWORKSPACE_",
    "GRAPH_", "MSGRAPH_", "MS_GRAPH_", "MICROSOFT_", "OUTLOOK_", "O365_",
    "OFFICE365_", "AZURE_", "MSAL_", "EXCHANGE_",
    "X_", "TWITTER_",
    "SLACK_",
    "HAVEN_RELAY_",
)
# Name segments that mark a secret (TOKEN, SECRET, ...) or a key-ish pair.
CREDENTIAL_SEGMENTS = frozenset(
    {"TOKEN", "TOKENS", "SECRET", "SECRETS", "PASSWORD", "PASSWD",
     "CREDENTIAL", "CREDENTIALS", "APIKEY", "WEBHOOK", "REFRESH", "BEARER"}
)
CREDENTIAL_PAIRS: tuple[str, ...] = (
    "API_KEY", "ACCESS_KEY", "CONSUMER_KEY", "PRIVATE_KEY", "APP_KEY", "CLIENT_KEY",
)
# Value shapes of well-known provider tokens (catch innocently named vars).
# Values are matched in memory only; never stored, logged or returned.
_TOKEN_VALUE_SHAPES = (
    re.compile(r"^xox[abposre]-"),      # Slack bot/user/app tokens
    re.compile(r"^xapp-"),              # Slack app-level token
    re.compile(r"^ya29\."),             # Google OAuth access token
    re.compile(r"^1//0[\w-]{20,}"),     # Google OAuth refresh token
    re.compile(r"^A{20,}[\w%]{20,}"),   # X / Twitter app bearer token
)

# Well-known provider credential files, relative to $HOME (existence only).
HOME_CREDENTIAL_FILES: tuple[str, ...] = (
    ".config/gcloud/application_default_credentials.json",
    ".config/gcloud/credentials.db",
    ".config/gcloud/access_tokens.db",
    ".azure/msal_token_cache.json",
    ".azure/msal_token_cache.bin",
    ".azure/accessTokens.json",
    ".slack/credentials.json",
    ".twurlrc",
    ".credentials/gmail-python-quickstart.json",
)
# Google API quickstart files, relative to the working directory.
CWD_CREDENTIAL_FILES: tuple[str, ...] = ("token.json", "credentials.json", "client_secret.json")
SECRET_DIRS: tuple[str, ...] = ("/run/secrets", "/var/run/secrets")

# Governance secrets the agent must never see (not provider tokens, so the
# provider name rules miss them). Reported by name / path only.
ERROR_DIGEST_KEY_ENV = "GOVERNANCE_ERROR_DIGEST_KEY"
ERROR_DIGEST_KEY_FILE_ENV = "GOVERNANCE_ERROR_DIGEST_KEY_FILE"
# Audit-head anchor signing key (deploy/no-creds: anchor-publisher only).
ANCHOR_SIGNING_KEY_ENV = "GOVERNANCE_ANCHOR_SIGNING_KEY"
ANCHOR_SIGNING_KEY_FILE_ENV = "GOVERNANCE_ANCHOR_SIGNING_KEY_FILE"
AGENT_FORBIDDEN_NAMES = frozenset(
    {ERROR_DIGEST_KEY_ENV, ERROR_DIGEST_KEY_FILE_ENV, ANCHOR_SIGNING_KEY_ENV, ANCHOR_SIGNING_KEY_FILE_ENV}
)
# Env vars that name a key FILE: the file itself is flagged if readable.
AGENT_FORBIDDEN_FILE_VARS: tuple[str, ...] = (ERROR_DIGEST_KEY_FILE_ENV, ANCHOR_SIGNING_KEY_FILE_ENV)
# Mounted-secret entry names (normalised: lower case, "-"/"." -> "_").
AGENT_FORBIDDEN_SECRET_PREFIXES: tuple[str, ...] = (
    "governance_error_digest_key",
    "governance_anchor_signing_key",
)


class RawCredentialError(RuntimeError):
    """Agent process can see raw provider credentials (names/paths only, never values)."""

    def __init__(self, message: str, names: List[str]) -> None:
        super().__init__(message)
        self.names = list(names)


def is_provider_credential_name(name: str) -> bool:
    """True when ``name`` looks like a provider token / secret variable."""
    up = name.strip().upper()
    if not any(up.startswith(p) for p in PROVIDER_PREFIXES):
        return False
    segments = up.split("_")
    if any(s in CREDENTIAL_SEGMENTS for s in segments[1:]):
        return True
    return any(pair in up for pair in CREDENTIAL_PAIRS)


def _value_looks_like_token(value: str) -> bool:
    v = value.strip()
    return any(rx.match(v) for rx in _TOKEN_VALUE_SHAPES)


def find_raw_credentials(environ: Optional[Mapping[str, str]] = None) -> List[str]:
    """Sorted NAMES of env vars that hold (or look like) provider credentials.

    Empty values are ignored (an unset-but-declared var holds no secret).
    """
    env = os.environ if environ is None else environ
    names = []
    for name, value in env.items():
        if name == ROLE_ENV or not value or not str(value).strip():
            continue
        if (
            is_provider_credential_name(name)
            or name.strip().upper() in AGENT_FORBIDDEN_NAMES
            or _value_looks_like_token(str(value))
        ):
            names.append(name)
    return sorted(names)


def _readable(path: Path) -> bool:
    try:
        return path.is_file() and os.access(path, os.R_OK)
    except OSError:
        return False


def find_credential_files(
    *,
    home: Optional[Path] = None,
    cwd: Optional[Path] = None,
    secret_dirs: Optional[Iterable[Path]] = None,
    environ: Optional[Mapping[str, str]] = None,
) -> List[str]:
    """Sorted PATHS of readable provider credential files (contents never read).

    Also flags governance secrets the agent must not see: the files named by
    ``GOVERNANCE_ERROR_DIGEST_KEY_FILE`` / ``GOVERNANCE_ANCHOR_SIGNING_KEY_FILE``
    (in ``environ``, default the process env) and
    ``governance_error_digest_key*`` / ``governance_anchor_signing_key*``
    entries in the secret dirs.
    """
    env = os.environ if environ is None else environ
    home = Path.home() if home is None else Path(home)
    cwd = Path.cwd() if cwd is None else Path(cwd)
    dirs = [Path(d) for d in (SECRET_DIRS if secret_dirs is None else secret_dirs)]
    candidates = [home / rel for rel in HOME_CREDENTIAL_FILES]
    candidates += [cwd / rel for rel in CWD_CREDENTIAL_FILES]
    for var in AGENT_FORBIDDEN_FILE_VARS:
        key_file = env.get(var)
        if isinstance(key_file, str) and key_file.strip():
            candidates.append(Path(key_file))
    hits = [str(p) for p in candidates if _readable(p)]
    for d in dirs:
        try:
            entries = list(d.iterdir()) if d.is_dir() else []
        except OSError:
            continue
        for entry in entries:
            name = entry.name.upper().replace("-", "_").replace(".", "_")
            forbidden = name.lower().startswith(AGENT_FORBIDDEN_SECRET_PREFIXES)
            if (is_provider_credential_name(name) or forbidden) and _readable(entry):
                hits.append(str(entry))
    return sorted(set(hits))


def _read_role(env: Mapping[str, str]) -> str:
    return (env.get(ROLE_ENV) or ROLE_AGENT).strip().lower()


# Read once at import (process startup) and cached, so a later
# os.environ[ROLE_ENV] = "sidecar" cannot switch the tripwire off.
_STARTUP_ROLE: str = _read_role(os.environ)


def process_role(environ: Optional[Mapping[str, str]] = None) -> str:
    """The role comes from the cached startup value (``_STARTUP_ROLE``) only.

    An explicit ``environ`` mapping (``os.environ`` included) can only make it
    STRICTER, never looser: an unknown role in either wins (refused later),
    then ``agent`` in either wins. So ``environ=os.environ`` after a live
    ``HAVEN_PROCESS_ROLE=sidecar`` edit still yields ``agent``.
    """
    if environ is None:
        return _STARTUP_ROLE
    explicit = _read_role(environ)
    for role in (_STARTUP_ROLE, explicit):
        if role not in KNOWN_ROLES:
            return role
    if ROLE_AGENT in (_STARTUP_ROLE, explicit):
        return ROLE_AGENT
    return ROLE_SIDECAR


def assert_agent_environment(
    environ: Optional[Mapping[str, str]] = None,
    *,
    home: Optional[Path] = None,
    cwd: Optional[Path] = None,
    secret_dirs: Optional[Iterable[Path]] = None,
) -> str:
    """Tripwire: fail closed if this (agent) process can see provider credentials.

    Safe to call repeatedly (startup, before each side_effect, on a timer).
    Returns the process role. ``sidecar`` is the explicit allowlist for the
    process where tokens are meant to live. Unknown roles are refused.
    """
    role = process_role(environ)
    if environ is None and role == ROLE_AGENT and _read_role(os.environ) != ROLE_AGENT:
        # Started as agent, env now claims otherwise: tampering, fail closed.
        _log.error("refusing to run: %s changed after startup", ROLE_ENV)
        raise RawCredentialError(
            f"{ROLE_ENV} changed after process startup; the startup role "
            "(agent) stays in force and the change is refused (fail closed)",
            [ROLE_ENV],
        )
    if role not in KNOWN_ROLES:
        _log.error("refusing to start: unknown %s value (expected agent|sidecar)", ROLE_ENV)
        raise RawCredentialError(
            f"{ROLE_ENV} must be 'agent' or 'sidecar'; refusing to start (fail closed)",
            [ROLE_ENV],
        )
    if role == ROLE_SIDECAR:
        return role
    names = find_raw_credentials(environ)
    names += find_credential_files(home=home, cwd=cwd, secret_dirs=secret_dirs, environ=environ)
    if names:
        listed = ", ".join(names)
        _log.error("refusing to run: raw provider credentials visible to agent: %s", listed)
        raise RawCredentialError(
            "Raw provider credentials visible to the agent process (env var "
            f"names / file paths): {listed}. Tokens must live only in the sealed "
            f"sidecar/connector process ({ROLE_ENV}=sidecar there). Remove them "
            "from the agent's environment and filesystem. This check is a "
            "tripwire, not a seal; see docs/NO_RAW_CREDENTIALS.md.",
            names,
        )
    return role


__all__ = [
    "AGENT_FORBIDDEN_FILE_VARS",
    "AGENT_FORBIDDEN_NAMES",
    "AGENT_FORBIDDEN_SECRET_PREFIXES",
    "ROLE_ENV",
    "ROLE_AGENT",
    "ROLE_SIDECAR",
    "RawCredentialError",
    "assert_agent_environment",
    "find_credential_files",
    "find_raw_credentials",
    "is_provider_credential_name",
    "process_role",
]

#!/usr/bin/env python3
"""
AST / text scan: forbid direct outbound connector calls outside allowlisted paths.

Fails (exit 1) if forbidden patterns appear in scanned sources. Real Gmail /
Calendar / social SDK writes must only run inside bus side_effects
(``connectors.py`` factories / mocks) or tests/docs.

TRIPWIRE, NOT A SEAL: this is a static text/AST scan of this repo. It is
dodged by dynamic access (``getattr(client, name)()``, ``os.environ[name]``,
``importlib``), by code outside the scanned globs, and by any process that
holds its own provider credentials. It catches honest mistakes in-tree; the
boundary that stops an agent reaching providers is the deployment (agent has
no credentials and no network route to providers; see ``deploy/no-creds/``
and ``governed_stack.credential_boundary``).

Allowlist (relative to repo root):
  - tests/
  - src/governed_stack/connectors.py
  - src/governed_stack/action_bus.py
  - docs/
  - scripts/lint_no_bypass.py (this file)
  - scripts/send_governed_mail.py (documents forbidden symbols in strings)
  - src/governed_stack/AGENT_*.md

No raw agent credentials (TRIPWIRE, docs/NO_RAW_CREDENTIALS.md): outside the
sealed connector modules (SEALED_CONNECTOR_PREFIXES), code must not:
  - read a provider token env var by literal name (os.environ[...],
    os.environ.get/pop/setdefault, os.getenv, or any *env* helper; names
    classified by credential_guard.is_provider_credential_name);
  - read the environment dynamically (os.environ[name], getenv(var), or
    enumerate os.environ.items()/keys()/values()/iteration) unless the
    enclosing function is in DYNAMIC_ENV_REVIEWED;
  - import a provider SDK, construct a provider client, or name a provider
    API host in a (non-docstring) string.
Static lint is dodgeable (getattr, exec, subprocess); it is a tripwire.

Role flag (every ``src/**/*.py``, sealed connectors included): no write to
``HAVEN_PROCESS_ROLE`` (os.environ[...] = / del, setdefault/pop/update,
putenv/unsetenv; by literal or the ``ROLE_ENV`` constant), and no assignment
to credential_guard's cached ``_STARTUP_ROLE`` outside that module.

Draft-only relay ban (``src/governed_stack/mail_relay*.py``): those modules
must never name a mail-transmit endpoint or scope, or an inbox-read method.
Scanned over the whole file, comments and docstrings included, so the ban
cannot be hidden behind a comment marker. See docs/MAIL_RELAY.md.
"""

from __future__ import annotations

import argparse
import ast
import importlib.util
import re
import sys
from pathlib import Path
from typing import Iterable, List, Sequence, Tuple

ROOT = Path(__file__).resolve().parents[1]

# Substrings / call shapes that must not appear outside allowlisted paths.
FORBIDDEN_SUBSTRINGS: Tuple[str, ...] = (
    "send_message(",
    "gmail.users().messages().send",
    "messages().send(",
    "users().messages().send",
    "create_draft(",
    "tweets.create",
    "tweet.create",
    "statuses/update",
    "publish_tweet(",
    "create_tweet(",
    "call_tool(",
    "invoke_tool(",
)

# AST Call attribute names treated as forbidden when they match these.
FORBIDDEN_ATTR_CALLS: frozenset[str] = frozenset(
    {
        "send_message",
        "create_draft",
        "publish_tweet",
        "create_tweet",
        "call_tool",
        "invoke_tool",
    }
)

# Draft-only relay modules: stricter, full-text ban (no comment skipping).
RELAY_PREFIX = "src/governed_stack/mail_relay"
RELAY_FORBIDDEN_PATTERNS: Tuple[Tuple[str, str], ...] = (
    (r"/send\b", "transmit endpoint path"),
    (r"\.send\b", "transmit method (drafts.send / messages.send)"),
    (r"(?i)sendmail", "Graph sendMail"),
    (r"(?i)send_?draft", "draft transmit call"),
    (r"Mail\.Send", "Graph transmit permission"),
    (r"(?i)auth/gmail\.send", "Gmail transmit scope"),
    (r"googleapis\.com/auth/(?!gmail\.compose\b)", "Gmail scope other than gmail.compose"),
    (r"mail\.google\.com", "Gmail full-access scope"),
    (r"Mail\.Read(?!Write\b)", "Graph read-only/basic mail permission"),
    (r"(?i)gmail\.(readonly|modify|metadata|insert|labels|settings)", "Gmail read/modify scope"),
    (r"[\"'](GET|PUT|PATCH|DELETE)[\"']", "non-POST HTTP method (no inbox reads)"),
    (r"/messages/[^\"'\s]*/(reply|forward|createReply|createForward)", "reply/forward endpoint"),
)
RELAY_FORBIDDEN_ATTRS: frozenset[str] = frozenset(
    {"send", "sendmail", "send_mail", "send_draft", "send_message", "sendMail"}
)

ALLOWLIST_PREFIXES: Tuple[str, ...] = (
    "tests/",
    "docs/",
    "src/governed_stack/connectors.py",
    "src/governed_stack/tool.py",
    "src/governed_stack/action_bus.py",
    "scripts/lint_no_bypass.py",
    "scripts/send_governed_mail.py",
    "src/governed_stack/AGENT_MAIL.md",
    "src/governed_stack/AGENT_CALENDAR.md",
    "src/governed_stack/AGENT_SOCIAL.md",
    "src/governed_stack/AGENT_ALGORITHM.md",
    "docs/AGENT_MANDATES.md",
)

# --- No raw agent credentials (tripwire) ----------------------------------
# Only these modules (the sealed sidecar / connector side) may read provider
# tokens or build provider clients. mail_relay* is #41's partner-side relay.
SEALED_CONNECTOR_PREFIXES: Tuple[str, ...] = (
    "src/governed_stack/connectors.py",
    "src/governed_stack/sealed_mail.py",
    "src/governed_stack/sealed_mail_mcp.py",
    "src/governed_stack/mail_relay",
    "src/governed_stack/credential_guard.py",
)
# Modules whose provider host names are a DENY/probe list (the agent's
# boundary self-test checks those hosts are UNreachable). Exempt from the
# host-name rule ONLY; every other raw-credential rule still applies.
PROVIDER_HOST_PROBE_LISTS: Tuple[str, ...] = (
    "src/governed_stack/credential_boundary.py",
)
# Reviewed dynamic env readers: (path, Class.func) -> non-provider names only.
DYNAMIC_ENV_REVIEWED: frozenset[Tuple[str, str]] = frozenset(
    {
        # GOVERNANCE_SIGNING_KEY_PEM / _PATH env names passed by callers.
        ("src/governed_stack/key_providers.py", "EnvKMSKeyProvider.__init__"),
        # GOVERNANCE_* config helper for the check-only HTTP sidecar.
        ("src/governed_stack/sidecar.py", "_env"),
    }
)
PROVIDER_SDK_MODULES: Tuple[str, ...] = (
    "googleapiclient", "google.oauth2", "google_auth_oauthlib", "google.auth",
    "msal", "msgraph", "O365", "exchangelib", "azure.identity",
    "tweepy", "twitter", "pytwitter", "slack_sdk", "slack_bolt", "slack",
)
PROVIDER_CLIENT_CALLS: frozenset[str] = frozenset(
    {
        "WebClient", "AsyncWebClient", "GraphServiceClient",
        "ConfidentialClientApplication", "PublicClientApplication",
        "InstalledAppFlow", "from_authorized_user_file", "from_authorized_user_info",
        "from_service_account_file", "from_service_account_info",
        "ClientSecretCredential", "OAuth1UserHandler", "OAuthHandler",
    }
)
GOOGLE_BUILD_SERVICES = frozenset({"gmail", "calendar", "drive", "people"})
PROVIDER_HOSTS: Tuple[str, ...] = (
    "googleapis.com", "graph.microsoft.com", "outlook.office.com",
    "login.microsoftonline.com", "api.twitter.com", "api.x.com",
    "slack.com/api", "hooks.slack.com",
)
ENV_ENUM_METHODS = frozenset({"items", "keys", "values"})


def _load_credential_name_check():
    """Share the classifier with the runtime guard (stdlib-only module)."""
    path = ROOT / "src" / "governed_stack" / "credential_guard.py"
    spec = importlib.util.spec_from_file_location("_lint_credential_guard", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.is_provider_credential_name


is_provider_credential_name = _load_credential_name_check()

SCAN_GLOBS: Tuple[str, ...] = (
    "src/governed_stack/**/*.py",
    "scripts/**/*.py",
    "haven2/src/**/*.py",
    "hais/**/*.py",
)

SKIP_DIR_PARTS: frozenset[str] = frozenset(
    {".venv", "__pycache__", ".mypy_cache", ".ruff_cache", ".git", "node_modules"}
)


def _rel(path: Path) -> str:
    try:
        return path.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        return path.as_posix()


def is_allowlisted(rel: str) -> bool:
    for prefix in ALLOWLIST_PREFIXES:
        if rel == prefix or rel.startswith(prefix):
            return True
    return False


def iter_scan_files(root: Path = ROOT) -> List[Path]:
    found: List[Path] = []
    for pattern in SCAN_GLOBS:
        for path in root.glob(pattern):
            if not path.is_file():
                continue
            if any(part in SKIP_DIR_PARTS for part in path.parts):
                continue
            found.append(path)
    # Deduplicate while preserving order
    seen = set()
    out: List[Path] = []
    for p in found:
        key = p.resolve()
        if key not in seen:
            seen.add(key)
            out.append(p)
    return out


def _scan_text(rel: str, text: str) -> List[str]:
    hits: List[str] = []
    for i, line in enumerate(text.splitlines(), start=1):
        # Skip pure comments that document the ban (still catch code).
        stripped = line.lstrip()
        if stripped.startswith("#"):
            continue
        for pat in FORBIDDEN_SUBSTRINGS:
            if pat in line:
                hits.append(f"{rel}:{i}: forbidden substring {pat!r}")
    return hits


class _CallVisitor(ast.NodeVisitor):
    def __init__(self, rel: str) -> None:
        self.rel = rel
        self.hits: List[str] = []

    def visit_Call(self, node: ast.Call) -> None:
        name: str | None = None
        if isinstance(node.func, ast.Name):
            name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            name = node.func.attr
        if name and name in FORBIDDEN_ATTR_CALLS:
            self.hits.append(
                f"{self.rel}:{getattr(node, 'lineno', '?')}: "
                f"forbidden call {name}("
            )
        self.generic_visit(node)


def _scan_ast(rel: str, text: str) -> List[str]:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return []
    visitor = _CallVisitor(rel)
    visitor.visit(tree)
    return visitor.hits


def is_sealed_connector(rel: str) -> bool:
    return any(rel == p or rel.startswith(p) for p in SEALED_CONNECTOR_PREFIXES)


def _is_environ(node: ast.expr) -> bool:
    return (isinstance(node, ast.Name) and node.id == "environ") or (
        isinstance(node, ast.Attribute) and node.attr == "environ"
    )


def _str_literal(node: ast.expr | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _docstring_ids(tree: ast.AST) -> set[int]:
    ids: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            body = node.body
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
                ids.add(id(body[0].value))
    return ids


class _CredentialVisitor(ast.NodeVisitor):
    def __init__(self, rel: str, docstrings: set[int]) -> None:
        self.rel = rel
        self.docstrings = docstrings
        self.scope: List[str] = []
        self.hits: List[str] = []

    def _hit(self, node: ast.AST, why: str) -> None:
        self.hits.append(f"{self.rel}:{getattr(node, 'lineno', '?')}: raw credential ban: {why}")

    def _dynamic(self, node: ast.AST, why: str) -> None:
        if (self.rel, ".".join(self.scope)) not in DYNAMIC_ENV_REVIEWED:
            self._hit(node, f"dynamic env access {why} (add to DYNAMIC_ENV_REVIEWED after review)")

    def _scoped(self, node: ast.AST, name: str) -> None:
        self.scope.append(name)
        self.generic_visit(node)
        self.scope.pop()

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._scoped(node, node.name)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._scoped(node, node.name)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._scoped(node, node.name)

    def visit_Call(self, node: ast.Call) -> None:
        func = node.func
        name = func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else None
        first = node.args[0] if node.args else None
        literal = _str_literal(first)
        on_environ = isinstance(func, ast.Attribute) and _is_environ(func.value)
        env_read = name == "getenv" or (on_environ and name in {"get", "pop", "setdefault"})
        if literal is not None and (env_read or (name and "env" in name.lower())):
            if is_provider_credential_name(literal):
                self._hit(node, f"reads provider token env var {literal!r}")
        elif env_read and first is not None:
            self._dynamic(node, f"{name}(<non-literal>)")
        if on_environ and name in ENV_ENUM_METHODS:
            self._dynamic(node, f"os.environ.{name}()")
        if name in PROVIDER_CLIENT_CALLS:
            self._hit(node, f"constructs provider client {name}(")
        if name == "build" and literal in GOOGLE_BUILD_SERVICES:
            self._hit(node, f"builds Google API client build({literal!r})")
        self.generic_visit(node)

    def visit_Subscript(self, node: ast.Subscript) -> None:
        if _is_environ(node.value):
            key = _str_literal(node.slice)  # type: ignore[arg-type]
            if key is None:
                self._dynamic(node, "os.environ[<non-literal>]")
            elif is_provider_credential_name(key):
                self._hit(node, f"reads provider token env var {key!r}")
        self.generic_visit(node)

    def visit_For(self, node: ast.For) -> None:
        if _is_environ(node.iter):
            self._dynamic(node, "iteration over os.environ")
        self.generic_visit(node)

    def visit_comprehension(self, node: ast.comprehension) -> None:
        if _is_environ(node.iter):
            self._dynamic(node.iter, "iteration over os.environ")
        self.generic_visit(node)

    def _imports(self, node: ast.AST, mods: List[str]) -> None:
        for mod in mods:
            if any(mod == m or mod.startswith(m + ".") for m in PROVIDER_SDK_MODULES):
                self._hit(node, f"imports provider SDK {mod!r}")

    def visit_Import(self, node: ast.Import) -> None:
        self._imports(node, [a.name for a in node.names])

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        self._imports(node, [node.module or ""])

    def visit_Constant(self, node: ast.Constant) -> None:
        if self.rel in PROVIDER_HOST_PROBE_LISTS:
            return
        if isinstance(node.value, str) and id(node) not in self.docstrings:
            for host in PROVIDER_HOSTS:
                if host in node.value:
                    self._hit(node, f"names provider API host {host!r}")


ROLE_ENV_NAME = "HAVEN_PROCESS_ROLE"
ROLE_CACHE_ATTR = "_STARTUP_ROLE"
ROLE_CACHE_OWNER = "src/governed_stack/credential_guard.py"
_ENV_WRITE_METHODS = frozenset({"setdefault", "pop", "update", "__setitem__", "__delitem__"})


def _is_role_key(node: ast.AST | None) -> bool:
    if isinstance(node, ast.Constant):
        return node.value == ROLE_ENV_NAME
    if isinstance(node, ast.Name):
        return node.id == "ROLE_ENV"
    if isinstance(node, ast.Attribute):
        return node.attr == "ROLE_ENV"
    return False


def scan_role_writes(rel: str, text: str) -> List[str]:
    """No code in src may set/unset HAVEN_PROCESS_ROLE or the cached role."""
    in_src = rel.startswith("src/") or "/src/" in rel  # repo-relative or outside-repo path
    if not (in_src and rel.endswith(".py")):
        return []
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return []
    hits: List[str] = []

    def hit(node: ast.AST, why: str) -> None:
        hits.append(f"{rel}:{getattr(node, 'lineno', '?')}: role flag ban: {why}")

    for node in ast.walk(tree):
        if (isinstance(node, ast.Subscript) and _is_environ(node.value)
                and isinstance(node.ctx, (ast.Store, ast.Del)) and _is_role_key(node.slice)):
            hit(node, f"writes os.environ[{ROLE_ENV_NAME!r}]")
        elif isinstance(node, ast.Call):
            func = node.func
            name = func.attr if isinstance(func, ast.Attribute) else func.id if isinstance(func, ast.Name) else None
            first = node.args[0] if node.args else None
            on_environ = isinstance(func, ast.Attribute) and _is_environ(func.value)
            if on_environ and name in _ENV_WRITE_METHODS and (
                _is_role_key(first)
                or (isinstance(first, ast.Dict) and any(_is_role_key(k) for k in first.keys))
                or any(kw.arg == ROLE_ENV_NAME for kw in node.keywords)
            ):
                hit(node, f"os.environ.{name}({ROLE_ENV_NAME!r}, ...)")
            elif name in {"putenv", "unsetenv"} and _is_role_key(first):
                hit(node, f"{name}({ROLE_ENV_NAME!r})")
            elif (name == "setattr" and len(node.args) >= 2 and rel != ROLE_CACHE_OWNER
                  and _str_literal(node.args[1]) == ROLE_CACHE_ATTR):
                hit(node, f"setattr(..., {ROLE_CACHE_ATTR!r})")
        elif isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign)) and rel != ROLE_CACHE_OWNER:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for t in targets:
                if (isinstance(t, ast.Attribute) and t.attr == ROLE_CACHE_ATTR) or (
                    isinstance(t, ast.Name) and t.id == ROLE_CACHE_ATTR
                ):
                    hit(node, f"assigns cached role {ROLE_CACHE_ATTR}")
    return hits


def scan_credentials(rel: str, text: str) -> List[str]:
    """Agent-side tripwire: token env reads (literal + dynamic), SDKs, clients, hosts."""
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return []
    visitor = _CredentialVisitor(rel, _docstring_ids(tree))
    visitor.visit(tree)
    return visitor.hits

def is_relay_module(rel: str) -> bool:
    return rel.startswith(RELAY_PREFIX) and rel.endswith(".py")


def scan_relay(rel: str, text: str) -> List[str]:
    """Draft-only ban for relay modules: whole text (comments included) + AST."""
    hits: List[str] = []
    for i, line in enumerate(text.splitlines(), start=1):
        for pat, why in RELAY_FORBIDDEN_PATTERNS:
            if re.search(pat, line):
                hits.append(f"{rel}:{i}: relay draft-only ban: {why} ({pat!r})")
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return hits + [f"{rel}: relay module does not parse"]
    for node in ast.walk(tree):
        name = None
        if isinstance(node, ast.Attribute):
            name = node.attr
        elif isinstance(node, ast.Name):
            name = node.id
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            name = node.name
        if name and name in RELAY_FORBIDDEN_ATTRS:
            hits.append(f"{rel}:{getattr(node, 'lineno', '?')}: relay draft-only ban: name {name!r}")
    return hits


def lint_paths(paths: Iterable[Path]) -> List[str]:
    violations: List[str] = []
    for path in paths:
        rel = _rel(path)
        if is_allowlisted(rel):
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            violations.append(f"{rel}: cannot read: {exc}")
            continue
        violations.extend(_scan_text(rel, text))
        if path.suffix == ".py":
            violations.extend(_scan_ast(rel, text))
            if not is_sealed_connector(rel):
                violations.extend(scan_credentials(rel, text))
            violations.extend(scan_role_writes(rel, text))
        if is_relay_module(rel):
            violations.extend(scan_relay(rel, text))
    return violations


def self_check() -> int:
    """Unit self-check: allowlisted path ignored; synthetic hit detected."""
    # 1) This script itself is allowlisted.
    assert is_allowlisted("scripts/lint_no_bypass.py")
    assert is_allowlisted("tests/test_foo.py")
    assert is_allowlisted("src/governed_stack/connectors.py")
    assert not is_allowlisted("src/governed_stack/mail.py")

    # 2) Synthetic snippet with forbidden pattern is detected.
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        bad = Path(td) / "evil.py"
        bad.write_text(
            "def go():\n    send_message(to='x')\n",
            encoding="utf-8",
        )
        # Temporarily treat as if under src/governed_stack (not allowlisted name)
        # by scanning via lint_paths with a monkeypatched relative path:
        hits = _scan_text("src/governed_stack/evil.py", bad.read_text(encoding="utf-8"))
        hits += _scan_ast("src/governed_stack/evil.py", bad.read_text(encoding="utf-8"))
        assert any("send_message" in h for h in hits), hits

    # 3) Clean snippet has no hits.
    clean = "def go():\n    return 1\n"
    assert _scan_text("src/governed_stack/clean.py", clean) == []
    assert _scan_ast("src/governed_stack/clean.py", clean) == []

    # 4) Raw credential tripwire: planted token reads / SDK / client caught.
    for snippet in (
        "import os\nT = os.environ['GMAIL_TOKEN']\n",
        "import os\nT = os.environ.get('SLACK_BOT_TOKEN')\n",
        "import os\nT = os.getenv('X_BEARER_TOKEN')\n",
        "import os\nn = 'GMAIL_' + 'TOKEN'\nT = os.environ[n]\n",
        "import os\nT = [v for k, v in os.environ.items()]\n",
        "from slack_sdk import WebClient\n",
        "c = build('gmail', 'v1', credentials=c)\n",
        "U = 'https://graph.microsoft.com/v1.0/me/messages'\n",
    ):
        assert scan_credentials("src/governed_stack/evil.py", snippet), snippet
    assert scan_credentials(
        "src/governed_stack/clean.py",
        "import os\nP = os.environ.get('GOVERNANCE_DB_PATH')\n",
    ) == []
    assert is_sealed_connector("src/governed_stack/sealed_mail_mcp.py")
    assert not is_sealed_connector("src/governed_stack/mail.py")

    # 5) Role flag: no writes to HAVEN_PROCESS_ROLE / the cached role in src.
    for snippet in (
        "import os\nos.environ['HAVEN_PROCESS_ROLE'] = 'sidecar'\n",
        "import os\nfrom governed_stack.credential_guard import ROLE_ENV\nos.environ[ROLE_ENV] = 'sidecar'\n",
        "import os\ndel os.environ['HAVEN_PROCESS_ROLE']\n",
        "import os\nos.environ.setdefault('HAVEN_PROCESS_ROLE', 'sidecar')\n",
        "import os\nos.environ.update({'HAVEN_PROCESS_ROLE': 'sidecar'})\n",
        "import os\nos.environ.update(HAVEN_PROCESS_ROLE='sidecar')\n",
        "import os\nos.putenv('HAVEN_PROCESS_ROLE', 'sidecar')\n",
        "from governed_stack import credential_guard as g\ng._STARTUP_ROLE = 'sidecar'\n",
        "from governed_stack import credential_guard as g\nsetattr(g, '_STARTUP_ROLE', 'sidecar')\n",
    ):
        assert scan_role_writes("src/governed_stack/evil.py", snippet), snippet
    assert scan_role_writes(
        "src/governed_stack/clean.py",
        "import os\nR = os.environ.get('HAVEN_PROCESS_ROLE')\n",
    ) == []
    assert scan_role_writes("tests/test_x.py", "import os\nos.environ['HAVEN_PROCESS_ROLE'] = 'x'\n") == []
    # 4) Relay draft-only ban catches transmit endpoints/scopes, even in comments.
    for snippet in (
        "URL = 'https://gmail.googleapis.com/gmail/v1/users/me/drafts/send'\n",
        "# Mail.Send\n",
        "x = svc.users().drafts().send(body=b)\n",
        "U = 'https://graph.microsoft.com/v1.0/me/sendMail'\n",
        "S = 'https://www.googleapis.com/auth/gmail.send'\n",
        "m = 'GET'\n",
    ):
        assert scan_relay("src/governed_stack/mail_relay.py", snippet), snippet
    assert scan_relay(
        "src/governed_stack/mail_relay.py",
        "S = 'https://www.googleapis.com/auth/gmail.compose'\nP = 'Mail.ReadWrite'\n",
    ) == []
    assert is_relay_module("src/governed_stack/mail_relay_providers.py")

    print("lint_no_bypass self-check: OK")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--self-check",
        action="store_true",
        help="Run built-in unit self-check and exit.",
    )
    parser.add_argument(
        "paths",
        nargs="*",
        help="Optional paths to scan (default: package scan globs).",
    )
    args = parser.parse_args(argv)

    if args.self_check:
        return self_check()

    if args.paths:
        paths = [Path(p) for p in args.paths]
    else:
        paths = iter_scan_files(ROOT)

    violations = lint_paths(paths)
    if violations:
        print("lint_no_bypass: FAILED — direct connector bypass patterns found:", file=sys.stderr)
        for v in violations:
            print(f"  {v}", file=sys.stderr)
        return 1
    print(f"lint_no_bypass: OK ({len(list(paths))} files scanned)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

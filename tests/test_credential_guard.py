"""No raw provider credentials in the agent process: tripwire check + lint."""

from __future__ import annotations

import asyncio
import importlib.util
import logging
import os
import sys
from pathlib import Path

import pytest

from governed_stack import credential_guard as cg
from governed_stack.credential_guard import (
    AGENT_FORBIDDEN_NAMES,
    ROLE_ENV,
    RawCredentialError,
    assert_agent_environment,
    find_credential_files,
    find_raw_credentials,
    is_provider_credential_name,
)

ROOT = Path(__file__).resolve().parents[1]
SECRET = "ya29.SUPER-SECRET-VALUE-do-not-leak-0123456789"


def _lint():
    spec = importlib.util.spec_from_file_location(
        "lint_no_bypass_cred", ROOT / "scripts" / "lint_no_bypass.py"
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["lint_no_bypass_cred"] = mod
    spec.loader.exec_module(mod)
    return mod


def _assert_no_leak(exc: BaseException, caplog: pytest.LogCaptureFixture, secret: str) -> None:
    assert secret not in str(exc)
    assert secret not in repr(exc)
    assert secret not in repr(getattr(exc, "names", ""))
    assert secret not in caplog.text


@pytest.fixture
def empty_fs(tmp_path):
    """Isolated home / cwd / secret dir so file checks are deterministic."""
    home, cwd, sec = tmp_path / "home", tmp_path / "cwd", tmp_path / "secrets"
    for d in (home, cwd, sec):
        d.mkdir()
    return {"home": home, "cwd": cwd, "secret_dirs": [sec]}


def _stack(tmp_path):
    from governed_stack import GovernedStack

    return GovernedStack(
        config={
            "db_path": str(tmp_path / "a.db"),
            "signing_key_path": str(tmp_path / "a.pem"),
            "log_level": 40,
        }
    )


# --- env check -------------------------------------------------------------


def test_gmail_token_refused_names_only(caplog, empty_fs):
    env = {"PATH": "/usr/bin", "GMAIL_TOKEN": SECRET}
    with caplog.at_level(logging.ERROR), pytest.raises(RawCredentialError) as ei:
        assert_agent_environment(env, **empty_fs)
    assert ei.value.names == ["GMAIL_TOKEN"]
    assert "GMAIL_TOKEN" in str(ei.value) and "tripwire" in str(ei.value)
    assert "GMAIL_TOKEN" in caplog.text
    _assert_no_leak(ei.value, caplog, SECRET)


@pytest.mark.parametrize(
    "name",
    [
        "GMAIL_REFRESH_TOKEN", "GOOGLE_CLIENT_SECRET", "GOOGLE_APPLICATION_CREDENTIALS",
        "MS_GRAPH_TOKEN", "GRAPH_ACCESS_TOKEN", "OUTLOOK_PASSWORD", "AZURE_CLIENT_SECRET",
        "X_BEARER_TOKEN", "X_API_KEY", "TWITTER_CONSUMER_KEY", "X_ACCESS_TOKEN_SECRET",
        "SLACK_BOT_TOKEN", "SLACK_SIGNING_SECRET", "SLACK_WEBHOOK_URL",
        "HAVEN_RELAY_GMAIL_TOKEN", "HAVEN_RELAY_GRAPH_TOKEN", "slack_user_token",
    ],
)
def test_provider_names_flagged(name):
    assert is_provider_credential_name(name)
    assert find_raw_credentials({name: "x"}) == [name]


@pytest.mark.parametrize(
    "name",
    ["PATH", "HOME", "GOVERNANCE_API_KEY", "GOVERNANCE_SIGNING_KEY_PATH",
     "GOOGLE_CLOUD_PROJECT", "SLACK_CHANNEL", "X_FORWARDED_FOR", "SEALED_MAIL_OUTBOX"],
)
def test_non_provider_names_not_flagged(name):
    assert not is_provider_credential_name(name)
    assert find_raw_credentials({name: "plain-value"}) == []


def test_value_shape_catches_odd_name(caplog, empty_fs):
    secret = "xoxb-1234-5678-abcdefSECRET"
    with caplog.at_level(logging.ERROR), pytest.raises(RawCredentialError) as ei:
        assert_agent_environment({"MY_HELPER": secret}, **empty_fs)
    assert ei.value.names == ["MY_HELPER"]
    _assert_no_leak(ei.value, caplog, secret)


def test_empty_value_ignored(empty_fs):
    assert assert_agent_environment({"GMAIL_TOKEN": "  "}, **empty_fs) == "agent"


def test_sidecar_role_allowed(monkeypatch, empty_fs):
    monkeypatch.setattr(cg, "_STARTUP_ROLE", "sidecar")  # a process STARTED as sidecar
    (empty_fs["home"] / ".twurlrc").write_text("t", encoding="utf-8")
    env = {ROLE_ENV: "sidecar", "GMAIL_TOKEN": SECRET, "SLACK_BOT_TOKEN": "xoxb-1"}
    assert assert_agent_environment(env, **empty_fs) == "sidecar"


def test_unknown_role_fails_closed(caplog, empty_fs):
    with caplog.at_level(logging.ERROR), pytest.raises(RawCredentialError):
        assert_agent_environment({ROLE_ENV: "trusted-please", "GMAIL_TOKEN": SECRET}, **empty_fs)
    assert SECRET not in caplog.text


def test_clean_agent_env_ok(empty_fs):
    assert assert_agent_environment({"PATH": "/usr/bin"}, **empty_fs) == "agent"


# --- credential files / mounted secrets -----------------------------------


def test_credential_files_detected_paths_only(caplog, empty_fs):
    adc = empty_fs["home"] / ".config" / "gcloud" / "application_default_credentials.json"
    adc.parent.mkdir(parents=True)
    adc.write_text('{"refresh_token": "%s"}' % SECRET, encoding="utf-8")
    (empty_fs["cwd"] / "token.json").write_text(SECRET, encoding="utf-8")
    (empty_fs["secret_dirs"][0] / "slack-bot-token").write_text(SECRET, encoding="utf-8")
    (empty_fs["secret_dirs"][0] / "db-host").write_text("not a credential", encoding="utf-8")
    with caplog.at_level(logging.ERROR), pytest.raises(RawCredentialError) as ei:
        assert_agent_environment({}, **empty_fs)
    assert ei.value.names == sorted(
        [str(adc), str(empty_fs["cwd"] / "token.json"),
         str(empty_fs["secret_dirs"][0] / "slack-bot-token")]
    )
    _assert_no_leak(ei.value, caplog, SECRET)


def test_no_credential_files_in_clean_fs(empty_fs):
    assert find_credential_files(**empty_fs) == []


# --- entrypoints and re-check ----------------------------------------------


def test_stack_entrypoint_refuses(monkeypatch, caplog, tmp_path):
    monkeypatch.setenv("GMAIL_TOKEN", SECRET)
    with caplog.at_level(logging.ERROR), pytest.raises(RawCredentialError) as ei:
        _stack(tmp_path)
    _assert_no_leak(ei.value, caplog, SECRET)


def test_bus_entrypoint_refuses_even_with_prebuilt_stack(monkeypatch, tmp_path):
    from governed_stack import GovernedActionBus

    stack = _stack(tmp_path)
    monkeypatch.setenv("SLACK_BOT_TOKEN", "xoxb-abc")
    with pytest.raises(RawCredentialError) as ei:
        GovernedActionBus(stack=stack)
    assert ei.value.names == ["SLACK_BOT_TOKEN"]


def test_token_arriving_after_startup_blocks_side_effect(monkeypatch, tmp_path):
    from governed_stack import GovernedActionBus

    bus = GovernedActionBus(stack=_stack(tmp_path))
    calls: list = []
    monkeypatch.setenv("GMAIL_ACCESS_TOKEN", SECRET)
    async def go():
        return await bus.execute(
            "mail", to="alice@example.com", subject="Lunch",
            body="Are you free tomorrow?", side_effect=lambda r: calls.append(r),
        )

    monkeypatch.delenv("GMAIL_ACCESS_TOKEN")
    assert asyncio.run(go())["decision"] == "ALLOW"  # control: clean env runs
    assert len(calls) == 1
    monkeypatch.setenv("GMAIL_ACCESS_TOKEN", SECRET)
    with pytest.raises(RawCredentialError):
        asyncio.run(go())
    assert len(calls) == 1  # side_effect not run again


def test_stack_builds_in_sidecar_role(monkeypatch, tmp_path):
    # The role is cached at import: a sidecar is a process that STARTED as one.
    monkeypatch.setattr(cg, "_STARTUP_ROLE", "sidecar")
    monkeypatch.setenv(ROLE_ENV, "sidecar")
    monkeypatch.setenv("GMAIL_TOKEN", SECRET)
    _stack(tmp_path)


# --- governance secrets the agent must not hold (error-digest key) ------------

DIGEST_KEY = "d1" * 32  # 64 hex chars = 32 bytes; must never be echoed


def test_forbidden_names_are_the_digest_and_anchor_key_vars():
    assert AGENT_FORBIDDEN_NAMES == {
        "GOVERNANCE_ERROR_DIGEST_KEY", "GOVERNANCE_ERROR_DIGEST_KEY_FILE",
        "GOVERNANCE_ANCHOR_SIGNING_KEY", "GOVERNANCE_ANCHOR_SIGNING_KEY_FILE",
    }
    assert cg.AGENT_FORBIDDEN_SECRET_PREFIXES == (
        "governance_error_digest_key", "governance_anchor_signing_key")
    # Same names #56's anchor_key reads (credential_guard stays stdlib-only).
    from governed_stack.anchor_key import ANCHOR_SECRET_ENV_VARS
    assert set(ANCHOR_SECRET_ENV_VARS) <= AGENT_FORBIDDEN_NAMES


@pytest.mark.parametrize("name", sorted(AGENT_FORBIDDEN_NAMES))
def test_digest_key_var_in_agent_role_trips_name_only(name, caplog, empty_fs):
    env = {"PATH": "/usr/bin", name: DIGEST_KEY}
    assert find_raw_credentials(env) == [name]
    with caplog.at_level(logging.ERROR), pytest.raises(RawCredentialError) as ei:
        assert_agent_environment(env, **empty_fs)
    assert name in ei.value.names
    assert name in str(ei.value)
    _assert_no_leak(ei.value, caplog, DIGEST_KEY)


def test_digest_key_var_empty_is_ignored(empty_fs):
    env = {"GOVERNANCE_ERROR_DIGEST_KEY": "", "GOVERNANCE_ERROR_DIGEST_KEY_FILE": " "}
    assert assert_agent_environment(env, **empty_fs) == "agent"


def test_other_governance_vars_not_flagged(empty_fs):
    env = {"GOVERNANCE_DB_PATH": "/tmp/a.db", "GOVERNANCE_ERROR_DIGEST_REQUIRED": "1"}
    assert assert_agent_environment(env, **empty_fs) == "agent"


@pytest.mark.parametrize(
    "entry", ["governance_error_digest_key", "GOVERNANCE-ERROR-DIGEST-KEY.hex",
              "governance_error_digest_key_v2", "governance_anchor_signing_key",
              "GOVERNANCE-ANCHOR-SIGNING-KEY.pem"],
)
def test_digest_key_secret_file_trips_path_only(entry, caplog, empty_fs):
    secret_file = empty_fs["secret_dirs"][0] / entry
    secret_file.write_text(DIGEST_KEY, encoding="utf-8")
    assert find_credential_files(**empty_fs, environ={}) == [str(secret_file)]
    with caplog.at_level(logging.ERROR), pytest.raises(RawCredentialError) as ei:
        assert_agent_environment({}, **empty_fs)
    assert ei.value.names == [str(secret_file)]
    _assert_no_leak(ei.value, caplog, DIGEST_KEY)


def test_unrelated_secret_dir_entry_not_flagged(empty_fs):
    (empty_fs["secret_dirs"][0] / "governance_db_path").write_text("x", encoding="utf-8")
    assert find_credential_files(**empty_fs, environ={}) == []


def test_digest_key_file_var_target_trips_path_only(tmp_path, caplog, empty_fs):
    key_file = tmp_path / "elsewhere" / "k.bin"
    key_file.parent.mkdir()
    key_file.write_text(DIGEST_KEY, encoding="utf-8")
    # The path alone (environ passed to the file scan only) is reported by path.
    assert find_credential_files(**empty_fs, environ={
        "GOVERNANCE_ERROR_DIGEST_KEY_FILE": str(key_file)}) == [str(key_file)]
    # A missing target is not a file hit (the var name itself still trips).
    assert find_credential_files(**empty_fs, environ={
        "GOVERNANCE_ERROR_DIGEST_KEY_FILE": str(tmp_path / "missing")}) == []
    env = {"GOVERNANCE_ERROR_DIGEST_KEY_FILE": str(key_file)}
    with caplog.at_level(logging.ERROR), pytest.raises(RawCredentialError) as ei:
        assert_agent_environment(env, **empty_fs)
    assert ei.value.names == ["GOVERNANCE_ERROR_DIGEST_KEY_FILE", str(key_file)]
    _assert_no_leak(ei.value, caplog, DIGEST_KEY)


@pytest.mark.parametrize("var", ["GOVERNANCE_ERROR_DIGEST_KEY_FILE", "GOVERNANCE_ANCHOR_SIGNING_KEY_FILE"])
def test_every_key_file_var_target_trips_path_only(var, tmp_path, caplog, empty_fs):
    key_file = tmp_path / "elsewhere" / "k.bin"
    key_file.parent.mkdir()
    key_file.write_text(DIGEST_KEY, encoding="utf-8")
    assert find_credential_files(**empty_fs, environ={var: str(key_file)}) == [str(key_file)]
    with caplog.at_level(logging.ERROR), pytest.raises(RawCredentialError) as ei:
        assert_agent_environment({var: str(key_file)}, **empty_fs)
    assert ei.value.names == [var, str(key_file)]
    _assert_no_leak(ei.value, caplog, DIGEST_KEY)


def test_digest_key_allowed_in_sidecar_role(monkeypatch, empty_fs):
    monkeypatch.setattr(cg, "_STARTUP_ROLE", "sidecar")
    (empty_fs["secret_dirs"][0] / "governance_error_digest_key").write_text(DIGEST_KEY)
    env = {ROLE_ENV: "sidecar", "GOVERNANCE_ERROR_DIGEST_KEY": DIGEST_KEY}
    assert assert_agent_environment(env, **empty_fs) == "sidecar"


def test_stack_refuses_digest_key_in_agent_env(monkeypatch, caplog, tmp_path):
    monkeypatch.setenv("GOVERNANCE_ERROR_DIGEST_KEY", DIGEST_KEY)
    with caplog.at_level(logging.ERROR), pytest.raises(RawCredentialError) as ei:
        _stack(tmp_path)
    assert "GOVERNANCE_ERROR_DIGEST_KEY" in ei.value.names
    _assert_no_leak(ei.value, caplog, DIGEST_KEY)


# --- role cached at startup (env change can't switch the tripwire off) -------


def test_role_is_cached_at_import():
    assert cg._STARTUP_ROLE == "agent"  # conftest clears the var before import
    assert cg.process_role() == "agent"


def test_env_role_flip_after_startup_does_not_disable(monkeypatch, caplog, tmp_path):
    monkeypatch.setenv("GMAIL_TOKEN", SECRET)
    monkeypatch.setenv(ROLE_ENV, "sidecar")  # the old one-line bypass
    assert cg.process_role() == "agent"
    with caplog.at_level(logging.ERROR), pytest.raises(RawCredentialError) as ei:
        assert_agent_environment()
    assert ei.value.names == [ROLE_ENV]
    _assert_no_leak(ei.value, caplog, SECRET)
    with pytest.raises(RawCredentialError):
        _stack(tmp_path)


def test_env_role_flip_alone_is_refused(monkeypatch, empty_fs):
    monkeypatch.setenv(ROLE_ENV, "sidecar")
    with pytest.raises(RawCredentialError) as ei:
        assert_agent_environment(**empty_fs)
    assert ei.value.names == [ROLE_ENV]


def test_explicit_environ_does_not_change_cache(empty_fs):
    assert assert_agent_environment({ROLE_ENV: "sidecar"}, **empty_fs) == "agent"
    assert cg._STARTUP_ROLE == "agent"


def test_explicit_environ_can_only_make_role_stricter(monkeypatch, caplog, empty_fs):
    # The gap: environ=os.environ used to read the LIVE role and skip the cache.
    monkeypatch.setenv(ROLE_ENV, "sidecar")
    monkeypatch.setenv("GMAIL_TOKEN", SECRET)
    assert cg.process_role(os.environ) == "agent"
    assert cg.process_role({ROLE_ENV: "sidecar"}) == "agent"
    with caplog.at_level(logging.ERROR), pytest.raises(RawCredentialError) as ei:
        assert_agent_environment(os.environ, **empty_fs)
    assert "GMAIL_TOKEN" in ei.value.names
    _assert_no_leak(ei.value, caplog, SECRET)
    # Started as sidecar: an explicit agent (or unknown) role tightens it.
    monkeypatch.setattr(cg, "_STARTUP_ROLE", "sidecar")
    assert cg.process_role({ROLE_ENV: "sidecar"}) == "sidecar"
    assert cg.process_role({}) == "agent"  # unset in the mapping means agent
    assert cg.process_role({ROLE_ENV: "agent"}) == "agent"
    assert cg.process_role({ROLE_ENV: "bogus"}) == "bogus"
    with pytest.raises(RawCredentialError):
        assert_agent_environment({ROLE_ENV: "agent", "GMAIL_TOKEN": SECRET}, **empty_fs)
    with pytest.raises(RawCredentialError):
        assert_agent_environment({ROLE_ENV: "bogus"}, **empty_fs)
    # Unknown startup role is never loosened by a mapping.
    monkeypatch.setattr(cg, "_STARTUP_ROLE", "bogus")
    assert cg.process_role({ROLE_ENV: "sidecar"}) == "bogus"


def test_lint_rejects_role_writes_in_src(tmp_path):
    lint = _lint()
    bad = [
        "import os\nos.environ['HAVEN_PROCESS_ROLE'] = 'sidecar'\n",
        "import os\nfrom governed_stack.credential_guard import ROLE_ENV\nos.environ[ROLE_ENV] = 'x'\n",
        "import os\nos.environ.update({'HAVEN_PROCESS_ROLE': 'sidecar'})\n",
        "import os\nos.putenv('HAVEN_PROCESS_ROLE', 'sidecar')\n",
        "from governed_stack import credential_guard as g\ng._STARTUP_ROLE = 'sidecar'\n",
    ]
    for text in bad:
        assert lint.scan_role_writes("src/governed_stack/evil.py", text), text
    planted = tmp_path / "src" / "governed_stack" / "evil_role.py"
    planted.parent.mkdir(parents=True)
    planted.write_text(bad[0], encoding="utf-8")
    hits = [h for h in lint.lint_paths([planted]) if "role flag ban" in h]
    assert hits, "planted role write not reported"
    assert lint.scan_role_writes(
        "src/governed_stack/ok.py", "import os\nr = os.environ.get('HAVEN_PROCESS_ROLE')\n"
    ) == []


# --- lint ------------------------------------------------------------------


def test_lint_catches_planted_direct_token_read(tmp_path):
    lint = _lint()
    bad = tmp_path / "agent_helper.py"
    bad.write_text(
        "import os\n\ndef go():\n    return os.environ['GMAIL_TOKEN']\n", encoding="utf-8"
    )
    hits = lint.lint_paths([bad])
    assert any("GMAIL_TOKEN" in h and "raw credential ban" in h for h in hits), hits


@pytest.mark.parametrize(
    "snippet",
    [
        "import os\nT = os.getenv('SLACK_BOT_TOKEN')\n",
        "from os import environ\nT = environ.get('X_BEARER_TOKEN')\n",
        "T = env_token('HAVEN_RELAY_GRAPH_TOKEN')\n",
        "import os\nn = 'GMAIL_' + 'TOKEN'\nT = os.environ[n]\n",
        "import os\ndef f(v):\n    return os.getenv(v)\n",
        "import os\ndef f(v):\n    return os.environ.get(v, '')\n",
        "import os\nT = {k: v for k, v in os.environ.items()}\n",
        "import os\nfor k in os.environ:\n    pass\n",
        "import tweepy\n",
        "from googleapiclient.discovery import build\n",
        "import msal\napp = msal.ConfidentialClientApplication('id')\n",
        "c = WebClient(token=t)\n",
        "svc = build('gmail', 'v1', credentials=c)\n",
        "U = 'https://gmail.googleapis.com/gmail/v1/users/me/drafts'\n",
    ],
)
def test_lint_catches_provider_bypass_shapes(snippet):
    lint = _lint()
    assert lint.scan_credentials("src/governed_stack/evil.py", snippet), snippet


def test_lint_ignores_docstrings_and_non_provider_env():
    lint = _lint()
    text = (
        '"""Talks to graph.microsoft.com only via the sidecar."""\n'
        "import os\nP = os.environ.get('GOVERNANCE_DB_PATH')\nE = os.environ.copy()\n"
    )
    assert lint.scan_credentials("src/governed_stack/ok.py", text) == []


def test_lint_dynamic_reviewed_allowlist_is_scoped():
    lint = _lint()
    text = "import os\nclass EnvKMSKeyProvider:\n    def __init__(self, n):\n        os.environ.get(n)\n"
    assert lint.scan_credentials("src/governed_stack/key_providers.py", text) == []
    assert lint.scan_credentials("src/governed_stack/other.py", text)
    moved = "import os\ndef sneaky(n):\n    return os.environ.get(n)\n"
    assert lint.scan_credentials("src/governed_stack/key_providers.py", moved)


def test_lint_sealed_connectors_exempt_and_repo_clean():
    lint = _lint()
    assert lint.is_sealed_connector("src/governed_stack/sealed_mail_mcp.py")
    assert lint.is_sealed_connector("src/governed_stack/mail_relay_providers.py")
    assert not lint.is_sealed_connector("src/governed_stack/mail.py")
    assert not lint.is_sealed_connector("scripts/governed_mail.py")
    assert lint.lint_paths(lint.iter_scan_files(ROOT)) == []


def test_lint_probe_list_exempt_from_host_rule_only():
    lint = _lint()
    probe = "src/governed_stack/credential_boundary.py"
    assert probe in lint.PROVIDER_HOST_PROBE_LISTS
    assert not lint.is_sealed_connector(probe)  # may name hosts, may not read tokens
    hosts = 'H = ("gmail.googleapis.com", 443)\n'
    assert lint.scan_credentials(probe, hosts) == []
    assert lint.scan_credentials("src/governed_stack/other.py", hosts)
    token_read = "import os\nt = os.environ['GMAIL_TOKEN']\n"
    assert lint.scan_credentials(probe, token_read), "token reads still banned in the probe module"

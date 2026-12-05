"""Unit tests for tests/boundary/check_log_leak.py.

Uses throwaway values in temporary directories only. Never reads
deploy/no-creds/secrets/.
"""
from __future__ import annotations

import importlib.util
import io
import sys
from pathlib import Path
from unittest import mock

import pytest

_PATH = Path(__file__).parent / "boundary" / "check_log_leak.py"
_spec = importlib.util.spec_from_file_location("check_log_leak", _PATH)
cll = importlib.util.module_from_spec(_spec)
sys.modules["check_log_leak"] = cll
_spec.loader.exec_module(cll)  # type: ignore[union-attr]

REQUIRED = list(cll.DEFAULT_REQUIRED)
# Distinct fake values, each at least 16 characters, no PEM armour.
FAKE = {
    "provider_token": "TESTONLY_provider_token_aaaa",
    "governance_signing_key.pem": "TESTONLY_gov_signing_key_bbbb",
    "governance_error_digest_key": "TESTONLY_error_digest_key_cccc",
    "governance_anchor_signing_key": "TESTONLY_anchor_signing_key_dddd",
}
FAKE_RELAY = "TESTONLY_relay_signing_key_eeee"
PUB_LINE = "TESTONLY_public_key_body_ffff"


def _write_required(secrets: Path, *, empty: set[str] | None = None, skip: set[str] | None = None) -> None:
    empty = empty or set()
    skip = skip or set()
    secrets.mkdir(parents=True, exist_ok=True)
    for name in REQUIRED:
        if name in skip:
            continue
        if name in empty:
            (secrets / name).write_text("")
        else:
            body = FAKE[name]
            if name.endswith(".pem"):
                (secrets / name).write_text(
                    f"-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\n"
                )
            else:
                (secrets / name).write_text(body + "\n")


def _write_relay(secrets: Path) -> None:
    (secrets / "relay_signing_key.pem").write_text(
        f"-----BEGIN PRIVATE KEY-----\n{FAKE_RELAY}\n-----END PRIVATE KEY-----\n"
    )


def _write_pub(secrets: Path) -> None:
    (secrets / "governance_signing_key.pub.pem").write_text(
        f"-----BEGIN PUBLIC KEY-----\n{PUB_LINE}\n-----END PUBLIC KEY-----\n"
    )


def _old_checked_count(secrets_dir: Path) -> int:
    """Replicate the pre-fix coverage rule from the inline workflow script.

    Every non-public secret file with checkable lines incremented
    ``checked``, including relay_signing_key.pem. The step passed when
    ``checked >= len(required)``, so an empty required file could be
    hidden by another file such as the relay key.
    """
    checked = 0
    for p in sorted(secrets_dir.iterdir()):
        if not p.is_file() or p.name.endswith(".pub.pem"):
            continue
        values = cll.checkable_values(p.read_text(errors="replace"))
        if values:
            checked += 1
    return checked


@pytest.fixture
def layout(tmp_path: Path):
    secrets = tmp_path / "secrets"
    logs_dir = tmp_path / "logs"
    logs_dir.mkdir()
    log_file = logs_dir / "compose-logs.txt"
    log_file.write_text("agent started\ncredential boundary self-test: clean\n")
    _write_required(secrets)
    _write_relay(secrets)
    _write_pub(secrets)
    return tmp_path, secrets, logs_dir, log_file


class TestCleanPass:
    def test_clean_logs_pass_with_extra_secret_files(self, layout):
        _tmp, secrets, logs_dir, _log = layout
        result = cll.check_log_leak(logs_dir, secrets)
        assert result.ok, result.errors
        assert result.checked == len(REQUIRED)
        assert result.leaked == []
        assert result.exit_code() == 0

    def test_accepts_log_text_and_log_file(self, layout):
        _tmp, secrets, _logs_dir, log_file = layout
        text = log_file.read_text()
        from_text = cll.check_log_leak(text, secrets)
        from_file = cll.check_log_leak(log_file, secrets)
        assert from_text.ok and from_file.ok
        assert from_text.checked == from_file.checked == len(REQUIRED)

    def test_empty_log_file_is_clean(self, layout):
        _tmp, secrets, _logs_dir, log_file = layout
        log_file.write_text("")
        result = cll.check_log_leak(log_file, secrets)
        assert result.ok, result.errors


class TestPlantedLeak:
    def test_planted_required_value_fails(self, layout):
        _tmp, secrets, logs_dir, log_file = layout
        log_file.write_text(f"oops {FAKE['provider_token']} leaked\n")
        result = cll.check_log_leak(logs_dir, secrets)
        assert not result.ok
        assert result.leaked == ["provider_token"]
        assert result.checked == len(REQUIRED)
        assert result.exit_code() == 1

    def test_planted_non_required_value_still_fails(self, layout):
        # relay_signing_key.pem is scanned for leaks but does not count
        # toward coverage.
        _tmp, secrets, logs_dir, log_file = layout
        log_file.write_text(f"relay key {FAKE_RELAY} in the log\n")
        result = cll.check_log_leak(logs_dir, secrets)
        assert not result.ok
        assert result.leaked == ["relay_signing_key.pem"]
        assert result.checked == len(REQUIRED)

    def test_public_key_in_logs_is_not_a_leak(self, layout):
        _tmp, secrets, logs_dir, log_file = layout
        log_file.write_text(f"pubkey {PUB_LINE} may be printed\n")
        result = cll.check_log_leak(logs_dir, secrets)
        assert result.ok, result.errors
        assert result.leaked == []

    def test_pem_armour_in_logs_is_not_a_leak(self, layout):
        _tmp, secrets, logs_dir, log_file = layout
        log_file.write_text("-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\n")
        result = cll.check_log_leak(logs_dir, secrets)
        assert result.ok, result.errors


class TestLogPathFailures:
    def test_missing_log_dir_fails(self, layout):
        _tmp, secrets, _logs_dir, _log = layout
        result = cll.check_log_leak(_tmp / "no-such-logs", secrets)
        assert not result.ok
        assert result.checked == 0
        assert any("log path missing" in e for e in result.errors)

    def test_empty_log_dir_fails(self, layout):
        _tmp, secrets, _logs_dir, _log = layout
        empty = _tmp / "empty-logs"
        empty.mkdir()
        result = cll.check_log_leak(empty, secrets)
        assert not result.ok
        assert result.checked == 0
        assert any("log directory is empty" in e for e in result.errors)

    def test_missing_log_file_fails(self, layout):
        _tmp, secrets, logs_dir, _log = layout
        result = cll.check_log_leak(logs_dir / "missing.txt", secrets)
        assert not result.ok
        assert any("log path missing" in e for e in result.errors)


class TestCoverageRule:
    def test_empty_required_fails_even_when_relay_key_has_lines(self, layout):
        """The red test for the old counting bug.

        Under the old rule, ``checked`` counted every non-public secret
        file with lines, so an empty required file plus relay_signing_key.pem
        still reached ``checked >= 4`` and the step passed. The new rule
        counts only the required names and must fail.
        """
        _tmp, secrets, logs_dir, _log = layout
        # Recreate secrets: three required with lines, provider_token empty,
        # relay key with lines, public key present.
        for child in secrets.iterdir():
            child.unlink()
        _write_required(secrets, empty={"provider_token"})
        _write_relay(secrets)
        _write_pub(secrets)

        old_checked = _old_checked_count(secrets)
        assert old_checked >= len(REQUIRED), (
            f"old rule should have passed: checked={old_checked} "
            f">= {len(REQUIRED)}"
        )

        result = cll.check_log_leak(logs_dir, secrets)
        assert not result.ok
        assert result.checked == len(REQUIRED) - 1
        assert any(
            "no checkable values: provider_token" in e for e in result.errors
        )
        assert result.leaked == []

    def test_required_file_with_only_armour_is_not_checkable(self, layout):
        _tmp, secrets, logs_dir, _log = layout
        (secrets / "governance_signing_key.pem").write_text(
            "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\nshort\n"
        )
        result = cll.check_log_leak(logs_dir, secrets)
        assert not result.ok
        assert result.checked == len(REQUIRED) - 1
        assert any(
            "no checkable values: governance_signing_key.pem" in e
            for e in result.errors
        )

    def test_missing_required_file_fails(self, layout):
        _tmp, secrets, logs_dir, _log = layout
        (secrets / "governance_error_digest_key").unlink()
        result = cll.check_log_leak(logs_dir, secrets)
        assert not result.ok
        assert result.checked == len(REQUIRED) - 1
        assert any(
            "secret files missing" in e and "governance_error_digest_key" in e
            for e in result.errors
        )
        # Old rule: the other three required plus relay_signing_key.pem
        # still count as 4, so this case would also have passed before.
        assert _old_checked_count(secrets) >= len(REQUIRED)

    def test_missing_secrets_dir_fails(self, layout):
        _tmp, _secrets, logs_dir, _log = layout
        result = cll.check_log_leak(logs_dir, _tmp / "no-secrets")
        assert not result.ok
        assert result.checked == 0
        assert any("secret files missing" in e for e in result.errors)

    def test_empty_required_list_fails(self, layout):
        _tmp, secrets, logs_dir, _log = layout
        result = cll.check_log_leak(logs_dir, secrets, required=())
        assert not result.ok
        assert any("no required secret names given" in e for e in result.errors)


class TestCLI:
    def test_cli_clean_exits_zero(self, layout):
        _tmp, secrets, _logs_dir, log_file = layout
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            rc = cll.main(["--logs", str(log_file), "--secrets", str(secrets)])
        assert rc == 0
        assert "secret files checked: 4" in buf.getvalue()
        assert "none" in buf.getvalue()

    def test_cli_leak_exits_one(self, layout):
        _tmp, secrets, _logs_dir, log_file = layout
        log_file.write_text(FAKE["governance_anchor_signing_key"] + "\n")
        rc = cll.main(["--logs", str(log_file), "--secrets", str(secrets)])
        assert rc == 1

    def test_cli_empty_log_dir_exits_one(self, layout):
        _tmp, secrets, _logs_dir, _log = layout
        empty = _tmp / "empty-logs"
        empty.mkdir()
        err = io.StringIO()
        with mock.patch("sys.stderr", err):
            rc = cll.main(["--logs", str(empty), "--secrets", str(secrets)])
        assert rc == 1
        assert "log directory is empty" in err.getvalue()

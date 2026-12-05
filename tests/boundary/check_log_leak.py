#!/usr/bin/env python3
"""Fail if a generated secret value appears in service logs.

Extracted from the agent-boundary CI workflow so the coverage rule can be
unit-tested. Only the required secret files count toward coverage, and each
of them must exist and have at least one checkable line. Other secret files
are still scanned for leaks but do not count toward coverage.

Public keys (``*.pub.pem``) are skipped: printing them is not a leak.
PEM armour lines and values shorter than 16 characters are skipped.

    python3 tests/boundary/check_log_leak.py \
        --logs compose-logs.txt --secrets deploy/no-creds/secrets

Exit 0 only when coverage is complete and no secret value appears in the
logs. Reports names only, never secret values.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Iterable, List, Sequence, Tuple, Union

DEFAULT_REQUIRED: Tuple[str, ...] = (
    "provider_token",
    "governance_signing_key.pem",
    "governance_error_digest_key",
    "governance_anchor_signing_key",
)
MIN_VALUE_LEN = 16

LogsArg = Union[str, Path]
SecretsArg = Union[str, Path]


class LogLeakResult:
    """Outcome of a log-leak check. ``checked`` is the number of *required*
    secret files that had at least one checkable line."""

    def __init__(
        self,
        ok: bool,
        checked: int,
        leaked: List[str] | None = None,
        errors: List[str] | None = None,
    ) -> None:
        self.ok = ok
        self.checked = checked
        self.leaked = list(leaked or [])
        self.errors = list(errors or [])

    def exit_code(self) -> int:
        return 0 if self.ok else 1


def checkable_values(text: str) -> List[str]:
    """Lines long enough to be a secret value, excluding PEM armour."""
    values: List[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if len(line) >= MIN_VALUE_LEN and not line.startswith("-----"):
            values.append(line)
    return values


def _is_path_arg(logs: LogsArg) -> bool:
    if isinstance(logs, Path):
        return True
    # A string with a newline is log text, even if a coincidental path exists.
    if "\n" in logs or "\r" in logs:
        return False
    path = Path(logs)
    return path.exists() or path.is_absolute() or ("/" in logs) or ("\\" in logs)


def load_logs(logs: LogsArg) -> str:
    """Return log text from a string, a log file, or a directory of log files.

    A missing path fails. An empty log directory (no files) fails. An
    existing empty log *file* is valid input: the leak scan then runs
    against empty text.
    """
    if not _is_path_arg(logs):
        return str(logs)
    path = Path(logs)
    if not path.exists():
        raise FileNotFoundError(f"log path missing: {path}")
    if path.is_dir():
        files = sorted(p for p in path.iterdir() if p.is_file())
        if not files:
            raise FileNotFoundError(f"log directory is empty: {path}")
        return "\n".join(p.read_text(errors="replace") for p in files)
    return path.read_text(errors="replace")


def check_log_leak(
    logs: LogsArg,
    secrets_dir: SecretsArg,
    required: Iterable[str] | None = None,
) -> LogLeakResult:
    """Check logs for leaked secret values.

    ``logs`` may be the log text itself, a path to a log file, or a path
    to a directory of log files. ``required`` defaults to the four CI
    secret names. Other non-public secret files are still scanned for
    leaks but are not counted toward coverage.
    """
    names: Sequence[str] = tuple(required) if required is not None else DEFAULT_REQUIRED
    if not names:
        return LogLeakResult(
            ok=False, checked=0, errors=["no required secret names given"]
        )

    try:
        log_text = load_logs(logs)
    except FileNotFoundError as e:
        return LogLeakResult(ok=False, checked=0, errors=[str(e)])

    secrets = Path(secrets_dir)
    present = {p.name: p for p in secrets.iterdir()} if secrets.is_dir() else {}
    missing = sorted(set(names) - set(present))
    errors: List[str] = []
    if missing:
        errors.append(f"secret files missing, nothing to check against: {missing}")

    leaked: List[str] = []
    checked = 0
    required_set = set(names)

    # Scan every non-public secret file for leaks. Count coverage only
    # for the required names.
    if secrets.is_dir():
        for p in sorted(secrets.iterdir()):
            if not p.is_file():
                continue
            if p.name.endswith(".pub.pem"):
                continue
            try:
                text = p.read_text(errors="replace")
            except OSError as e:
                if p.name in required_set:
                    errors.append(f"required secret file unreadable: {p.name} ({type(e).__name__})")
                continue
            values = checkable_values(text)
            if p.name in required_set:
                if values:
                    checked += 1
                else:
                    errors.append(f"required secret file has no checkable values: {p.name}")
            if values and any(v in log_text for v in values):
                leaked.append(p.name)

    # A required file can be missing (counted above) or present-but-empty
    # (already appended). This catch-all keeps the old "not enough files
    # had checkable values" failure if a name was listed twice or similar.
    if checked < len(set(names)):
        msg = (
            f"only {checked} of {len(set(names))} required secret files "
            f"had checkable values"
        )
        if msg not in errors and not any(
            e.startswith("required secret file has no checkable values")
            or e.startswith("secret files missing")
            for e in errors
        ):
            errors.append(msg)
        elif not errors:
            errors.append(msg)

    ok = not errors and not leaked
    return LogLeakResult(ok=ok, checked=checked, leaked=leaked, errors=errors)


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Fail if a generated secret value appears in service logs."
    )
    parser.add_argument(
        "--logs",
        "--log-dir",
        dest="logs",
        required=True,
        help="Log file, or directory of log files",
    )
    parser.add_argument(
        "--secrets",
        required=True,
        help="Directory of secret files (throwaway values, not committed)",
    )
    parser.add_argument(
        "--required",
        action="append",
        help="Required secret filename (repeatable). Defaults to the four CI names.",
    )
    args = parser.parse_args(argv)
    result = check_log_leak(Path(args.logs), Path(args.secrets), args.required)
    print(
        f"secret files checked: {result.checked}; values found in logs:",
        result.leaked or "none",
    )
    for err in result.errors:
        print(err, file=sys.stderr)
    return result.exit_code()


if __name__ == "__main__":
    sys.exit(main())

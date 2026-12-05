"""Explicit test mode for the no-raw-credentials tripwire.

The test session plays the *agent* process. If the developer's or CI's shell
happens to export provider tokens (GMAIL_TOKEN, SLACK_BOT_TOKEN, ...), every
``GovernedStack()`` would correctly refuse to start. Rather than weakening the
check, the test session removes those variables from its own process
environment up front (names reported, values never printed) and clears any
inherited HAVEN_PROCESS_ROLE so tests run as ``agent``. Credential FILES cannot
be scrubbed: if any are visible, the session warns (paths only) and the stack
tests will fail closed, which is the intended behaviour.
"""

from __future__ import annotations

import importlib.util
import os
import sys
from pathlib import Path

_GUARD = Path(__file__).resolve().parents[1] / "src" / "governed_stack" / "credential_guard.py"


def _load_guard():
    spec = importlib.util.spec_from_file_location("_conftest_credential_guard", _GUARD)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def pytest_configure(config):  # noqa: ARG001 - pytest hook signature
    guard = _load_guard()
    names = guard.find_raw_credentials(os.environ)
    for name in names:
        os.environ.pop(name, None)
    os.environ.pop(guard.ROLE_ENV, None)
    if names:
        sys.stderr.write(
            "credential test mode: removed provider credential vars from the "
            f"test process env: {', '.join(names)}\n"
        )
    files = guard.find_credential_files()
    if files:
        sys.stderr.write(
            "credential test mode: provider credential files are visible to the "
            f"test process (stack tests will fail closed): {', '.join(files)}\n"
        )

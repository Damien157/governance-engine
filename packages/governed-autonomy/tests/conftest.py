"""Path setup and dual-implementation selection.

Default: every test is parametrized over v3.1 (`governed_autonomy`) and the
second implementation (`governed_autonomy_alt`). Set GOVERNED_AUTONOMY_IMPL
to one module name to run only that implementation; the selected module is
aliased as `governed_autonomy` so the existing test imports keep working.
"""

from __future__ import annotations

import importlib
import os
import sys
from pathlib import Path

import pytest

_SRC = Path(__file__).resolve().parents[1] / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

CANONICAL = "governed_autonomy"
ALT = "governed_autonomy_alt"
IMPL_ENV = "GOVERNED_AUTONOMY_IMPL"

_EXPORTS = (
    "AutonomyGovernor",
    "Limits",
    "Supervisor",
    "governance_predicate",
    "risk_function",
)

# Known alt deviations. Applied only when the test is running against
# governed_autonomy_alt. strict=True so a fix or a new failure is visible.
_ALT_XFAIL = {
    ("test_revocation_lag", 20.5, False, 46.83): (
        "alt revokes at 46.80 (step 468), one 0.1-step earlier than the "
        "pinned lag 46.83"
    ),
}

_selected = os.environ.get(IMPL_ENV)
if _selected:
    if _selected not in (CANONICAL, ALT):
        raise RuntimeError(f"{IMPL_ENV}={_selected!r} is not {CANONICAL} or {ALT}")
    if _selected != CANONICAL:
        sys.modules.pop(CANONICAL, None)
        sys.modules[CANONICAL] = importlib.import_module(_selected)


def _impl_id(name: str) -> str:
    return "v31" if name == CANONICAL else "alt"


def pytest_generate_tests(metafunc):
    if "autonomy_impl" not in metafunc.fixturenames:
        return
    if _selected:
        metafunc.parametrize(
            "autonomy_impl",
            [pytest.param(_selected, id=_impl_id(_selected))],
            indirect=True,
        )
    else:
        metafunc.parametrize(
            "autonomy_impl",
            [
                pytest.param(CANONICAL, id="v31"),
                pytest.param(ALT, id="alt"),
            ],
            indirect=True,
        )


@pytest.fixture(autouse=True)
def autonomy_impl(request, monkeypatch):
    name = request.param if hasattr(request, "param") else (_selected or CANONICAL)
    mod = importlib.import_module(name)
    test_mod = request.module
    for attr in _EXPORTS:
        if hasattr(mod, attr):
            monkeypatch.setattr(test_mod, attr, getattr(mod, attr), raising=False)
        elif hasattr(test_mod, attr):
            monkeypatch.setattr(test_mod, attr, None, raising=False)
    if hasattr(test_mod, "LIM"):
        monkeypatch.setattr(test_mod, "LIM", mod.Limits())
    if hasattr(test_mod, "SUP"):
        monkeypatch.setattr(test_mod, "SUP", mod.Supervisor())
    return name


def pytest_collection_modifyitems(items):
    for item in items:
        try:
            params = item.callspec.params
        except AttributeError:
            continue
        if params.get("autonomy_impl") != ALT:
            continue
        key = (
            item.originalname,
            params.get("V"),
            params.get("risk_at_eps"),
            params.get("expected"),
        )
        reason = _ALT_XFAIL.get(key)
        if reason:
            item.add_marker(pytest.mark.xfail(strict=True, reason=reason))

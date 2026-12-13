#!/usr/bin/env python3
"""Prove the test suite can tell a broken governor from the real one.

Runs the whole package suite (tests/) against:
  1. the reference module src/governed_autonomy.py, which must PASS;
  2. every file in negative_controls/ (known-bad implementations), each of
     which must make at least one test FAIL;
  3. single-property mutants of the reference, each of which must make at
     least one test FAIL.

A mutant whose anchor text is missing or ambiguous, or that does not compile,
is an ERROR, never "caught". Exit status: 0 if everything behaves, 1 otherwise.

When a new defect is found: add a test that fails on it, add a mutant or a
control here that reproduces it, and check that this script reports it caught.

Usage: python check_negative_controls.py [-v]
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

PKG = Path(__file__).resolve().parent
SRC = PKG / "src" / "governed_autonomy.py"
TESTS = PKG / "tests"
CONTROLS = PKG / "negative_controls"

# (name, anchor text in the reference, replacement). Each anchor must occur
# exactly once. Each mutant breaks one safety property.
MUTANTS: list[tuple[str, str, str]] = [
    ("risk uses sum(x), not the norm",
     "lim.alpha_risk * math.sqrt(safety_function(x))",
     "lim.alpha_risk * sum(x)"),
    ("soft gate off",
     "if safety_function(xv) > self.sup.theta_soft:",
     "if False:"),
    ("no poisoning on bad input",
     "self.s = max(self.s, 2 * self.s_max)",
     "pass"),
    ("bad input not fail-closed (ceiling 1, not 0)",
     'ceilings.append((0, "fail_closed:bad_input"))',
     'ceilings.append((1, "fail_closed:bad_input"))'),
    ("recovery cap off",
     "k, dt_eff = self.k_down, min(dt, self.max_recovery_dt)",
     "k, dt_eff = self.k_down, dt"),
    ("rising stress capped like recovery",
     "k, dt_eff = self.k_up, dt",
     "k, dt_eff = self.k_up, min(dt, self.max_recovery_dt)"),
    ("no promotion dwell",
     "dwelt = mono - self._level_since >= self.promote_dwell - 1e-9",
     "dwelt = True"),
    ("no supervisor revoke",
     "if not self.sup.allowed():",
     "if False:"),
    ("governance predicate ignored",
     "if not governance_predicate(xv, uv, self.lim):",
     "if False:"),
    ("tier 3 unreachable",
     "        return 3\n",
     "        return 2\n"),
    ("k_up = 0 accepted",
     "min(self.decay, self.w_v, self.k_up, self.k_down, self.max_recovery_dt) <= 0",
     "min(self.decay, self.w_v, self.k_down, self.max_recovery_dt) <= 0 or self.k_up < 0"),
    ("supervisor re-reads raw input, not the frozen copy",
     "self.sup.step(xv, uv, dt)",
     "self.sup.step(tuple(x), tuple(u), dt)"),
    ("D1 back: float() overflow raises",
     "    try:\n        f = float(v)\n    except Exception:\n        return None\n",
     "    f = float(v)\n"),
    ("D2 back: gates see the original object, not the frozen float",
     "        frozen.append(f)\n",
     "        frozen.append(a)\n"),
    ("D3 back: unbounded, raising iteration",
     "    try:\n        out = tuple(itertools.islice(iter(v), dim + 1))\n    except Exception:\n        return None\n",
     "    out = tuple(v)\n"),
    ("D4 back: a backwards clock resets the dwell base",
     "mono = max(self._last_t, now)",
     "mono = now"),
]


def _run_suite(module_text: str) -> tuple[str, str]:
    """Return (status, detail). status is 'pass', 'fail' or 'error'."""
    try:
        compile(module_text, "governed_autonomy.py", "exec")
    except SyntaxError as exc:
        return "error", f"does not compile: {exc}"
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "src").mkdir()
        (root / "src" / "governed_autonomy.py").write_text(module_text)
        shutil.copytree(TESTS, root / "tests",
                        ignore=shutil.ignore_patterns("__pycache__"))
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        env.pop("PYTHONPATH", None)
        proc = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider",
             "--rootdir", str(root), str(root / "tests")],
            cwd=root, env=env, capture_output=True, text=True, timeout=600)
        tail = (proc.stdout.strip().splitlines() or [""])[-1]
        if proc.returncode == 0:
            return "pass", tail
        if proc.returncode == 1:
            return "fail", tail
        return "error", f"pytest exit {proc.returncode}: {tail}"


def main() -> int:
    verbose = "-v" in sys.argv[1:]
    ref = SRC.read_text()
    bad = 0

    status, detail = _run_suite(ref)
    print(f"reference  src/governed_autonomy.py: {status}  ({detail})")
    if status != "pass":
        print("FAIL: the reference module must pass the suite")
        return 1

    controls = sorted(CONTROLS.glob("*.py"))
    if not controls:
        print("FAIL: negative_controls/ is empty")
        bad += 1
    for path in controls:
        status, detail = _run_suite(path.read_text())
        ok = status == "fail"
        bad += not ok
        print(f"{'caught  ' if ok else 'SURVIVED' if status == 'pass' else 'ERROR   '}"
              f" control  {path.name}" + (f"  ({detail})" if verbose or not ok else ""))

    for name, anchor, repl in MUTANTS:
        n = ref.count(anchor)
        if n != 1:
            print(f"ERROR    mutant   {name}: anchor found {n} times (must be 1)")
            bad += 1
            continue
        status, detail = _run_suite(ref.replace(anchor, repl))
        ok = status == "fail"
        bad += not ok
        print(f"{'caught  ' if ok else 'SURVIVED' if status == 'pass' else 'ERROR   '}"
              f" mutant   {name}" + (f"  ({detail})" if verbose or not ok else ""))

    total = len(controls) + len(MUTANTS)
    print(f"\n{total - bad}/{total} controls and mutants caught")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

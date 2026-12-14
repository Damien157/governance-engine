#!/usr/bin/env python3
"""Prove the test suite can tell a broken governor from the real one.

Runs the whole package suite (tests/) against:
  1. the reference module src/governed_autonomy.py, which must PASS;
  2. every file in negative_controls/ (known-bad implementations), each of
     which must make at least one test FAIL;
  3. single-property mutants of the reference, each of which must make at
     least one test FAIL.

A mutant whose anchor text is missing or ambiguous, or that does not compile,
is an ERROR, never "caught". A candidate counts as caught only when pytest
reports genuine test failures; a collection or import error, a crash or any
other non-zero exit is an ERROR. Before checking anything, a self-check runs
probe modules through the same classifier and exits 1 if one is misclassified. Exit status: 0 if everything behaves, 1 otherwise.

When a new defect is found: add a test that fails on it, add a mutant or a
control here that reproduces it, and check that this script reports it caught.

Usage: python check_negative_controls.py [-v]
"""
from __future__ import annotations

import os
import re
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


def _pytest(root: Path, target: Path, *extra: str) -> tuple[str, str]:
    """One pytest run. 'fail' only for exit 1 whose summary says 'N failed'.

    A collection error, import error, usage error, crash, kill or empty run is
    'error'. (With -x, pytest turns a collection error into exit 1, so a module
    that cannot even be imported would otherwise look like a catch.)
    """
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    env.pop("PYTHONPATH", None)
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
         "--rootdir", str(root), *extra, str(target)],
        cwd=root, env=env, capture_output=True, text=True, timeout=600)
    tail = (proc.stdout.strip().splitlines() or [""])[-1]
    if proc.returncode == 0:
        return "pass", tail
    if proc.returncode == 1 and re.search(r"\b\d+ failed\b", tail):
        return "fail", tail
    return "error", f"pytest exit {proc.returncode}, not a plain test failure: {tail}"


def _run_suite(module_text: str, whole: bool = False) -> tuple[str, str]:
    """Return (status, detail). status is 'pass', 'fail' or 'error'.

    whole=True: run the suite in one go (used for the reference, which must pass).
    Otherwise run each test file on its own with -x: the result is 'fail' if at
    least one file has a genuine test failure. Files that cannot be imported
    under the candidate are reported but never count as a catch, and one
    file's collection error cannot mask or fake another's result.
    """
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
        if whole:
            return _pytest(root, root / "tests")
        files = sorted((root / "tests").glob("test_*.py"))
        if not files:
            return "error", "no test files found"
        results = [(f.name, *_pytest(root, f, "-x")) for f in files]
        failed = [r for r in results if r[1] == "fail"]
        if failed:
            n_err = sum(r[1] == "error" for r in results)
            return "fail", (f"{failed[0][0]}: {failed[0][2]}"
                            + (f"; {n_err} file(s) errored" if n_err else ""))
        if all(r[1] == "pass" for r in results):
            return "pass", "all files pass"
        bad = [f"{n}: {d}" for n, s, d in results if s == "error"]
        return "error", "; ".join(bad[:2])


# (probe module text, status it must get). Guards the classifier itself: a
# control that cannot be imported must be an ERROR, not a catch.
SELF_CHECK: list[tuple[str, str, str]] = [
    ("reference itself", None, "pass"),
    ("raises ImportError at import", 'raise ImportError("probe")\n', "error"),
    ("reference plus a NameError at import", "REFERENCE\nraise NameError('probe')\n", "error"),
    ("empty module", "", "error"),
    ("os._exit(1) at import", "import os\nos._exit(1)\n", "error"),
]


def _self_check(ref: str) -> int:
    bad = 0
    for name, text, want in SELF_CHECK:
        if text is None:
            text = ref
        else:
            text = text.replace("REFERENCE", ref)
        got, detail = _run_suite(text)
        if got != want:
            bad += 1
            print(f"ERROR    self-check {name}: got {got}, expected {want}  ({detail})")
    return bad


def main() -> int:
    verbose = "-v" in sys.argv[1:]
    ref = SRC.read_text()
    bad = 0

    if _self_check(ref):
        print("FAIL: the checker's own classifier misclassified a probe")
        return 1

    status, detail = _run_suite(ref, whole=True)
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

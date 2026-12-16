#!/usr/bin/env python3
"""Mutation (revert) check: prove each fix's test goes RED when the fix is undone.

For every case: purge bytecode -> run the named tests on the unmodified tree
(must be GREEN) -> apply the patch -> purge bytecode -> run the tests (must be
RED) -> restore the original file bytes (try/finally) and verify the restore.

Why the purge: CPython validates a cached .pyc by source mtime (whole seconds)
and size. A mutation that keeps the file size and lands in the same second
(e.g. ``MIN_KEY_BYTES = 32`` -> ``16``) would silently run the OLD bytecode and
the mutation would wrongly "survive". Every run here therefore uses
``python -B``, ``PYTHONDONTWRITEBYTECODE=1`` and deletes every ``__pycache__``
directory and ``*.pyc`` file under the repo first. ``--self-test`` proves that.

Usage:
    python scripts/mutation_check.py --list
    python scripts/mutation_check.py                 # all cases
    python scripts/mutation_check.py --case 53-fullmatch --case sqlite-identity
    python scripts/mutation_check.py --self-test
Exit status: 0 if every mutation went red (and every baseline was green), else 1.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

ROOT = Path(__file__).resolve().parents[1]
SKIP_DIRS = {".git", ".venv", "venv", "node_modules"}


@dataclass(frozen=True)
class Case:
    id: str
    title: str
    file: str
    patches: Tuple[Tuple[str, str], ...]
    tests: Tuple[str, ...]


def purge_bytecode(root: Path) -> int:
    """Delete every __pycache__ dir and stray .pyc/.pyo under ``root``."""
    n = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for d in list(dirnames):
            if d == "__pycache__":
                shutil.rmtree(os.path.join(dirpath, d), ignore_errors=True)
                dirnames.remove(d)
                n += 1
        for f in filenames:
            if f.endswith((".pyc", ".pyo")):
                try:
                    os.remove(os.path.join(dirpath, f))
                    n += 1
                except OSError:
                    pass
    return n


def clean_env(root: Path, extra_pythonpath: Sequence[str] = ("src",)) -> Dict[str, str]:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env.pop("PYTHONPYCACHEPREFIX", None)
    pp = [str(root / p) for p in extra_pythonpath]
    if env.get("PYTHONPATH"):
        pp.append(env["PYTHONPATH"])
    env["PYTHONPATH"] = os.pathsep.join(pp)
    return env


def run_tests(root: Path, tests: Sequence[str], python: str = sys.executable,
              pythonpath: Sequence[str] = ("src",), timeout: float = 600) -> Tuple[int, str]:
    purge_bytecode(root)
    cmd = [python, "-B", "-m", "pytest", "-q", "-p", "no:cacheprovider", *tests]
    r = subprocess.run(cmd, cwd=str(root), capture_output=True, text=True,
                       env=clean_env(root, pythonpath), timeout=timeout)
    return r.returncode, (r.stdout or "") + (r.stderr or "")


def summarize(output: str, limit: int = 8) -> str:
    keep = [ln for ln in output.splitlines()
            if ln.startswith(("E  ", "FAILED", "SUBFAILED", "ERROR")) or " passed" in ln or " failed" in ln]
    return "\n".join(ln[:300] for ln in keep[:limit])


def apply(text: str, patches: Sequence[Tuple[str, str]], case_id: str) -> str:
    for old, new in patches:
        count = text.count(old)
        if count != 1:
            raise SystemExit(f"[{case_id}] patch anchor found {count} times (expected 1): {old[:60]!r}")
        text = text.replace(old, new)
    return text


def check_case(case: Case, root: Path = ROOT, pythonpath: Sequence[str] = ("src",),
               baseline: bool = True) -> Tuple[bool, str]:
    path = root / case.file
    original = path.read_bytes()
    digest = hashlib.sha256(original).hexdigest()
    report = [f"### {case.id}: {case.title}"]
    if baseline:
        rc, out = run_tests(root, case.tests, pythonpath=pythonpath)
        if rc != 0:
            report.append("BASELINE NOT GREEN (fix the tree first)\n" + summarize(out))
            return False, "\n".join(report)
    mutated = apply(original.decode("utf-8"), case.patches, case.id)
    try:
        path.write_text(mutated, encoding="utf-8")
        rc, out = run_tests(root, case.tests, pythonpath=pythonpath)
    finally:
        path.write_bytes(original)
        purge_bytecode(root)
    if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
        raise SystemExit(f"[{case.id}] restore failed for {case.file}")
    ok = rc != 0
    report.append(("RED (mutation caught)" if ok else "GREEN (MUTATION SURVIVED)") + f" rc={rc}")
    report.append(summarize(out))
    return ok, "\n".join(report)


# --------------------------------------------------------------------------- #
# Self-test: same-size, same-second mutation must still be detected
# --------------------------------------------------------------------------- #
def self_test(verbose: bool = True) -> bool:
    tmp = Path(tempfile.mkdtemp(prefix="mutation_selftest_"))
    try:
        (tmp / "pkg").mkdir()
        (tmp / "pkg" / "__init__.py").write_text("")
        mod = tmp / "pkg" / "consts.py"
        mod.write_text("MIN_KEY_BYTES = 32\n")
        (tmp / "test_consts.py").write_text(
            "from pkg.consts import MIN_KEY_BYTES\n\n"
            "def test_pinned():\n    assert MIN_KEY_BYTES >= 32\n"
        )
        env = dict(os.environ, PYTHONPATH=str(tmp))
        env.pop("PYTHONDONTWRITEBYTECODE", None)
        # 1. Populate a cached .pyc the normal way (bytecode writing ON).
        subprocess.run([sys.executable, "-c", "import pkg.consts"], cwd=str(tmp), env=env, check=True)
        assert list((tmp / "pkg" / "__pycache__").glob("consts*.pyc")), "no .pyc written"
        st = os.stat(mod)
        # 2. Same-size mutation, mtime forced back to the original second.
        mod.write_text("MIN_KEY_BYTES = 16\n")
        assert os.stat(mod).st_size == st.st_size
        os.utime(mod, ns=(st.st_atime_ns, st.st_mtime_ns))
        # 3. Naive run (bytecode on, cache kept) uses the stale .pyc -> wrongly green.
        naive = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "test_consts.py"],
                               cwd=str(tmp), env=env, capture_output=True, text=True)
        # 4. This harness (purge + -B + PYTHONDONTWRITEBYTECODE) must see the mutation.
        rc, out = run_tests(tmp, ["test_consts.py"], pythonpath=(".",))
        naive_green = naive.returncode == 0
        harness_red = rc != 0
        if verbose:
            print(f"self-test: naive run (stale .pyc) rc={naive.returncode} "
                  f"({'GREEN: stale bytecode hid the mutation' if naive_green else 'red'})")
            print(f"self-test: harness run rc={rc} ({'RED: mutation detected' if harness_red else 'GREEN: FAILED'})")
            print(summarize(out, 4))
        return harness_red
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def load_cases() -> List[Case]:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from mutation_cases import CASES  # noqa: E402
    from mutation_cases_anchor_state import CASES as ANCHOR_STATE_CASES  # noqa: E402
    from mutation_cases_meta_layers import CASES as META_LAYER_CASES  # noqa: E402

    return [Case(**c) for c in [*CASES, *ANCHOR_STATE_CASES, *META_LAYER_CASES]]


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--case", action="append", default=[], help="case id (repeatable); default: all")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--no-baseline", action="store_true", help="skip the green baseline run")
    ap.add_argument("--out", help="also write the report to this file")
    args = ap.parse_args(argv)

    if args.self_test:
        return 0 if self_test() else 1
    cases = load_cases()
    if args.list:
        for c in cases:
            print(f"{c.id:28s} {c.title}")
        return 0
    if args.case:
        unknown = set(args.case) - {c.id for c in cases}
        if unknown:
            print(f"unknown case ids: {sorted(unknown)}", file=sys.stderr)
            return 2
        cases = [c for c in cases if c.id in args.case]
    started = time.time()
    results, lines = [], [f"mutation_check @ {ROOT.name} ({len(cases)} cases)\n"]
    for c in cases:
        ok, rep = check_case(c, baseline=not args.no_baseline)
        results.append(ok)
        lines.append(rep + "\n")
        print(rep + "\n", flush=True)
    survived = [c.id for c, ok in zip(cases, results) if not ok]
    lines.append(f"SUMMARY: {sum(results)}/{len(results)} mutations caught"
                 + (f"; NOT caught: {survived}" if survived else "") + f" ({time.time() - started:.0f}s)")
    print(lines[-1])
    if args.out:
        Path(args.out).write_text("\n".join(lines), encoding="utf-8")
    return 0 if not survived else 1


if __name__ == "__main__":
    sys.exit(main())

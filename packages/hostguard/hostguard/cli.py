"""Command line: baseline / check / persistence / triage.

The HMAC key is read from the HOSTGUARD_KEY environment variable, never
from a command-line argument (which would leak into shell history and ps).
Exit codes: 0 clean, 1 findings, 2 error / tampered baseline.
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from .integrity import BaselineTamperError, compare, load_baseline, save_baseline, snapshot
from .persistence import autostart_locations
from .triage import triage_file


def _key() -> bytes:
    k = os.environ.get("HOSTGUARD_KEY", "")
    if len(k) < 16:
        sys.exit("hostguard: set HOSTGUARD_KEY (at least 16 characters) to sign/verify baselines")
    return k.encode()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="hostguard")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("baseline", help="record a signed baseline")
    b.add_argument("baseline_file")
    b.add_argument("paths", nargs="*")
    b.add_argument("--persistence", action="store_true", help="include autostart locations")
    c = sub.add_parser("check", help="compare against a signed baseline")
    c.add_argument("baseline_file")
    c.add_argument("paths", nargs="*")
    c.add_argument("--persistence", action="store_true")
    t = sub.add_parser("triage", help="static red-flag scan of files or folders")
    t.add_argument("paths", nargs="+")
    t.add_argument("--min-score", type=int, default=3)
    a = ap.parse_args(argv)

    if a.cmd in ("baseline", "check"):
        roots = [Path(p) for p in a.paths] + (autostart_locations() if a.persistence else [])
        if not roots:
            print("hostguard: nothing to monitor (give paths or --persistence)", file=sys.stderr)
            return 2
        current, unreadable = snapshot(roots)
        if a.cmd == "baseline":
            save_baseline(current, Path(a.baseline_file), _key())
            print(f"baseline: {len(current)} files signed, {len(unreadable)} unreadable")
            return 0
        try:
            base = load_baseline(Path(a.baseline_file), _key())
        except BaselineTamperError as e:
            print(f"TAMPER: {e}", file=sys.stderr)
            return 2
        rep = compare(base, current, unreadable)
        for label in ("added", "removed", "modified", "mode_changed", "unreadable"):
            for p in getattr(rep, label):
                print(f"{label.upper():13} {p}")
        print("clean" if rep.clean else "FINDINGS")
        return 0 if rep.clean else 1

    found = 0
    for root in map(Path, a.paths):
        files = [root] if root.is_file() else [p for p in root.rglob("*") if p.is_file() and not p.is_symlink()]
        for f in files:
            r = triage_file(f)
            if r.score >= a.min_score:
                found += 1
                print(f"[{r.score:2}] {f}")
                for reason in r.reasons:
                    print(f"      {reason}")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""What-if replay: how would a proposed rule change have decided past actions?

    python scripts/what_if_replay.py --db audit.db --set risk_block_threshold=0.7
    python scripts/what_if_replay.py --db audit.db --rule governance-rule-table/v3 --json

Read-only. Runs only on a chain that verifies. Exit 0 when the report ran,
1 when the chain did not verify, 2 on usage errors (missing DB or key,
unknown threshold, bad value).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# Repo root first: hais/certified_governance_unified.py is a re-export shim
# that does not expose the private names what_if needs.
for p in (ROOT / "hais", ROOT / "src", ROOT):
    s = str(p)
    if s not in sys.path:
        sys.path.insert(0, s)

from certified_governance_unified import AuditStorage, CryptoEngine  # noqa: E402

from governed_stack.what_if import render_markdown, what_if  # noqa: E402


def _parse_set(items: list[str]) -> dict:
    out = {}
    for item in items:
        k, sep, v = item.partition("=")
        if not sep:
            raise ValueError(f"--set expects key=value, got {item!r}")
        try:
            out[k.strip()] = float(v)
        except ValueError:
            raise ValueError(f"--set {k}: {v!r} is not a number") from None
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Replay the audit log under a proposed rule change.")
    ap.add_argument("--db", type=Path, required=True, help="Path to audit.db")
    ap.add_argument("--key", type=Path, default=None, help="Signing key PEM (default: sibling signing_key.pem)")
    ap.add_argument("--set", action="append", default=[], metavar="KEY=VALUE",
                    help="Proposed threshold (repeatable)")
    ap.add_argument("--rule", default=None, help="Replay every row under this rule-table version")
    ap.add_argument("--since", type=float, default=None, help="Only rows at or after this Unix time")
    ap.add_argument("--until", type=float, default=None, help="Only rows at or before this Unix time")
    ap.add_argument("--max-listed", type=int, default=200, help="Cap on changed rows listed")
    ap.add_argument("--json", action="store_true", help="Print JSON instead of Markdown")
    args = ap.parse_args(argv)

    if not args.db.is_file():
        print(f"FAIL: audit db not found: {args.db}", file=sys.stderr)
        return 2
    key = args.key or args.db.with_name("signing_key.pem")
    if not key.is_file():
        print(f"FAIL: signing key not found: {key}", file=sys.stderr)
        return 2
    try:
        overrides = _parse_set(args.set)
        storage = AuditStorage(str(args.db), CryptoEngine(private_key_path=str(key)))
        report = what_if(storage, thresholds=overrides, rule_id=args.rule,
                         since=args.since, until=args.until, max_listed=args.max_listed)
    except ValueError as e:
        print(f"FAIL: {e}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True) if args.json else render_markdown(report))
    return 0 if report.get("valid") else 1


if __name__ == "__main__":
    sys.exit(main())

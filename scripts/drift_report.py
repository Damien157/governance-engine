#!/usr/bin/env python3
"""Drift report: flag agents whose behaviour has shifted upward (CUSUM).

    python scripts/drift_report.py --db audit.db
    python scripts/drift_report.py --db audit.db --metric escalation --baseline 100 --json

Read-only. Runs only on a chain that verifies. Exit 0 no drift, 3 drift
found, 1 the chain did not verify, 2 usage errors.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# Repo root first: hais/certified_governance_unified.py is a re-export shim.
for p in (ROOT / "hais", ROOT / "src", ROOT):
    s = str(p)
    if s not in sys.path:
        sys.path.insert(0, s)

from certified_governance_unified import AuditStorage, CryptoEngine  # noqa: E402

from governed_stack.drift import detect_drift, render_markdown  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Per-agent drift detection over the audit log.")
    ap.add_argument("--db", type=Path, required=True)
    ap.add_argument("--key", type=Path, default=None, help="Signing key PEM (default: sibling signing_key.pem)")
    ap.add_argument("--metric", default="risk", help="risk or escalation")
    ap.add_argument("--baseline", type=int, default=50)
    ap.add_argument("--k-sd", type=float, default=0.5)
    ap.add_argument("--h-sd", type=float, default=5.0)
    ap.add_argument("--since", type=float, default=None)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    if not a.db.is_file():
        print(f"FAIL: audit db not found: {a.db}", file=sys.stderr)
        return 2
    key = a.key or a.db.with_name("signing_key.pem")
    if not key.is_file():
        print(f"FAIL: signing key not found: {key}", file=sys.stderr)
        return 2
    try:
        storage = AuditStorage(str(a.db), CryptoEngine(private_key_path=str(key)))
        r = detect_drift(storage, metric=a.metric, baseline=a.baseline, k_sd=a.k_sd, h_sd=a.h_sd,
                         since=a.since)
    except ValueError as e:
        print(f"FAIL: {e}", file=sys.stderr)
        return 2
    print(json.dumps(r, indent=2, sort_keys=True) if a.json else render_markdown(r))
    if not r.get("valid"):
        return 1
    return 3 if r["alarms"] else 0


if __name__ == "__main__":
    sys.exit(main())

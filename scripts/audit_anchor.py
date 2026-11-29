#!/usr/bin/env python3
"""Publish / verify off-box anchors for a signed audit chain.

    audit_anchor.py verify  --db audit.db --sink-file anchors.jsonl \\
        --anchor-pubkey anchor_pub.pem --audit-pubkey audit_pub.pem
    audit_anchor.py publish --db audit.db --sink-file anchors.jsonl \\
        --anchor-key anchor_key.pem --audit-pubkey audit_pub.pem

Exit codes: 0 OK, 1 FAIL (tamper / truncation / rollback / fork / missing or
stale anchors / anchor store unreachable / any verifier error), 2 usage.
Fail closed: nothing but a fully clean verify returns 0.

``--sink-file`` (LocalAppendOnlyFileSink) is for tests/demos: a local file is
not WORM. ``--sink-https-list`` reads an HTTPS anchor store (UNTESTED-LIVE).
``--anchor-key`` signs with a local PEM (tests/demos only; in production the
anchor key must be off the agent's host; see docs/AUDIT_ANCHORING.md).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for p in (ROOT / "src", ROOT, ROOT / "hais"):
    s = str(p)
    if s not in sys.path:
        sys.path.insert(0, s)

from governed_stack.audit_anchor import (  # noqa: E402
    AnchorPublisher,
    AnchorSink,
    HttpsPostSink,
    LocalAppendOnlyFileSink,
    verify_with_sink,
)
from governed_stack.key_providers import LocalPEMKeyProvider  # noqa: E402
from governed_stack.remote_signer import PublicKeyOnlyProvider  # noqa: E402


def _sink(args: argparse.Namespace) -> AnchorSink:
    if args.sink_file:
        return LocalAppendOnlyFileSink(str(args.sink_file))
    return HttpsPostSink(args.sink_https_publish or args.sink_https_list,
                         list_url=args.sink_https_list)


def _pub(path: Path) -> PublicKeyOnlyProvider:
    return PublicKeyOnlyProvider(path.read_bytes())


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("verify", "publish"):
        sp = sub.add_parser(name)
        sp.add_argument("--db", type=Path, required=True)
        g = sp.add_mutually_exclusive_group(required=True)
        g.add_argument("--sink-file", type=Path)
        g.add_argument("--sink-https-list")
        sp.add_argument("--sink-https-publish")
        sp.add_argument("--audit-pubkey", type=Path, required=True)
        sp.add_argument("--chain-id")
        sp.add_argument("--json", action="store_true")
        if name == "verify":
            sp.add_argument("--anchor-pubkey", type=Path, required=True)
            sp.add_argument("--max-unanchored-rows", type=int, default=0)
            sp.add_argument("--max-anchor-age-s", type=float, default=None)
            sp.add_argument("--min-anchors", type=int, default=1)
        else:
            sp.add_argument("--anchor-key", type=Path, required=True,
                            help="local anchor PEM (tests/demos only)")
            sp.add_argument("--heartbeat", action="store_true")
    try:
        args = ap.parse_args(argv)
    except SystemExit as e:
        return 2 if e.code else 0

    try:
        sink = _sink(args)
        audit_v = _pub(args.audit_pubkey)
        if args.cmd == "verify":
            res = verify_with_sink(
                str(args.db), sink,
                anchor_verifier=_pub(args.anchor_pubkey),
                audit_verifier=audit_v,
                chain_id=args.chain_id,
                max_unanchored_rows=args.max_unanchored_rows,
                max_anchor_age_s=args.max_anchor_age_s,
                min_anchors=args.min_anchors,
            )
        else:
            signer = LocalPEMKeyProvider(str(args.anchor_key), require_persisted_key=True)
            rec = AnchorPublisher(str(args.db), sink, signer, audit_v,
                                  chain_id=args.chain_id).publish(heartbeat=args.heartbeat)
            res = {"valid": True, "published": rec is not None, "record": rec, "reasons": []}
    except Exception as e:
        res = {"valid": False, "reasons": [f"error:{type(e).__name__}:{e}"]}

    if args.json:
        print(json.dumps(res, indent=2, sort_keys=True, default=str))
    else:
        status = "OK" if res["valid"] else "FAIL"
        print(f"{args.cmd}: {status} " + " ".join(res.get("reasons", [])))
    return 0 if res["valid"] else 1


if __name__ == "__main__":
    sys.exit(main())

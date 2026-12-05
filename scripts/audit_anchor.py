#!/usr/bin/env python3
"""Publish / verify off-box anchors for the signed audit chain.

    # publish (anchor key from GOVERNANCE_ANCHOR_SIGNING_KEY / _FILE; witness host only)
    audit_anchor.py publish --db audit.db --rekor-receipts receipts/ --audit-pubkey audit_pub.pem
    # verify: saved receipts + pinned Rekor key + a FRESH Rekor query for the
    # newest entry signed by the anchor key (the rollback reference)
    audit_anchor.py verify --db audit.db --rekor-receipts receipts/ \\
        --anchor-pubkey anchor_pub.pem --audit-pubkey audit_pub.pem --rekor-fetch-reference
    # offline: no query; rollback detection is reported as not performed
    # (a --rekor-reference file is still checked but is never fresh)
    audit_anchor.py verify ... --offline [--rekor-reference latest.json]
    # git branch sink (weakest sink; needs a protected branch in another account)
    audit_anchor.py publish --db audit.db --sink-git git@host:org/anchors.git \\
        --git-ref refs/heads/audit-anchor/prod --audit-pubkey audit_pub.pem
    # verifier host only: remember the newest fully verified state and refuse to go
    # backwards (first run: add --init-state). Defence in depth, NOT the rollback
    # reference; useless if the agent can write the file.
    audit_anchor.py verify ... --state-file /var/lib/audit-anchor/state.json [--init-state]

Exit codes: 0 OK, 1 FAIL (any verifier reason, unreachable store or Rekor,
any error), 2 usage. Unreachable remotes always fail closed, never "OK". ``--sink-file`` is a local JSONL sink for tests/demos (not
WORM). See docs/AUDIT_ANCHORING.md.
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

from governed_stack.anchor_key import AnchorPublicKey, AnchorSigningKey  # noqa: E402
from governed_stack.anchor_state import AnchorStateStore  # noqa: E402
from governed_stack.audit_anchor import (  # noqa: E402
    AnchorPublisher,
    AnchorSink,
    GitRefAnchorSink,
    LocalAppendOnlyFileSink,
    RekorAnchorSink,
    RekorCheck,
    verify_with_sink,
)
from governed_stack.rekor_anchor import (  # noqa: E402
    REKOR_PUBLIC_URL,
    RekorClient,
    load_pinned_rekor_key,
)
from governed_stack.remote_signer import PublicKeyOnlyProvider  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("verify", "publish"):
        sp = sub.add_parser(name)
        sp.add_argument("--db", type=Path, required=True)
        g = sp.add_mutually_exclusive_group(required=True)
        g.add_argument("--sink-file", type=Path)
        g.add_argument("--rekor-receipts", type=Path)
        g.add_argument("--sink-git", metavar="REMOTE",
                       help="git remote URL/path holding the anchor branch (--git-ref)")
        sp.add_argument("--git-ref", help="branch ref for --sink-git, e.g. refs/heads/audit-anchor/prod")
        sp.add_argument("--git-read-remote", default=None,
                        help="read-only remote for verify (default: --sink-git)")
        sp.add_argument("--git-timeout", type=float, default=20.0)
        sp.add_argument("--rekor-url", default=REKOR_PUBLIC_URL)
        sp.add_argument("--rekor-pubkey", type=Path, default=None)
        sp.add_argument("--audit-pubkey", type=Path, required=True)
        sp.add_argument("--chain-id")
        sp.add_argument("--json", action="store_true")
        if name == "verify":
            sp.add_argument("--anchor-pubkey", type=Path, required=True)
            sp.add_argument("--max-unanchored-rows", type=int, default=0)
            sp.add_argument("--max-anchor-age-s", type=float, default=None)
            sp.add_argument("--min-anchors", type=int, default=1)
            r = sp.add_mutually_exclusive_group()
            r.add_argument("--rekor-reference", type=Path)
            r.add_argument("--rekor-fetch-reference", action="store_true")
            sp.add_argument("--state-file", type=Path, default=None,
                            help="verifier-side monotonic state (verifier host only)")
            sp.add_argument("--init-state", action="store_true",
                            help="allow creating --state-file on the first run; without it a "
                                 "missing file is a FAIL")
            sp.add_argument("--offline", action="store_true",
                            help="no Rekor query: rollback detection is NOT performed "
                                 "(reported in rollback_check / warnings)")
        else:
            sp.add_argument("--heartbeat", action="store_true")
    try:
        args = ap.parse_args(argv)
    except SystemExit as e:
        return 2 if e.code else 0
    if args.sink_git and not args.git_ref:
        print("error: --sink-git needs --git-ref", file=sys.stderr)
        return 2
    if args.cmd == "verify" and args.init_state and not args.state_file:
        print("error: --init-state needs --state-file", file=sys.stderr)
        return 2

    try:
        audit_v = PublicKeyOnlyProvider(args.audit_pubkey.read_bytes())
        rekor_pem = (args.rekor_pubkey.read_bytes() if args.rekor_pubkey
                     else load_pinned_rekor_key())
        if args.cmd == "verify":
            anchor_v = AnchorPublicKey(args.anchor_pubkey.read_bytes())
        else:
            anchor_v = AnchorSigningKey.from_env()
        sink: AnchorSink
        rekor = None
        if args.sink_file:
            sink = LocalAppendOnlyFileSink(str(args.sink_file))
        elif args.sink_git:
            sink = GitRefAnchorSink(
                args.sink_git, args.git_ref,
                read_remote=args.git_read_remote if args.cmd == "verify" else None,
                timeout=args.git_timeout,
            )
        else:
            sink = RekorAnchorSink(RekorClient(args.rekor_url), str(args.rekor_receipts),
                                   anchor_v, rekor_pem)
        if args.cmd == "verify":
            if args.rekor_receipts:
                ref = None
                source = None
                if args.rekor_reference:
                    ref = json.loads(args.rekor_reference.read_text())
                elif args.rekor_fetch_reference:
                    source = RekorClient(args.rekor_url)
                rekor = RekorCheck(rekor_public_pem=rekor_pem, reference_source=source,
                                   reference_receipt=ref, offline=args.offline)
            res = verify_with_sink(
                str(args.db), sink,
                anchor_verifier=anchor_v, audit_verifier=audit_v, chain_id=args.chain_id,
                max_unanchored_rows=args.max_unanchored_rows,
                max_anchor_age_s=args.max_anchor_age_s, min_anchors=args.min_anchors,
                rekor=rekor,
                state=(AnchorStateStore(str(args.state_file), allow_create=args.init_state)
                       if args.state_file else None),
            )
        else:
            rec = AnchorPublisher(str(args.db), sink, anchor_v, audit_v,
                                  chain_id=args.chain_id).publish(heartbeat=args.heartbeat)
            res = {"valid": True, "published": rec is not None, "record": rec, "reasons": []}
    except Exception as e:
        res = {"valid": False, "reasons": [f"error:{type(e).__name__}:{e}"]}

    if args.json:
        print(json.dumps(res, indent=2, sort_keys=True, default=str))
    else:
        print(f"{args.cmd}: {'OK' if res['valid'] else 'FAIL'} " + " ".join(res.get("reasons", []))
              + "".join(f" WARNING:{w}" for w in res.get("warnings", [])))
    return 0 if res["valid"] else 1


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""MANUAL live smoke test against a Rekor instance (default: public Sigstore).

NOT run in CI. Writes ONE public, permanent entry to the transparency log:
a hashedrekord over the chain-head hash of a throwaway one-row audit DB,
signed by a throwaway ECDSA P-256 anchor key generated for this run. Nothing
else (no row content, metadata, identifiers) is submitted.

    python scripts/rekor_anchor_smoke.py --out /tmp/rekor-smoke [--url https://rekor.sigstore.dev]

Saves: response.json (raw), receipt.json, anchor_pub.pem, head.txt,
latest.json (fetched by public key). Exit 0 only if the receipt verifies
offline against the pinned Rekor key AND the by-key lookup returns it.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for p in (ROOT / "src", ROOT, ROOT / "hais"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import certified_governance_unified as cg  # noqa: E402

from governed_stack.anchor_key import AnchorSigningKey  # noqa: E402
from governed_stack.rekor_anchor import (  # noqa: E402
    REKOR_PUBLIC_URL,
    RekorClient,
    build_hashedrekord,
    load_pinned_rekor_key,
    receipt_from_response,
    verify_receipt,
)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--url", default=REKOR_PUBLIC_URL)
    args = ap.parse_args(argv)
    args.out.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory() as d:
        st = cg.AuditStorage(os.path.join(d, "audit.db"), cg.CryptoEngine(private_key_path=None))
        st.log_decision({"action": "smoke"}, "ALLOW", "ok", 1.0, 0.0, 0.0, [])
        head = st.verify_chain() and st._last_hash
        st.close()
    key = AnchorSigningKey.generate()
    entry = build_hashedrekord(head, key)
    (args.out / "head.txt").write_text(head + "\n")
    (args.out / "anchor_pub.pem").write_bytes(key.public_pem)
    (args.out / "submitted_entry.json").write_text(json.dumps(entry, indent=2))

    client = RekorClient(args.url)
    raw = client._call("POST", "/api/v1/log/entries", entry)
    (args.out / "response.json").write_text(json.dumps(raw, indent=2))
    receipt = receipt_from_response(raw)
    (args.out / "receipt.json").write_text(json.dumps(receipt, indent=2))
    reasons, digest = verify_receipt(
        receipt, anchor_key=key, rekor_public_pem=load_pinned_rekor_key(), expected_digest=head
    )
    print(f"uuid={receipt['uuid']} logIndex={receipt['logIndex']} "
          f"integratedTime={receipt['integratedTime']} treeSize={receipt['inclusionProof']['treeSize']}")
    print("offline verify:", "OK" if not reasons else reasons)

    latest = client.latest_receipt_for_key(key.public_pem)
    (args.out / "latest.json").write_text(json.dumps(latest, indent=2))
    lookup_ok = latest is not None and latest["uuid"] == receipt["uuid"]
    if latest is not None:
        lr, _ = verify_receipt(latest, anchor_key=key, rekor_public_pem=load_pinned_rekor_key(),
                               expected_digest=head)
        print("by-key lookup:", "OK" if lookup_ok and not lr else (lookup_ok, lr))
    else:
        print("by-key lookup: no entries returned (index may lag)")
    return 0 if not reasons and lookup_ok else 1


if __name__ == "__main__":
    sys.exit(main())

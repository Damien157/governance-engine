"""haven-uev command line.

    haven-uev keygen --out-private verifier.pem --out-public verifier.pub.pem
    haven-uev verify --db audit.db --audit-key audit.pub.pem \\
        [--anchor-key anchor.pub.pem] [--anchors anchors.json] [--chain-id ID] \\
        [--rekor-key rekor.pub.pem [--require-rekor]] \\
        [--mode exact|prefix --max-unanchored-rows N --max-unanchored-age S] \\
        [--policy policy.json] [--require all|implemented|UEV-01,...] [--workdir DIR] \
        --report-key verifier.pem --out report.json
    haven-uev check-report report.json --verifier-key verifier.pub.pem
    haven-uev summary report.json (--verifier-key verifier.pub.pem | --allow-unverified)

Exit codes, from the REQUIRED checks (default: all twelve): 0 PASS, 1 FAIL,
2 INDETERMINATE or error. The report's overall result always covers all twelve.

`summary` exits 0 only when the report's signature was checked and valid. Without
--verifier-key a report that says PASS exits 3 (SIGNATURE_NOT_CHECKED), because an
unsigned or forged file can say PASS. A FAIL or INDETERMINATE report keeps its
1 / 2 (already non-zero). --allow-unverified restores the status-only exit code
and still prints a "signature NOT CHECKED" warning to stderr.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List, Optional

from .evidence import EvidenceError, load
from .report import (
    assess,
    exit_code,
    generate_keypair,
    load_report_public_key,
    load_signing_key,
    parse_required,
    sign_report,
    summary,
    verify_report,
)
from .trust import (
    AnchorKey,
    AuditKey,
    PolicyRegistry,
    RekorKey,
    TrustInputError,
    TrustInputs,
    load_pems,
)


def _write_new(path: str, data: bytes, mode: int) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)


def _anchors(path: Optional[str]) -> list:
    if not path:
        return []
    with open(path, "r", encoding="utf-8") as fh:
        doc = json.load(fh)
    return doc if isinstance(doc, list) else [doc]


# `summary` on a PASS report whose signature was not checked (no --verifier-key).
EXIT_SIGNATURE_NOT_CHECKED = 3


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="haven-uev")
    sub = ap.add_subparsers(dest="cmd", required=True)

    kg = sub.add_parser("keygen", help="create a verifier report-signing key (Ed25519)")
    kg.add_argument("--out-private", required=True)
    kg.add_argument("--out-public", required=True)

    v = sub.add_parser("verify", help="verify audit evidence and write a signed report")
    v.add_argument("--db", required=True)
    v.add_argument("--audit-key", action="append", default=[], help="trusted audit public key (PEM)")
    v.add_argument("--anchor-key", action="append", default=[], help="trusted anchor public key (PEM)")
    v.add_argument("--anchors", help="trusted checkpoint(s): one anchor record or a JSON list")
    v.add_argument("--chain-id")
    v.add_argument("--rekor-key", action="append", default=[],
                   help="Rekor log public key (PEM), to verify anchors' Rekor receipts offline")
    v.add_argument("--require-rekor", action="store_true",
                   help="an anchor without a verified Rekor receipt is not a PASS")
    v.add_argument("--mode", choices=("exact", "prefix"), default="exact")
    v.add_argument("--max-unanchored-rows", type=int, default=0)
    v.add_argument("--max-unanchored-age", type=float)
    v.add_argument("--policy", help="trusted policy registry (JSON)")
    v.add_argument("--require", default="all",
                   help="checks that set the exit code: all (default), implemented, or ids "
                        "like UEV-01,UEV-02. Recorded in the signed report.")
    v.add_argument("--workdir", help="where to put the private snapshot (needs ~2x the DB size)")
    v.add_argument("--report-key", required=True, help="verifier Ed25519 private key (PEM)")
    v.add_argument("--out", required=True)

    c = sub.add_parser("check-report", help="check a report's signature")
    c.add_argument("report")
    c.add_argument("--verifier-key", required=True)

    sm = sub.add_parser("summary", help="print a readable summary of a report")
    sm.add_argument("report")
    sm.add_argument("--verifier-key", help="check the report's signature (needed for exit 0)")
    sm.add_argument("--allow-unverified", action="store_true",
                    help="without --verifier-key, exit by the report's status alone (the "
                         "signature is NOT checked; a warning is printed)")

    a = ap.parse_args(argv)
    try:
        if a.cmd == "keygen":
            kp = generate_keypair()
            _write_new(a.out_private, kp["private"], 0o600)
            _write_new(a.out_public, kp["public"], 0o644)
            return 0
        if a.cmd == "check-report":
            with open(a.report, "r", encoding="utf-8") as fh:
                rep = json.load(fh)
            with open(a.verifier_key, "rb") as fh:
                pub = load_report_public_key(fh.read())
            if not verify_report(rep, pub):
                print("report signature INVALID", file=sys.stderr)
                return 2
            print(f"report signature valid; overall {rep.get('overall')}; "
                  f"required {_required_status(rep)}")
            return exit_code(_required_status(rep))
        if a.cmd == "summary":
            with open(a.report, "r", encoding="utf-8") as fh:
                rep = json.load(fh)
            sig = "not checked"
            if a.verifier_key:
                with open(a.verifier_key, "rb") as fh:
                    sig = "valid" if verify_report(rep, load_report_public_key(fh.read())) else "INVALID"
            print(summary(rep, signature=sig))
            if sig == "INVALID":
                return 2
            code = exit_code(_required_status(rep))
            if sig == "not checked":
                print("haven-uev: WARNING: report signature NOT CHECKED (no --verifier-key); "
                      "the report may be forged", file=sys.stderr)
                if code == 0 and not a.allow_unverified:
                    print("haven-uev: refusing exit 0 for an unverified PASS (exit "
                          f"{EXIT_SIGNATURE_NOT_CHECKED}); pass --verifier-key, or "
                          "--allow-unverified to accept it", file=sys.stderr)
                    return EXIT_SIGNATURE_NOT_CHECKED
            return code
        # verify
        policy = None
        if a.policy:
            with open(a.policy, "r", encoding="utf-8") as fh:
                policy = PolicyRegistry.from_json(json.load(fh))
        trust = TrustInputs(
            audit_keys=[AuditKey.from_pem(p) for p in load_pems(a.audit_key)],
            anchor_keys=[AnchorKey.from_pem(p) for p in load_pems(a.anchor_key)],
            anchors=_anchors(a.anchors), policy=policy, expected_chain_id=a.chain_id,
            anchor_mode=a.mode, max_unanchored_rows=a.max_unanchored_rows,
            max_unanchored_age_s=a.max_unanchored_age,
            rekor_keys=[RekorKey.from_pem(p) for p in load_pems(a.rekor_key)],
            require_rekor=a.require_rekor,
        )
        with open(a.report_key, "rb") as fh:
            key = load_signing_key(fh.read())
        required = parse_required(a.require)
        with load(a.db, workdir=a.workdir) as ev:
            rep = sign_report(assess(ev, trust, required=required), key)
        _write_new(a.out, json.dumps(rep, indent=2, sort_keys=True).encode(), 0o644)
        for chk in rep["checks"]:
            extra = ",".join(chk["codes"]) or "; ".join(chk["missing_evidence"])
            print(f"{chk['id']} {chk['status']:<13} {extra}")
        print(f"overall: {rep['overall']} (implemented checks: {rep['implemented_scope']['status']}; "
              f"required: {rep['required']['status']})")
        return exit_code(rep["required"]["status"])
    except (EvidenceError, TrustInputError, TypeError, ValueError, OSError) as exc:
        print(f"haven-uev: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


def _required_status(rep: dict) -> Optional[str]:
    req = rep.get("required")
    return req.get("status") if isinstance(req, dict) else rep.get("overall")


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())

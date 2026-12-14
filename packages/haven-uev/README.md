# haven-uev 0.4: Unified Evidence Verifier

A read-only verifier for Haven governance evidence. It answers one question from the evidence and
separately supplied trust inputs, without trusting the engine's word: do the records support the
decisions that were made?

**Status:** separately implemented within Haven AI Systems; **not independently reviewed**. Don't
call it independent until an external engineer has evaluated it.

## The five v0.1 requirements

| Requirement | How |
|---|---|
| Read-only | Opens the DB with SQLite `mode=ro`, copies one consistent snapshot into a private temporary file, checks the copy, deletes it. A test hashes the DB and WAL before and after. (SQLite may touch the `-shm` index of a WAL DB; it never changes the DB or WAL.) |
| Independent trust inputs | Audit keys, anchor keys, checkpoints and the policy registry are arguments. Nothing trusted is read from the evidence. The package does not import the engine, haven-core or governed_stack (enforced by a test). |
| Fail-closed | Every check is PASS, FAIL or INDETERMINATE. Missing evidence or a missing trust input is INDETERMINATE, never PASS. Any FAIL makes the overall result FAIL. |
| Signed reports | Ed25519 key of the verifier's own (the engine uses RSA and ECDSA keys, so they can't be confused). The report names the evidence digest, trust-input digest, key ids and the verifier's build digest. |
| Adversarial tests | Real engine evidence, deliberately damaged; each defect must produce its failure code. Mutation-checked on 28 detection rules (14 engine, 14 Haven): disabling any one of them makes a test fail. |

## Checks

| Check | Implemented | Detects |
|---|---|---|
| UEV-01 audit chain | **yes** | `AUDIT_HASH_MISMATCH`, `AUDIT_SIGNATURE_INVALID`, `AUDIT_SEQUENCE_GAP`, `AUDIT_SCHEMA_INVALID`, `AUDIT_ORDER_INVALID`, `AUDIT_DUPLICATE` |
| UEV-02 external anchor | **yes** | `AUDIT_TRUNCATED`, `ANCHOR_HEAD_MISMATCH`, `ANCHOR_UNTRUSTED`, `ANCHOR_SIGNATURE_INVALID`, `ANCHOR_CHAIN_MISMATCH`, `ANCHOR_LINK_BROKEN`, `ANCHOR_FORK`, `UNANCHORED_ROWS`, `ANCHOR_STALE` (exact and prefix modes); Rekor receipts: `REKOR_RECEIPT_INVALID`, `REKOR_ORDER_REGRESSED` |
| UEV-05 decision replay | **yes** (engine rule table; #71 gate: tighten-only rule and stack link) | `DECISION_LOOSER_THAN_RULE`, `VOUCHER_WITHOUT_APPROVAL`, `DECISION_INVALID`, `DECISION_EVIDENCE_MISSING`, `HAVEN_LINK_INVALID` |
| UEV-06 policy | **partial** | `POLICY_UNKNOWN` (substitution), `POLICY_NOT_EFFECTIVE`; #71: `POLICY_NOT_MANIFESTED` (rule set not the latest manifest in the chain), `HAVEN_MANIFEST_INVALID`, `POLICY_BINDING_MISMATCH` |
| UEV-10 approvals | **yes** (engine vouchers; #71 lifecycle) | `APPROVAL_REUSED`, `APPROVAL_OVERRODE_BLOCK`, `APPROVAL_EXPIRED`, `APPROVAL_INTENT_MISMATCH`, `APPROVAL_UNAUTHORIZED`, `APPROVAL_INVALID`; #71: `EXECUTION_DUPLICATE`, `EXECUTION_UNAUTHORIZED`, `EXECUTION_AFTER_REVOKE`, `EXECUTION_WITHOUT_DECISION` |
| UEV-03, 04, 07, 08, 09, 11, 12 | INDETERMINATE | each names the evidence that doesn't exist yet |

On today's system the overall result is **INDETERMINATE** by design. `implemented_scope.status`
gives the result over the five implemented checks.

## What a PASS does not mean

- **UEV-01 alone can't see deleted newest rows**: a shorter chain is still valid. That is UEV-02's
  job, and it needs a checkpoint obtained independently (e.g. a fresh Rekor query), not from the
  host. The on-box anchor alone gives INDETERMINATE: it is signed with the audit key itself.
- **Someone holding the audit key can rewrite and re-sign history**: UEV-01 passes, and UEV-02
  catches it against an earlier external checkpoint (tested).
- **Rekor receipts are verified offline** (`--rekor-key`, see below), which shows each anchored
  head was recorded in the public log. That can't show no newer entry exists: rollback still needs
  a fresh Rekor query for your newest checkpoint. Consistency between Rekor tree heads isn't checked.
- **Key validity periods aren't recorded**, so a row signed by a later-retired key still passes.
- **#71 gate rows**: the verifier checks the tighten-only rule, the link to the stack row, that each
  decision's rule set is the latest manifest in the chain, manifest hashes and links, and the
  lifecycle order (approval before execution of a REVIEW, one execution, none after revoke or
  under a changed rule set). It does not re-run Haven's own rules (content is stored as a hash)
  or re-judge whether a rotation was really tighten-only.
- **#71 approve rows don't record the approver**, so approver authority for Haven approvals is
  INDETERMINATE until #71 logs the approver's subject and kind.
- **Approver authority** is checked against the role the engine verified from the reviewer's own
  token at resolution time (`resolve_review(reviewer_token=...)`, signed into the row) and the
  roles you trust. Resolutions without a reviewer token give INDETERMINATE. There is no revocation
  mechanism to check.

## Running it in production

**Scale.** Rows are streamed from the private snapshot, so memory doesn't grow with the chain.
Measured on this project's 2-core test machine:

| Chain | Time | Peak memory |
|---|---|---|
| 20,000 genuine engine rows | 2.3 s | 34 MB |
| 500,000 rows (1.07 GB DB) | 66 s | 36 MB |
| 500,000 rows, v0.2 (all rows in memory) | 41 s | 3.7 GB |

Memory does grow with the number of **approvals** and **Haven proposals that reached a lifecycle
step**, because single use can only be checked by remembering them. Ordinary decisions cost
nothing per row (a test holds this flat at 8x the rows). Disk: the snapshot needs about twice the
DB's size; put it on a fast local disk with `--workdir`.

**Monitoring.** `--require` chooses which checks set the exit code:

- `all` (default): all twelve. INDETERMINATE until every check has evidence, so it can't be used
  for alerting yet.
- `implemented`: the five checks v0.3 can run. Use this for alerting today.
- a list, e.g. `UEV-01,UEV-02`.

`--require` can only excuse INDETERMINATE checks. **A FAIL in any check always makes the required
status FAIL**, so detected tampering is never silenced. The required set and its status are in the
signed report, next to the unchanged overall result.

`summary` exits 0 only when the report's signature was checked and valid. Without
`--verifier-key`, a PASS report exits **3** (signature not checked), because an unsigned or
forged file can say PASS; FAIL and INDETERMINATE keep exit 1 and 2. `--allow-unverified` restores
the status-only exit code and still prints a "signature NOT CHECKED" warning on stderr.

Example: hourly, alert on exit code 1 (tampering found) or 2 (missing evidence/error):

```bash
haven-uev verify --db /var/lib/haven/audit.db --require implemented \
  --audit-key /etc/haven-uev/audit.pub.pem \
  --anchor-key /etc/haven-uev/anchor.pub.pem --anchors /var/lib/haven-uev/latest-checkpoint.json \
  --rekor-key /etc/haven-uev/rekor.sigstore.dev.pub --require-rekor \
  --chain-id prod-eu-1 --policy /etc/haven-uev/policy.json \
  --report-key /etc/haven-uev/verifier.pem --workdir /var/tmp \
  --out /var/lib/haven-uev/reports/$(date -u +%Y%m%dT%H%M%SZ).json
```

Fetch `latest-checkpoint.json` from your external anchor (Rekor, the Git anchor repo) in the same
job, not from the audit host. Keep the reports: each is a signed record of what the evidence
showed at that time.

**For people.** `haven-uev summary report.json --verifier-key verifier.pub.pem` prints each
check, every failure code with how many rows and the first one affected, and what evidence is
missing, after checking the report's signature.

## Rekor receipts

Anchors published through the engine's `RekorAnchorSink` carry the receipt Sigstore's Rekor log
returned. With `--rekor-key` (Rekor's public key, pinned from the Sigstore TUF trusted root; this
repo has it at `config/rekor/rekor.sigstore.dev.pub`), each receipt is checked offline:

- the entry is a hashedrekord over exactly the anchor's chain-head hash, with the anchor's own key
  and a valid signature by it;
- the log id matches the Rekor key, and the uuid matches the entry's leaf hash;
- the inclusion proof leads to the tree root, and Rekor's signed checkpoint commits to that root;
- Rekor's signed entry timestamp covers the entry, its time and its index;
- later checkpoints sit at later Rekor indexes.

So an anchor can't be forged after the fact by someone holding only the anchor key: the public log
would have to contain it. `--require-rekor` makes an anchor without a verified receipt
INDETERMINATE. Without `--rekor-key`, receipts are noted but unchecked.

Checked against a real receipt from rekor.sigstore.dev (`tests/fixtures/rekor_live`), against the
engine's own Rekor sink, and the Merkle proof against a brute-force tree.

## Use

```bash
pip install -e packages/haven-uev
haven-uev keygen --out-private verifier.pem --out-public verifier.pub.pem
haven-uev verify --db audit.db \
  --audit-key audit.pub.pem \
  --anchor-key anchor.pub.pem --anchors anchors.json --chain-id prod-eu-1 \
  --rekor-key rekor.sigstore.dev.pub --require-rekor \
  --policy policy.json \
  --report-key verifier.pem --out report.json
haven-uev check-report report.json --verifier-key verifier.pub.pem
```

Exit codes, from the required checks: 0 PASS, 1 FAIL, 2 INDETERMINATE or error.
`--mode prefix --max-unanchored-rows N [--max-unanchored-age S]` allows rows after the newest
checkpoint.

`policy.json` (supplied by you, not read from the system):

```json
{
  "haven_ruleset_hashes": ["<64 hex: a #71 RuleSet hash>"],
  "engine_thresholds": [{"integrity_block_threshold": 0.5, "risk_block_threshold": 0.85,
                         "risk_review_threshold": 0.6, "flow_review_utilization": 0.9,
                         "voucher_risk_ceiling": 0.85},
                        {"value": {"...": "a later approved set"}, "valid_from": 1765584000}],
  "approver_roles": ["reviewer"]
}
```

Each `engine_thresholds` entry must match the `decision_thresholds` the engine
records, exactly. Rows written under rule table v3 also record
`voucher_risk_ceiling` (the effective ceiling: the engine's configured
`voucher_risk_ceiling` capped at `risk_block_threshold`, or
`risk_block_threshold` when none is set), so the entry needs it too, or v3
rows fail UEV-06 as `POLICY_UNKNOWN`. Rows written under v1 or v2 record only
the other four values, so keep a separate entry without the ceiling for them.

## Roadmap (from the INDETERMINATE reasons)

1. **#71 approver**: log the approver's subject and kind on Haven approve rows, then check it.
2. **UEV-07**: integrate GovernanceGate v1.1.0 so veto inputs, thresholds and config fingerprint
   are recorded per decision.
3. **UEV-09**: put the govkit commitment's record hash in the engine row (convergence step 3).
4. **UEV-03/04**: record telemetry verdict evidence (envelope digest, device key id, seq) and a
   device-key history.
5. **UEV-11/12**: an execution layer that records envelopes, nonces and actuator outcomes, plus an
   external inventory of effects.
6. Rekor tree-head consistency proofs; key validity periods; signed policy-rotation history.

## Tests

`python -m pytest packages/haven-uev -q`: 133 tests: 32 on Rekor receipts (real Sigstore receipt, the engine's Rekor sink, brute-force Merkle trees), 79 on engine evidence (including bounded memory, snapshot clean-up, monitoring exit codes and the summary), 22 on evidence from `GovernedStack` with the #71 haven-core governor (skipped when #71's haven-core isn't installed). Mutation-checked: 14 engine rules, 14 Haven rules, 13 Rekor rules and the never-silence rule.

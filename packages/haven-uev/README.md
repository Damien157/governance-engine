# haven-uev 0.1: Unified Evidence Verifier

A read-only verifier for Haven governance evidence. It answers one question from the evidence and
separately supplied trust inputs, without trusting the engine's word: do the records support the
decisions that were made?

**Status:** separately implemented within Haven AI Systems; **not independently reviewed**. Don't
call it independent until an external engineer has evaluated it.

## The five v0.1 requirements

| Requirement | How |
|---|---|
| Read-only | Opens the DB with SQLite `mode=ro`, copies one consistent snapshot into memory, checks the copy. A test hashes the DB and WAL before and after. (SQLite may touch the `-shm` index of a WAL DB; it never changes the DB or WAL.) |
| Independent trust inputs | Audit keys, anchor keys, checkpoints and the policy registry are arguments. Nothing trusted is read from the evidence. The package does not import the engine, haven-core or governed_stack (enforced by a test). |
| Fail-closed | Every check is PASS, FAIL or INDETERMINATE. Missing evidence or a missing trust input is INDETERMINATE, never PASS. Any FAIL makes the overall result FAIL. |
| Signed reports | Ed25519 key of the verifier's own (the engine uses RSA and ECDSA keys, so they can't be confused). The report names the evidence digest, trust-input digest, key ids and the verifier's build digest. |
| Adversarial tests | Real engine evidence, deliberately damaged; each defect must produce its failure code. Mutation-checked on 14 detection rules: disabling any one of them makes a test fail. |

## Checks

| Check | v0.1 | Detects |
|---|---|---|
| UEV-01 audit chain | **yes** | `AUDIT_HASH_MISMATCH`, `AUDIT_SIGNATURE_INVALID`, `AUDIT_SEQUENCE_GAP`, `AUDIT_SCHEMA_INVALID`, `AUDIT_ORDER_INVALID`, `AUDIT_DUPLICATE` |
| UEV-02 external anchor | **yes** | `AUDIT_TRUNCATED`, `ANCHOR_HEAD_MISMATCH`, `ANCHOR_UNTRUSTED`, `ANCHOR_SIGNATURE_INVALID`, `ANCHOR_CHAIN_MISMATCH`, `ANCHOR_LINK_BROKEN`, `ANCHOR_FORK`, `UNANCHORED_ROWS`, `ANCHOR_STALE` (exact and prefix modes) |
| UEV-05 decision replay | **yes** (engine rule table) | `DECISION_LOOSER_THAN_RULE`, `VOUCHER_WITHOUT_APPROVAL`, `DECISION_INVALID` |
| UEV-06 policy | **partial** | `POLICY_UNKNOWN` (substitution), `POLICY_NOT_EFFECTIVE` |
| UEV-10 approvals | **yes** | `APPROVAL_REUSED`, `APPROVAL_OVERRODE_BLOCK`, `APPROVAL_EXPIRED`, `APPROVAL_INTENT_MISMATCH`, `APPROVAL_UNAUTHORIZED`, `APPROVAL_INVALID` |
| UEV-03, 04, 07, 08, 09, 11, 12 | INDETERMINATE | each names the evidence that doesn't exist yet |

On today's system the overall result is **INDETERMINATE** by design. `implemented_scope.status`
gives the result over the five implemented checks.

## What a PASS does not mean

- **UEV-01 alone can't see deleted newest rows**: a shorter chain is still valid. That is UEV-02's
  job, and it needs a checkpoint obtained independently (e.g. a fresh Rekor query), not from the
  host. The on-box anchor alone gives INDETERMINATE: it is signed with the audit key itself.
- **Someone holding the audit key can rewrite and re-sign history**: UEV-01 passes, and UEV-02
  catches it against an earlier external checkpoint (tested).
- **Rekor inclusion proofs aren't verified in v0.1**; the anchor record's ECDSA signature is.
- **Key validity periods aren't recorded**, so a row signed by a later-retired key still passes.
- **Only engine decision rows are replayed.** Rows written by the haven-core gate of #71 aren't
  understood yet: an ALLOW among them makes UEV-05/06 INDETERMINATE. Teaching the verifier #71's
  row format is the first v0.2 item, once #71 is merged.
- **Approver authority** is checked against the role the engine verified from the reviewer's own
  token at resolution time (`resolve_review(reviewer_token=...)`, signed into the row) and the
  roles you trust. Resolutions without a reviewer token give INDETERMINATE. There is no revocation
  mechanism to check.

## Use

```bash
pip install -e packages/haven-uev
haven-uev keygen --out-private verifier.pem --out-public verifier.pub.pem
haven-uev verify --db audit.db \
  --audit-key audit.pub.pem \
  --anchor-key anchor.pub.pem --anchors anchors.json --chain-id prod-eu-1 \
  --policy policy.json \
  --report-key verifier.pem --out report.json
haven-uev check-report report.json --verifier-key verifier.pub.pem
```

Exit codes: 0 PASS, 1 FAIL, 2 INDETERMINATE or error. `--mode prefix --max-unanchored-rows N
[--max-unanchored-age S]` allows rows after the newest checkpoint.

`policy.json` (supplied by you, not read from the system):

```json
{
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

1. **#71 rows**: replay and policy checks for haven-core gate rows (rule-set hash, manifests).
2. **UEV-07**: integrate GovernanceGate v1.1.0 so veto inputs, thresholds and config fingerprint
   are recorded per decision.
3. **UEV-09**: put the govkit commitment's record hash in the engine row (convergence step 3).
4. **UEV-03/04**: record telemetry verdict evidence (envelope digest, device key id, seq) and a
   device-key history.
5. **UEV-11/12**: an execution layer that records envelopes, nonces and actuator outcomes, plus an
   external inventory of effects.
6. Rekor receipt verification; key validity periods; signed policy-rotation history.

## Tests

`python -m pytest packages/haven-uev -q`: 62 tests, on evidence produced by the real engine.

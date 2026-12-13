# One audit log, one anchor

Status: plan. Step 1 is done by #71 once merged; step 2 by the single-use voucher PR. Nothing here is externally reviewed.

## Why

By December 2026 there were five separate tamper-evident records:

| # | Record | Where | Signed by | Anchored off-box |
|---|--------|-------|-----------|------------------|
| 1 | Engine `audit_log` | engine DB | engine key (RSA-PSS) | yes: Rekor / Git / S3 (`docs/AUDIT_ANCHORING.md`) |
| 2 | govkit `govkit_risk_commitments` + `govkit_attestations` | engine DB, own tables and chain | engine key, typed tags | no |
| 3 | GovernanceKernel `kernel_events` | own table | engine key | no |
| 4 | HAIS `haven_core.py` checkpointed log | own file | own key | no |
| 5 | haven-telemetry / sovereign-stability | own SQLite / WAL | Ed25519 device keys | no |

Each one is only as strong as its weakest property, and only #1 is anchored. An auditor would have
to learn five formats and trust four local-only chains. The engine's chain already has what the
others lack: v2 hash body covering metadata, a head anchor, Rekor anchoring, a verifier with a
monotonic high-water mark, and a review queue.

## Rule

Every decision that can cause an effect is a row in the engine's `audit_log`. Anything that keeps
its own table must put that table's head (or the record's hash) into a signed engine row, so the
engine's one off-box anchor covers it transitively.

## Steps

1. **haven-core on the engine chain (#71).** `GovernedStack(haven_governor=...)` runs haven-core as
   a tighten-only gate and logs its decisions, rule manifests and rotations to the signed chain
   (`src/governed_stack/haven_gate.py`). It replaces #4 for new code; the HAIS file store can be
   retired once nothing reads it.
2. **Engine approvals are single-use in the DB (voucher PR).** The voucher's use is written in the
   same transaction as the ALLOW row (`token_blacklist`), so it holds across processes. No second
   approval ledger.
3. **govkit (#2): cross-anchor.** Create the risk commitment before the engine row, and put its
   `record_hash` in that row's signed metadata (`govkit_commitment`). The govkit chain stays (its
   records carry private openings and proofs), but the engine anchor now covers every commitment.
   Test: editing a commitment body breaks the engine row's link; `verify_chain` on both agrees.
4. **Kernel (#3): fold in, then drop.** Move its two useful checks (`decision_matches_rule`,
   `proof_matches_decision`) into the engine's decision replay (already in the decision-replay PR
   for the first). Stop writing `kernel_events`.
5. **Telemetry (#5): record verdicts, keep the WAL.** The sequence WAL is replay protection, not an
   audit record; keep it. Each verdict that drives actuation (STABLE → Δα, UNSTABLE → hold) goes
   to the engine as a row whose metadata carries the envelope digest, device key id, seq and
   evaluator version. Device signatures stay verifiable from those fields.
6. **One writer per DB, enforced (in progress separately).** The engine documents multi-process writers as unsupported, but
   nothing stops a second process. On 2026-12-13 four processes on one DB forked the chain and the
   truncation guard then BLOCKed everything (fail-closed, but an outage). Take an OS-level
   exclusive lock at `AuditStorage` start-up (as sovereign-stability 2.3.0 does) and refuse to run
   as a second writer.

## Done when

- One `verify_chain()` + one anchor check covers every effectful decision.
- `grep` finds no other table or file written as an audit record.
- The threat model lists one audit residual list, not five.

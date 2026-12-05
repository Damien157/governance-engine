# Off-box audit anchoring

Status: merged. #56 combined #47 (Grok Bot) and #46 (Universe); #58 hardened the Rekor rollback
check; the verifier-side state and the scheduling templates below came after.

Code:
- `src/governed_stack/audit_anchor.py`: sinks, publisher, verifier, write guard.
- `src/governed_stack/rekor_anchor.py`: Rekor entry, receipts, offline proof checks.
- `src/governed_stack/anchor_key.py`: the dedicated anchor key and the key-separation checks.
- `src/governed_stack/remote_signer.py`: the remote-signer seam for the audit key.
- `src/governed_stack/anchor_state.py`: the verifier's monotonic high-water mark (below).
- `scripts/audit_anchor.py`: publish and verify CLI (Rekor, git branch or JSONL sink).
- `deploy/audit-anchor/`: systemd units, timers and a crontab for publish and verify.
- `scripts/rekor_anchor_smoke.py`: manual live check.

Tests: `tests/test_audit_anchor.py`, `tests/test_audit_anchor_rekor.py`,
`tests/test_audit_anchor_git.py`, `tests/test_audit_anchor_state.py`. The Git sink and the mixed v1/v2 tests are ported from
**Universe's #46**.

## The gap

The audit log is a SHA-256 hash chain of RSA-PSS-signed rows. Its #35 head anchor sits in a
file next to the DB, and the signing key is on the same machine. An agent with box access can
rewrite rows, re-hash, re-sign and re-anchor locally, and `verify_chain()` will still pass.
Anchoring publishes the chain head somewhere the agent cannot rewrite, and checks the local chain
against it.

## Row-hash coverage

Anchors commit to `entry_hash`. New rows use hash body **v2 (#39)**, which covers `metadata`
and `policy_reasons`. Editing either on a v2 row fails (`rows_invalid`). Per-row v1/v2 handling
stays in `AuditStorage.verify_chain`, as in #46. **Accepted residual:** legacy v1 rows, written
before #39, never signed those two columns, so neither the row hash nor the anchor covers them
(`test_v1_row_metadata_edit_is_accepted_residual`). No row's `verification_score`,
`risk_signal`, `anomaly_signal` or `trace_id` is covered.

## Where the anchors go (strongest first, as Damien ranked them)

1. **S3 Object Lock in COMPLIANCE mode, in a separate AWS account (paid upgrade).** Once
   written, not even the account owner can delete or overwrite an object until retention ends.
   `S3ObjectLockSink` stays an **UNTESTED-LIVE skeleton**:
   - COMPLIANCE mode with a retain-until date;
   - `IfNoneMatch='*'`, so an existing key is never overwritten;
   - reads object versions, so a delete marker cannot hide a locked anchor;
   - boto3 is optional;
   - tests use a fake client.
2. **Sigstore Rekor public transparency log (primary, free).** Nobody can quietly rewrite it.
   `RekorAnchorSink` is implemented, tested against a fake Rekor, and live smoke-tested once
   against `rekor.sigstore.dev` (below).
3. **A Git branch in a separate account (weakest).** `GitRefAnchorSink`, ported from Universe's
   #46, makes one commit per anchor on a `refs/heads/*` branch, pushed without force. **It helps
   only if someone else holds that account and branch protection is on** (no force-push, no
   deletion, via a ruleset or `receive.denyNonFastForwards` + `receive.denyDeletes`). Whoever
   controls the account can force-push, and the code cannot check any of that.

There are also `LocalAppendOnlyFileSink` (**tests only, not WORM**) and `HttpsPostSink`
(UNTESTED-LIVE skeleton).

**Whatever the store, the agent's host must have no write access to it beyond appending.** "Hard
to reach" is not enough. Rekor meets this by design: entries are append-only, and the anchor
key only signs new entries.

## Rekor details

**What is sent:** a `hashedrekord` v0.0.1 entry whose `data.hash` is **exactly the chain-head
hash** (sha256 hex), plus the anchor key's ECDSA P-256 signature over that digest and the anchor
public key. Nothing else is sent: no row content, metadata, policy reasons, chain id, row count
or timestamps. Tests cover this:
- `test_submitted_payload_is_exactly_the_chain_head_digest`;
- `test_live_submitted_entry_is_exactly_the_digest`, which checks the entry actually sent live.

**Receipts (saved locally per anchor):** `{anchor record + "rekor": receipt}` under the receipts
folder. A receipt holds:
- `uuid`, `logIndex`, `integratedTime` and `logID`;
- the canonical entry `body`;
- the inclusion proof: `hashes`, `rootHash`, `treeSize` and the proof `logIndex`;
- Rekor's **signed checkpoint** (signed tree head);
- the `signedEntryTimestamp`.

The anchor record itself is also signed with the anchor key.

**Offline verification** (`verify_receipt`, no lookups) checks:
1. the entry content: digest equals the anchored head, the key equals the pinned anchor key, and
   the ECDSA signature over the digest is valid;
2. that `uuid` ends with the RFC 6962 leaf hash of the body;
3. Merkle inclusion up to `rootHash` (RFC 9162 §2.1.3.2);
4. the checkpoint signature under the pinned Rekor key, with matching tree size and root;
5. the signed entry timestamp, which binds `integratedTime` and `logIndex`.

The Rekor key is pinned in `config/rekor/rekor.sigstore.dev.pub`. Its sha256(DER) is the
Sigstore log ID `c0d23d6a…801d`. Production should take it from the Sigstore TUF trusted root.

**Rollback reference: a fresh Rekor query, never the local host.** Rekor's global `logIndex`
only grows and lives off-box. At verify time the verifier asks Rekor itself for the newest entry
signed by the anchor key (`RekorCheck(reference_source=RekorClient(...))`, which calls
`RekorClient.latest_receipt_for_key`; CLI `--rekor-fetch-reference`). It verifies that entry
against the pinned Rekor key and fails if:
- local receipts stop at a lower global `logIndex`: `rollback:rekor_reference_ahead`;
- the reference has the **same** global `logIndex` as the newest local receipt but a different
  head (a fork): `rollback:fork_same_index`;
- the referenced head is not in the local chain (truncated or forked):
  `rollback:reference_head_not_in_local_chain`;
- a Rekor-signed local receipt is newer than what Rekor returned as "the latest", so the
  reference cannot vouch for the newest state: `rollback:reference_behind_local`;
- Rekor shows no entries for the key although we hold Rekor-signed receipts:
  `rollback:reference_empty_on_rekor`;
- the query fails (network, bad response): `rollback:reference_unavailable:<Type>`;
- the source is not a `RekorClient` (for example something reading a local file):
  `rollback:reference_source_not_rekor_client`;
- the reference's `logIndex` is missing, `None`, a bool (`int(True)` is 1), a string, a float or
  negative: `rollback:reference_unparseable`. Parsing never crashes; local receipts with such an
  index give `rekor_receipt_index_unparseable:<i>`.

**Why the source matters.** If the reference is read from a local file, an attacker who rolls
back the log rolls back that file too, and both comparisons pass
(`test_reference_file_rolled_back_with_the_log`). So a reference handed over as data
(`reference_receipt`, CLI `--rekor-reference`) is still checked, but it is never fresh: the
verifier adds `rollback:reference_not_fresh` and fails.

**Offline mode** (`RekorCheck(offline=True)`, CLI `--offline`) makes no Rekor query. Receipts are
still verified offline against the pinned Rekor key, but **offline mode cannot detect a rollback
that also deleted or rolled back the stored receipts.** The result says so rather than passing
quietly: `rollback_check` is `"not_performed"` (or `"stale_reference_only"` with a handed-over
receipt) and `warnings` contains `rollback:reference_not_fresh`. Only `rollback_check ==
"fresh_reference"` means rollback detection against Rekor ran.

**Index kinds.** A Rekor entry's top-level `logIndex` is global and keeps growing across shards;
`verification.inclusionProof.logIndex` is the index within one shard's tree and is used only for
the Merkle proof. Receipts store both; every rollback comparison uses the global one on both sides
(`rekor_anchor.global_log_index`). The tests use a fake Rekor whose global and shard indexes
differ, including after a shard rotation (`test_global_index_used_after_shard_rotation`,
`test_rollback_across_shard_rotation_detected`).

Local receipt files are only a proof cache. `test_rollback_old_db_and_old_receipt_cache_fails`
restores an old DB, its #35 anchor and the old receipt cache together:
- locally, and in offline mode, everything is consistent (offline reports
  `rollback_check="not_performed"`);
- against a fresh Rekor query, verification fails.

**Limits of the fresh query.** `latest_receipt_for_key` uses Rekor v1's search index
(`POST /api/v1/index/retrieve`) and then fetches each entry. Rekor's OpenAPI spec marks that
endpoint deprecated, "EXPERIMENTAL", "best effort only" and says results "may be incomplete"; it
is not covered by the log's signed guarantees. Rekor v2 removed the search index entirely (Sigstore
plans a separate verifiable-index service). Consequences:
- a lagging or incomplete index shows up as `reference_behind_local` or
  `reference_empty_on_rekor` and fails closed, but an index that omits only entries newer than
  every local receipt cannot be told apart from "no newer anchor" by this query alone;
- every returned UUID is fetched, so the cost grows with the number of anchors;
- the live by-key lookup worked in the 2026-11-29 smoke test, but a durable reference needs an
  index we can trust (for example a monitor that follows the log, or the planned Sigstore index).

A *reference* read from a local file is still never trusted (above). A separate, verifier-side
high-water mark is described next; it does not replace the fresh query.

## Verifier state: a monotonic high-water mark

`verify_against_anchors(..., state=AnchorStateStore(path))` (CLI `--state-file`, first run
`--init-state`) keeps the newest fully verified `{chain_id, row_count, head, anchors_checked, last
anchor digest, newest Rekor global logIndex}` and fails if a later run goes backwards or forks.

What it adds: the cases where every file the agent can reach is rolled back **together** and the
per-run checks therefore see an old but self-consistent world. For example a git anchor branch
force-pushed back, a truncated JSONL sink or an old receipt cache, plus the old DB and its #35
anchor (`test_anchor_store_and_db_rolled_back_together`,
`test_git_anchor_branch_force_pushed_back`), and `--offline` Rekor runs
(`test_offline_rollback_is_caught_by_verifier_state`).

Failures (all exit 1, all tested): `state_missing` (no file and no `--init-state`),
`state_corrupt:<why>` (not JSON, bad fields, checksum, unknown version, not a regular file,
writable by group or others), `state_chain_id_mismatch`, `state_rollback:rows_fewer`,
`state_rollback:anchors_fewer`, `state_rollback:rekor_index_lower`, `state_fork:head_not_in_chain`,
`state_fork:anchor_not_in_store`, `state_write_failed:<Type>`.

Rules:
- **Only a fully valid run advances the file** (atomic write, mode 0600, under a lock). It is never
  lowered; a same-row-count fork on commit raises. A failed or unreachable run leaves it untouched
  (`state_check: "not_updated"`).
- **Deleting the file is not a reset.** Without `--init-state` a missing file fails. After a
  deliberate restore from backup, delete it and re-run with `--init-state`.
- **It only counts if the agent cannot write it.** Damien's earlier objection stands: a rollback
  that can reach the file rolls it back too. Keep it on the verifier host, not the agent's. The
  checksum in the file catches accidents, not an attacker.
- **It is not the rollback reference.** `rollback_check` is never changed by it, so
  `"fresh_reference"` still means a fresh Rekor query ran. The result has its own `state_check`:
  `ok`, `initialised`, `not_updated`, `failed` or `not_configured`.
- An attacker who can **raise** the file only causes a false failure (a denial of service, not a
  silent pass). One who can **lower** or delete it is the case above.

## Running it on a schedule

`scripts/audit_anchor.py publish` runs on the witness host (it holds the anchor key) and `verify`
on a separate verifier host. `deploy/audit-anchor/` has systemd units and timers (every 5 and 10
minutes), a crontab and a README. A non-zero exit must reach a human; the templates use
`OnFailure=` and never swallow it (`test_scheduling_templates_do_not_swallow_failures_and_use_state`).
Both subcommands also take `--sink-git REMOTE --git-ref refs/heads/...`, so the git sink is usable
from the CLI. **An unreachable remote is exit 1 for publish and for verify**
(`test_cli_unreachable_remote_fails_closed_for_publish_and_verify`), never a pass.

**Live smoke test** (manual, not in CI): `scripts/rekor_anchor_smoke.py`. On 2026-11-29 at
15:19 Europe/Dublin it made one entry for a throwaway one-row chain with a throwaway key:
- `logIndex` 4180435149, `integratedTime` 1795965570;
- uuid `108e9186e8c5677a4ee4154a7b21cececbf43153e04d1909bdfc3c407c666642e9cab67d8854c782`;
- the receipt verified offline against the pinned key;
- the by-key lookup returned it.

That real receipt is the fixture `tests/fixtures/rekor_live/`. CI verifies it offline and
checks that tampering with it is caught.

## Keys

| Key | Purpose | Where |
|---|---|---|
| Audit signing key (RSA) | row signatures, #35 local anchor | `GOVERNANCE_SIGNING_KEY_PEM` / `GOVERNANCE_SIGNING_KEY_PATH` (or LocalPEM) |
| HMAC error-digest key | error digests | `GOVERNANCE_ERROR_DIGEST_KEY` / `GOVERNANCE_ERROR_DIGEST_KEY_FILE` |
| **Anchor signing key (ECDSA P-256)** | anchor records + Rekor entries | **`GOVERNANCE_ANCHOR_SIGNING_KEY`** (PEM) / **`GOVERNANCE_ANCHOR_SIGNING_KEY_FILE`** |

The anchor key belongs only to the publisher (a witness host or sidecar), never to the agent's
environment. Add both anchor variables to the #45 no-raw-credentials forbidden list.
`RemoteAnchorSigner` keeps the key off-process and checks every returned signature against the
pinned public key.

**Sharing keys is a hard failure.**
- `AnchorPublisher` raises `KeySeparationError` if the anchor key matches the audit key or the
  HMAC key. It compares the public key, the secret bytes, the env values, the file paths and the
  file contents.
- The verifier fails with `shared_key:anchor_is_audit_key`.

## What the verifier fails on (fail closed, each tested)

| Reason | Scenario |
|---|---|
| `anchor_head_mismatch`, `fork_after_anchor` | rewritten / re-signed history; a second chain from an anchored prefix |
| `anchor_fork:*` | divergent anchors in the store |
| `truncated_past_anchor` | tail truncated past an anchor |
| `rollback:*` | restored older copy (locally: `local_head_is_anchor`; Rekor: `rekor_reference_ahead`, `fork_same_index`, `reference_head_not_in_local_chain`, `reference_behind_local`, `reference_empty_on_rekor`); reference problems: `reference_not_fresh`, `reference_unavailable`, `reference_unparseable`, `reference_source_not_rekor_client` |
| `local_anchor:*` | rows deleted **after the last checkpoint**, caught by the #35 head anchor |
| `unanchored_rows:k>max` | rows after the last anchor beyond `max_unanchored_rows` (default 0) |
| `rows_invalid`, `chain_link_broken` | row edits (incl. v2 `metadata` / `policy_reasons`), other keys |
| `rekor_receipt_missing` / `rekor_receipt_invalid:*` / `rekor_order_regressed` | missing, swapped or forged receipts |
| `rekor_reference_missing` / `rekor_reference_invalid:*` / `rekor_receipt_index_unparseable` | no or forged off-box reference; local receipt with a bad `logIndex` |
| `anchor_store_unreachable:*` | store down, git timeout or missing binary, corrupt listing or receipts |
| `state_*` | the verifier's own high-water mark went backwards, forked, is missing or untrustworthy (see "Verifier state") |
| `missing_anchors`, `anchor_bad_signature`, `anchor_link_broken`, `anchor_stale`, `shared_key:*`, `verifier_error:*` | as named |

## Writes past the limit: fail closed

`AnchorWriteGuard` is wired into `GovernedStack` with `anchor_write_guard=`. It tightens any
decision to **BLOCK**, with reason `audit_anchor_lag`, when:
- more than `max_unanchored_rows` rows are unanchored (for example while Rekor is unreachable
  and publishing fails);
- the anchor store or the DB cannot be read;
- the guard itself errors.

Audit rows are still written, as BLOCK rows plus the linked `stack_tightened` row; what gets
refused is the action. This follows the tighten-only rule (BLOCK, not REVIEW). The guard is a
cheap on-host check. The off-box verifier is the authority.

## Residuals: status after the state and scheduling change

These started as the list on Universe's #46. Each is checked against the code on main.

| # | Residual | Status | Where |
|---|---|---|---|
| 1 | Rows since the last checkpoint are not anchored until the next publish | **Accepted, bounded.** `max_unanchored_rows` BLOCKs actions (`AnchorWriteGuard`); the verifier fails past the same limit; the #35 head anchor catches deletions by anyone without the audit key; the timers publish every 5 minutes. A holder of the audit key who deletes tail rows *and* rewrites the #35 file is not caught inside that window. | `AnchorWriteGuard`, `verify_against_anchors` |
| 2 | Legacy v1 `metadata`, the score columns and `trace_id` are not anchored | **Accepted.** v2 rows (#39) cover `metadata` and `policy_reasons`; v1 rows and `verification_score`, `risk_signal`, `anomaly_signal`, `trace_id` stay unsigned. Fixing it means a v3 hash body and a cutover, out of scope here. | `_audit_hash_body` in `certified_governance_unified.py` |
| 3 | Checkpoint signer key handling | **Done in #56.** Dedicated ECDSA anchor key, `RemoteAnchorSigner`, hard failure on key sharing. Key custody (witness host, rotation) is a deployment task. | `anchor_key.py` |
| 4 | The verifier is not a per-decision BLOCK | **Accepted.** The per-decision gate is the cheap `AnchorWriteGuard` (row count and store readable). The full verifier, which needs the network, runs on a schedule on another host. Running it inline would add a network round trip to every decision and a new way to block them. | `stack.py` (`anchor_write_guard`) |
| 5 | No CLI or cron entry point | **Done here.** The CLI existed (#56); this adds the git sink, `--state-file`, `--init-state`, systemd and cron templates, and exit-code tests for unreachable remotes. | `scripts/audit_anchor.py`, `deploy/audit-anchor/` |
| 6 | The reader does not persist the last verified checkpoint | **Done here, with limits.** See "Verifier state". Useful only on the verifier host; not the rollback reference. | `anchor_state.py` |
| 7 | S3 and transparency-log backends are design notes | **Rekor done in #56. S3 Object Lock stays an untested-live skeleton** (needs a paid account in a separate AWS account); `HttpsPostSink` likewise. Out of scope. | `S3ObjectLockSink` |
| new | Git sink and Rekor are not published together | **Out of scope.** One sink per publisher run. Run two publishers (two timers) to use both. | |
| new | The verifier host needs a trustworthy copy of the DB and receipts | **Out of scope.** How it gets them is deployment specific. | `deploy/audit-anchor/README.md` |

## What is not protected

- **Rows after the last anchor**, if someone holding the audit key deletes them *and* rewrites
  the #35 file. Only `max_unanchored_rows` bounds this. Anchor often.
- Legacy v1 `metadata` / `policy_reasons`, and the unsigned score columns (see above).
- **Lies at write time.** Anchoring proves nothing changed afterwards, not that a row was true.
- **A compromised anchor key.** It could sign forged entries, though not remove old ones from
  Rekor. Keep it off the agent's host.
- **The verifier's own trust:** run it off the agent's host, with pinned keys and a reference
  fetched from Rekor.
- **Rekor availability.** Publishing needs network. When Rekor is down the write guard BLOCKs
  past the limit. Rekor checkpoints reveal anchor count and timing, but no content.

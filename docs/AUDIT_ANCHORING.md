# Off-box audit anchoring

Status: governance PR combining #47 (Grok Bot) and #46 (Universe), and superseding both. It is
not merged.

Code:
- `src/governed_stack/audit_anchor.py`: sinks, publisher, verifier, write guard.
- `src/governed_stack/rekor_anchor.py`: Rekor entry, receipts, offline proof checks.
- `src/governed_stack/anchor_key.py`: the dedicated anchor key and the key-separation checks.
- `src/governed_stack/remote_signer.py`: the remote-signer seam for the audit key.
- `scripts/audit_anchor.py`: publish and verify CLI.
- `scripts/rekor_anchor_smoke.py`: manual live check.

Tests: `tests/test_audit_anchor.py`, `tests/test_audit_anchor_rekor.py`,
`tests/test_audit_anchor_git.py`. The Git sink and the mixed v1/v2 tests are ported from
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

Universe's suggestion of a persisted "last verified checkpoint" file is deliberately **not**
used. Per Damien, a rollback can roll that file back too.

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

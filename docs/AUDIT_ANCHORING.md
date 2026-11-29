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

**Rollback reference: Rekor, never the local host.** Rekor `logIndex` and tree size only grow and
live off-box. The verifier needs the newest anchor's receipt, either fetched from Rekor
(`RekorClient.latest_receipt_for_key`, CLI `--rekor-fetch-reference`) or handed over from off the
host (CLI `--rekor-reference`). It verifies that receipt offline and fails if:
- local receipts stop at a lower `logIndex`: `rollback:rekor_reference_ahead`;
- the referenced head is not in the local chain: `rollback:reference_head_not_in_local_chain`.

A missing reference fails closed (`rekor_reference_missing`). Local receipt files are only a
proof cache. `test_rollback_old_db_and_old_receipt_cache_fails` restores an old DB, its #35
anchor and the old receipt cache together:
- locally, everything is consistent;
- against Rekor, verification fails.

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
| `rollback:*` | restored older copy (locally: `local_head_is_anchor`; Rekor: `rekor_reference_ahead`, `reference_head_not_in_local_chain`) |
| `local_anchor:*` | rows deleted **after the last checkpoint**, caught by the #35 head anchor |
| `unanchored_rows:k>max` | rows after the last anchor beyond `max_unanchored_rows` (default 0) |
| `rows_invalid`, `chain_link_broken` | row edits (incl. v2 `metadata` / `policy_reasons`), other keys |
| `rekor_receipt_missing` / `rekor_receipt_invalid:*` / `rekor_order_regressed` | missing, swapped or forged receipts |
| `rekor_reference_missing` / `rekor_reference_invalid:*` | no or forged off-box reference |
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

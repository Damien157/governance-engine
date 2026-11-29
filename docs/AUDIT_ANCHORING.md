# Off-box audit anchoring

Status: **new, governance PR, not merged.** Code: `src/governed_stack/audit_anchor.py`,
`src/governed_stack/remote_signer.py`, `scripts/audit_anchor.py`. Tests:
`tests/test_audit_anchor.py` (local file sink, fake S3 client, fake HTTPS openers; **no live
S3, HTTPS store or remote signer has been called**).

## Read this first: row-hash coverage and PR #39

Anchors commit to the chain's `entry_hash` values, so a published anchor vouches for exactly
what the row hash covers, no more.

**Until PR #39 (`fix/audit-sign-metadata`) merges, published chain heads vouch for rows whose
`metadata` and `policy_reasons` columns are NOT covered by the hash.** Someone with write
access to the audit DB can edit those two columns on an anchored row and the verifier will
still pass. Anchoring does not close that gap; #39 does. This PR is intended to merge after #39.

Design consequence: the verifier does not re-implement the row body. It calls
`AuditStorage.verify_chain` (on a read-only backup copy), so whatever row hash #39 produces is
what the anchors cover, with no change here. `test_metadata_edit_coverage_tracks_row_hash`
asserts the gap on main and asserts the edit is caught when #39's `hash_schema` 2 is present
(checked locally against #39 head `5b87ea2`: 30/30 pass on both). Rows written before #39 stay
`hash_schema` 1 and remain uncovered for those two columns even after it lands.

## The gap this addresses

The audit log is a SHA-256 hash chain signed with RSA-PSS (`AuditStorage.log_decision`), with the
#35 truncation anchor in a sidecar file. Chain, #35 anchor and signing key
(`EnvKMSKeyProvider` / `LocalPEMKeyProvider`) all live on the agent's machine. An agent with
box access can rewrite rows, recompute the chain, re-sign it with the local key and rewrite the
#35 anchor; `verify_chain()` then passes. The test
`test_rewrite_and_resign_history_caught_by_anchor` shows exactly this: the forged DB verifies
locally, and only the off-box anchor catches it.

## What ships

1. **`AnchorSink` interface** with `publish(record)` and `read_all()`. Anchor record:
   `{v, kind, chain_id, row_count, chain_head_hash, timestamp, timestamp_iso,
   prev_anchor_sha256, key_id, signature}`. The signature (RSA-PSS) covers every other field;
   `prev_anchor_sha256` links each anchor to the previous one.
   - `LocalAppendOnlyFileSink`: JSONL with `O_APPEND`. **Tests and demos only. It is not WORM.**
   - `S3ObjectLockSink`: **UNTESTED-LIVE skeleton.** Object Lock `COMPLIANCE` mode plus a
     retain-until date, `IfNoneMatch='*'` (never overwrite a key), and `read_all` lists object
     *versions*, so a delete marker cannot hide a locked anchor. boto3 is optional and only
     imported if no client is injected.
   - `HttpsPostSink`: **UNTESTED-LIVE skeleton.** stdlib only, https only, redirects refused.
     With no `list_url` it cannot be read, so publish and verify fail closed.
2. **`AnchorPublisher`**: `publish()` / `maybe_publish(min_new_rows, max_interval_s)`. It refuses
   (`AnchorRefused`) to anchor a chain that fails row verification under the pinned audit public
   key, or one that no longer holds every published anchor's head at its position. A rewritten
   or truncated log therefore cannot be "healed" by anchoring the new history.
3. **Key-provider seam** (`remote_signer.py`). `CryptoEngine(provider=...)` already accepts any
   `SigningKeyProvider`; this PR adds:
   - `RemoteSignerKeyProvider`: signs through a transport callable, holds only the pinned public
     key, and rejects any returned signature that does not verify under it;
   - `HttpsRemoteSignerTransport`: **UNTESTED-LIVE**;
   - `PublicKeyOnlyProvider`: verify-only.

   Default resolution is unchanged: still LocalPEM, or EnvKMS when its env vars are set.
4. **Verifier**: `verify_against_anchors()` / `verify_with_sink()` and
   `scripts/audit_anchor.py verify`. Exit codes: 0 OK, 1 FAIL, 2 usage.

## What the verifier fails on (all fail closed, each tested)

| Reason | Scenario |
|---|---|
| `anchor_head_mismatch:i@n` | row rewritten and chain re-hashed / re-signed with the local key |
| `rows_invalid:k` | row edited without re-hash, or re-signed with a key other than the pinned audit key |
| `truncated_past_anchor:i:n<m` | tail deleted past an anchor |
| `rollback:local_head_is_anchor_i` | DB restored to an older anchored copy (local head older than latest anchor) |
| `fork_after_anchor:i@n` | a second chain grown from an anchored shared prefix |
| `anchor_fork:a/b`, `anchor_fork:same_row_count:i` | divergent anchors in the store (same parent, or same row count with different heads) |
| `unanchored_rows:k>max` | rows after the last anchor (default max 0), e.g. forged appends |
| `missing_anchors:k<min` | no anchors (or fewer than `min_anchors`) |
| `anchor_bad_signature:i` | anchor not signed by the pinned anchor key (e.g. forged with the audit key) |
| `anchor_link_broken:i` | an anchor deleted from the middle of the store |
| `anchor_regressed:i`, `anchor_malformed:i` | row count / time going backwards, bad fields |
| `anchor_stale:...` | last anchor older than `max_anchor_age_s` (optional) |
| `anchor_store_unreachable:<Type>` | store down, auth error, no read path, corrupt listing; **never a quiet pass** |
| `verifier_error:<Type>` | any other exception, including a missing DB |

The verifier opens the live DB read-only (SQLite backup into a temp copy) and writes nothing
next to it (`test_verifier_does_not_write_live_db`).

## What is and is not protected

Protected, under the conditions below: history **up to the last published anchor**. Rewriting,
re-signing, truncating, rolling back or forking that history is detected.

Not protected:

- **Rows after the last anchor.** They are bounded by `max_unanchored_rows`, not proven. Anchor
  frequency is the exposure window.
- **`metadata` / `policy_reasons` until #39** (see above), and for pre-#39 rows permanently.
- **A store the agent can write to.** The anchor store must be one the agent's host has **no
  write access to at all**, other than appending new objects: S3 Object Lock in COMPLIANCE mode
  in a **separate AWS account**, or a third-party transparency log. "Hard to reach" is not
  enough. If the agent holds network access and credentials that can overwrite or delete
  anchors, it can rewrite the anchors too. `claims_worm` on a sink is informational only; the
  verifier never trusts it. A local file sink protects nothing against the agent.
- **An anchor key the agent can use.** If the anchor signing key is on the box (local PEM /
  EnvKMS), the agent can sign forged anchors. In production the anchor key must sit behind
  `RemoteSignerKeyProvider` (HSM / KMS / signing sidecar on another host). The verifier reports
  `anchor_key_is_audit_key` so a same-key setup is visible.
- **Tail deletion of anchors in a non-WORM store.** Linking catches a deleted middle anchor, but
  deleting the newest anchors from a mutable store looks like "fewer anchors". Use
  `min_anchors` from an independent count, or a WORM store.
- **Lies at write time.** Anchoring proves the log was not changed after the fact. It does not
  prove the row was true when written.
- **Verifier trust.** The verifier must run with pinned public keys obtained out of band, on a
  machine the agent does not control. Run on the agent's box, a compromised agent could patch it.

## Not wired in (decisions pending)

- Publishing is not called from `AuditStorage.log_decision`. That would overlap open PRs
  #36/#38/#39, which edit the audit write path. Run `scripts/audit_anchor.py publish` from a
  scheduler, or call `AnchorPublisher.maybe_publish` from the sidecar.
- The gate does not yet BLOCK on a failed anchor verify. It is an offline/cron check today.

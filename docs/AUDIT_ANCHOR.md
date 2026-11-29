# Off-box audit anchoring

Module: `src/governed_stack/audit_anchor.py`. Tests: `tests/test_audit_anchor_offbox.py`.
Depends on #39 (hash body v2); stacked on `fix/audit-sign-metadata`.

## Why

The audit log is a SHA-256 hash chain of RSA-signed rows, plus a signed head
anchor file beside the DB (#35). All of that lives on the agent's host and is
signed with a key on that host. Someone who controls the host can therefore
rewrite history and re-sign it, restore an old DB together with its old anchor
file, or drop the tail and let the anchor re-bootstrap. `verify_chain()` still
says `valid` in all three cases (shown in the tests). The only fix is a record
the host cannot change.

## What is published

A signed **checkpoint**, canonical JSON:

| Field | Meaning |
|---|---|
| `v` | `1` |
| `log_id` | which audit log (e.g. `tenant-a/audit.db`); a checkpoint for another log is rejected |
| `seq` | rows covered: rows `0..seq-1` in `verify_chain` order (`timestamp ASC, rowid ASC`) |
| `tip_hash` | `entry_hash` of row `seq-1` |
| `running_hash` | `R_0 = "0"*64`, `R_i = sha256("haven-audit-anchor/v1|" + R_{i-1} + "|" + entry_hash_i)` |
| `created_at` | publisher clock |

`{"checkpoint": {...}, "signature": base64}`; the signature is over the
canonical checkpoint bytes, made by a pluggable `sign` function.

## Components

- `AnchorReader.fetch_checkpoints()`: read side. This is all the agent host needs.
- `AnchorWriter.append_checkpoint(bytes)`: write side, append-only (no replace or delete in the interface).
- `InMemoryAnchorStore`: local test double with separate reader and writer handles and failure injection. Not a security boundary.
- `GitRefAnchorWriter` / `GitRefAnchorReader`: real backend. Each checkpoint is a commit on a **branch ref** (`refs/heads/...`, which the code requires) containing `checkpoint.json`, pushed **without force**. The reader walks first-parent history oldest-first. Subprocess timeouts and errors raise `AnchorUnavailable`.
- `AnchorPublisher.publish_once()` / `run_periodic(interval, stop)`: verifies the local chain against what is already anchored and **refuses** (`AnchorRefused`) to publish over a fork, rollback, truncation, local hash mismatch, or an unreachable or garbage anchor. Otherwise it appends a checkpoint for the current row count.
- `AnchorVerifier.verify(storage)` returns `AnchorReport(ok, failures, local_seq, anchored_seq, checkpoints_checked)`.

## What the verifier fails on

| Failure | Reason code |
|---|---|
| A local row's hash or signature doesn't match (via `verify_chain()`, v1 or v2 per row) | `hash_mismatch:<k>_broken_rows` |
| The #35 local head anchor fails | `local_anchor:<reason>` |
| A checkpoint's tip is not the local row at that index | `fork:index_<i>` |
| Right tip, different history | `fork:running_hash@<seq>` |
| Two published checkpoints at the same seq that differ | `fork:conflicting_checkpoints@<seq>` |
| Local chain exactly at an older checkpoint, behind the newest | `rollback:restored_to_checkpoint_<n><<seq>` |
| Local chain empty while checkpoints exist | `rollback:local_empty<<seq>` |
| Local chain shorter than the newest checkpoint (otherwise) | `truncated_tail:<n><<seq>` |
| Reader raised anything, or timed out | `anchor_unreachable:*` |
| Not a list, not bytes, not JSON, wrong fields or types, bad signature, wrong `log_id`, seq going backwards | `anchor_garbage:*` |
| No checkpoints at all while the log has rows (unless `allow_empty=True`, used only by the publisher to bootstrap) | `anchor_empty` |

Any remote-side problem fails closed. Nothing passes quietly.

## Old (v1) and new (v2) rows

The anchor does not hash rows itself. It reads the stored `entry_hash` column
and leaves per-row checking to `AuditStorage.verify_chain()`, which on #39
picks the v1 or v2 body for each row from its `hash_schema` and the signed
cutover record. A mixed v1→v2 chain verifies. A tampered v1 row, or a v1 row
relabelled v2, fails. Legacy v1 rows never signed `metadata` / `policy_reasons`,
so neither the row hash nor the anchor covers those two columns on v1 rows.
That is an accepted residual from #39, pinned by a test.

## Deployment requirements (NOT enforced by this code)

1. **The anchor's write credential must never be on the agent host.** The
   publisher runs on a separate witness host (or CI job) that holds the only
   credential able to push to the anchor ref. It reads a replica of `audit.db`,
   for example a periodic read-only copy. The agent host gets at most a
   read-only URL or token for `GitRefAnchorReader`.
2. **The remote must be append-only for everyone, the publisher included.**
   For GitHub, use a ruleset on the anchor branch that blocks force pushes,
   restricts deletions, and restricts updates to the witness deploy key. For a
   self-hosted bare repo, set `receive.denyNonFastForwards=true` and
   `receive.denyDeletes=true` (git applies the first only to `refs/heads/*`,
   which is why the code requires a branch ref). A remote admin who can lift
   those rules can still rewrite the ref.
3. **Use a separate checkpoint key** (the witness key), not the agent's audit
   key. If the audit key is used, a compromised host can still sign checkpoints,
   though without the write credential it cannot publish them.
4. Run `AnchorVerifier` on a schedule and alert or stop on `ok=False`. It is not
   wired into the per-decision gate (see residuals).

### Other backend designs (not implemented)

- **Object store with write-once retention**, e.g. S3 Object Lock in compliance mode or GCS bucket lock: one object per checkpoint, keyed by zero-padded `seq`, with retention set at write time. The publisher's role can only `PutObject`. The agent's role can only `GetObject` / `ListBucket`.
- **Transparency log or remote witness**, e.g. a Trillian or Sigstore-style log, or a co-signing witness: submit the checkpoint and keep the inclusion proof.

Any of these fits `AnchorReader` / `AnchorWriter` unchanged.

## Residuals

- **Accepted:** rows after the newest checkpoint are covered only by the on-host guards (#35, with its limits) until the next publish. The exposure window equals the publish interval.
- **Accepted:** whatever `entry_hash` does not cover is not anchored. That means v1 rows' `metadata`/`policy_reasons` and every row's `verification_score`, `risk_signal`, `anomaly_signal` and `trace_id` (the v3 follow-up in #39).
- **Accepted:** the checkpoint reveals the row count and publish times to whoever can read the anchor.
- **Out of scope:** wiring the verifier into `execute_governed_action` so every decision BLOCKs on a failed anchor check. That needs a cached verdict to avoid a network call per decision, and touches the files #36/#38/#39 change.
- **Out of scope:** a CLI or cron entry point; `run_periodic` is the library hook.
- **Out of scope:** the reader does not pin the last checkpoint it saw, so a remote admin who rewrites the anchor ref is not detected by the agent-side verifier.
- **Out of scope:** the S3 Object Lock and transparency-log backends are design notes only.

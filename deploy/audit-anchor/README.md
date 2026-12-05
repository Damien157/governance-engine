# Scheduling the off-box anchor (publish and verify)

Templates for `scripts/audit_anchor.py`. See `docs/AUDIT_ANCHORING.md` for what each check does and
does not prove.

| Unit | Runs on | Needs |
|---|---|---|
| `audit-anchor-publish.{service,timer}` | the **witness** host (reads the audit DB, holds the anchor key) | `GOVERNANCE_ANCHOR_SIGNING_KEY_FILE`, the audit **public** key |
| `audit-anchor-verify.{service,timer}` | the **verifier** host (not the agent's host) | pinned anchor + audit **public** keys, the state file directory |
| `crontab.example` | either, if you do not use systemd | same as above |

Rules that make these worth running:
- **The agent's host must not be able to write the anchor store, the anchor key or the verifier's
  state file.** The state file only helps if it lives on the verifier host.
- **Do not swallow failures.** A non-zero exit is the alert: `OnFailure=` in systemd, `MAILTO` or a
  wrapper that pages in cron. Never `|| true`, never a `-` prefix on `ExecStart`.
- **A remote that cannot be reached is a failure (exit 1)**, never a pass. Publishing needs the
  network too; while it fails, `AnchorWriteGuard` BLOCKs actions past `max_unanchored_rows`.
- First verify run on a new verifier host: run once by hand with `--init-state`. After that a
  missing state file fails, so deleting it does not reset the check. After a deliberate restore
  from backup, delete the state file and re-run with `--init-state`.
- How the verifier host gets a read-only copy of the audit DB and the receipt cache (for example a
  pull from the witness) is deployment specific. The verifier checks that copy against the anchors
  and, with `--rekor-fetch-reference`, against Rekor itself.

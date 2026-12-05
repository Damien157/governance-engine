# Mail relay: sealed spool to a partner's Drafts folder (draft-only)

`governed_stack.mail_relay` moves drafts written by the sealed mail path
(`sealed_mail_mcp` -> `SealedMailAdapter` -> `spool_backend`) into a partner's
**Gmail or Outlook Drafts folder**. It never transmits mail and never reads the
inbox. A human opens the draft in their own mail client and decides whether to
press Send.

Modules: `src/governed_stack/mail_relay.py` (verification, allowlist, state,
audit) and `src/governed_stack/mail_relay_providers.py` (Gmail and Graph
clients, stdlib `urllib` only). Tests: `tests/test_mail_relay.py` (fakes only,
no network, no credentials).

## What one relay run does

Under an exclusive `flock` on `<spool>/.mail_relay.lock` (a second relay gets
`busy` and does nothing):

1. **Audit chain must verify.** `storage.verify_chain()["valid"]` must be true,
   or nothing is uploaded (`audit_chain_invalid`).
2. **Re-verify each spool file** (`verify_spool_record`). The spool format is
   `DraftPayload.as_dict()` from `sealed_mail.py`: `to, subject, body, cc,
   entry_id, content_sha256, decision, kind`. Refused unless:
   - the field set is exactly that (an extra `bcc` or anything else is refused);
   - `kind == "draft"` and `decision == "ALLOW"`;
   - `content_sha256` equals `sealed_mail.content_digest(to, subject, body, cc)`;
   - `connectors.assert_bound_content(..., "mail")` passes on the record;
   - the govern() row named by `entry_id` exists in the signed chain, has
     decision `ALLOW`, and its scanned intent is exactly this subject and body;
   - no signed `stack_tightened` row (#36 final decision) overrides that entry;
   - no sealed-mail denial row (for example a content-binding refusal) names
     that entry.
3. **Partner recipient allowlist.** Every to/cc/bcc must be on the partner's
   list (case-insensitive). An **empty allowlist refuses everything**.
   Subjects containing CR/LF are refused (header injection).
4. **Idempotency.** `<spool>/.mail_relay_state.json` keys uploads by
   `content_sha256`. The entry is written as `in_flight` and fsynced *before*
   the provider call, so a crash mid-upload is treated as "outcome unknown"
   and never retried blindly. A re-run never creates a duplicate.
5. **One provider call per draft per run.** No retries inside a run; the run
   stops at the first provider error (circuit breaker) and the rest are
   `not_attempted`.
6. **Two signed audit rows per upload attempt** through
   `AuditStorage.log_decision` (`enqueue_review=False`):
   - **before** the provider call, an `upload_started` row (decision
     `REVIEW`, phase `pre`). If it cannot be written, the provider is not
     called;
   - **after** the call, a completion row (`uploaded` = `ALLOW`, any failure =
     `BLOCK`, phase `post`) whose signed intent carries the same `attempt_id`
     plus the pre-row's id and entry hash.

   Refusals (no provider call) write one row. Everything is in the signed
   intent; the `metadata` column only mirrors it.

### Unfinished uploads (pending-row checker)

`find_unfinished_uploads(storage)` flags every attempt whose pre-row has no
matching completion row (`why: no_completion_row`: a crash before, during or
after the call), and every completion with `outcome_unknown`
(`why: provider_outcome_unknown`). Each one is reported as
`status: outcome_unknown, action: check_drafts_manually`. It is **never**
treated as "nothing happened". A completion row only clears a pre-row when
its `attempt_id`, `pending_entry_id` and `pending_entry_hash` all match the
**earliest** pre-row for that attempt. More than one pre-row for an
`attempt_id` is flagged `duplicate_start_row` (the earliest is kept, so a
forged later row cannot hide it), and more than one valid completion is
flagged `duplicate_completion_row`. `why` is the first reason, `whys` all.

Used by:
- `MailRelay.run()`: never uploads a draft whose (governed entry, subject
  hash, body hash) has an unfinished or completed upload in the chain, even
  if the state file is lost; `needs_manual_check` and `unfinished_uploads`
  are in every run summary;
- `relay_status(storage)` and `python -m governed_stack.mail_relay --status
  --partner ...` (exit 3 when anything needs a check);
- `scripts/audit_verify.py`: adds a `mail_relay` section and exits **3** when
  the chain verifies but uploads need a manual Drafts check.

`run()` never raises. It is not called from `govern()` and cannot change any
gate decision; it can only refuse.

## Provider outcomes

| Provider result | Status | Retried on a later run? |
|---|---|---|
| 2xx with id | `uploaded` | never (idempotent) |
| other 4xx | `rejected` | no |
| 408 / 429 | `retry_later` | yes, up to `max_attempts` (default 3), then `failed_permanent` |
| token missing, Graph token scope refused, connection refused / DNS failure | `retry_later` | yes (nothing reached the provider) |
| 5xx, timeout, reset, 2xx without id, unknown client exception | `outcome_unknown` | **no**: the draft may exist; an operator checks Drafts |

Errors are stored only as `{error_class, error_size_bucket, error_hmac}`: the
exception type (or `ProviderError.<kind>`), a coarse size bucket and an
HMAC-SHA256 of the message under the relay/sidecar-held
`GOVERNANCE_ERROR_DIGEST_KEY` plus a `key_id` (`error_hmac: null` with a reason when no key is set), never
the message and never an unkeyed hash; see `docs/ERROR_DIGEST.md`. A crafted message (token, address, body text, control
characters) or an exception whose `__str__` raises is tested not to reach a
stored row, the state file or the run summary.

## What is audited (and what is not)

Relay rows carry: partner id, provider name, `subject_sha256`, `body_sha256`,
recipient **count**, status, reason codes, attempt number, error digest,
SHA-256 of the provider's draft id, and the govern() `entry_id`.

They never carry: recipient addresses or a recipient hash, the body, the
subject, the bearer token, or raw provider/exception text. Logs carry status,
reason codes and hash prefixes only. `tests/test_mail_relay.py::TestSecrets`
checks this with marker strings.

## Scopes

| Provider | Call | Scope / permission the partner grants |
|---|---|---|
| Gmail | `POST https://gmail.googleapis.com/gmail/v1/users/me/drafts` (`users.drafts.create`) | `https://www.googleapis.com/auth/gmail.compose` (at most) |
| Outlook | `POST https://graph.microsoft.com/v1.0/me/messages` (created in Drafts) | `Mail.ReadWrite` (delegated). **Do not grant** the Graph transmit permission. |

The HTTP layer issues only `POST`, only to those two URLs
(`ALLOWED_ENDPOINTS`), and refuses redirects so the token is never forwarded.
For Graph the client is **strict by default**: the token must be a readable
JWT whose `scp` includes `Mail.ReadWrite` and nothing outside
`Mail.ReadWrite, User.Read, openid, profile, email, offline_access` (app-only
roles are refused). Opaque or unreadable tokens are refused before any
request unless the partner explicitly opts in with
`GraphDraftsClient(..., allow_opaque_token=True)`. That reads the claim; it
does not check the token's signature (Microsoft does that).

**Send ban lint.** `scripts/lint_no_bypass.py` scans `mail_relay*.py` in full
(comments included) and fails CI on transmit endpoints (`/send`, `.send`,
the Graph transmit endpoint), transmit scopes, Gmail scopes other than
`gmail.compose`, read-only mail scopes, non-POST methods, reply/forward
endpoints, and any name like `send`/`send_draft` in the AST.

## Threat model

Protects against:
- **Tampered spool**: body/subject/recipient edits break `content_sha256`; a
  re-hashed edit fails the binding to the signed govern() row.
- **Forged spool** pointing at a BLOCK/REVIEW or missing row, or at an entry
  the adapter refused after ALLOW.
- **Recipient drift**: anything outside the partner's allowlist, including an
  injected `bcc` field.
- **Duplicate drafts** from re-runs, concurrent relays or a crash mid-upload.
- **Leaks** of token, body, recipients or error text into audit or logs.
- **Code drift toward sending**, via the lint.

Does **not** protect against:
- **An attacker with the audit signing key and DB write access**: they can
  forge an ALLOW row and a matching spool. The relay trusts the chain.
- **The token itself.** Google has no draft-only scope: `gmail.compose` also
  lets its holder transmit mail. `Mail.ReadWrite` lets its holder read and
  delete the mailbox. The relay code never does either, but anyone who
  steals the token can. Store it like a password.
- **An agent that still holds a raw Gmail/Outlook tool**: same limit as the
  sealed adapter; the partner's agent must only have `sealed_mail_mcp`.
- **The human pressing Send** on a draft. That is the intended last step.

## What it does NOT do

- No transmit, reply, forward, or draft-transmit call. No delete.
- No inbox reads, searches or listing (only `POST` to the create endpoints).
- No token minting, refresh, storage or OAuth flow: the partner supplies a
  short-lived access token.
- Does not delete or move spool files; the state file records what was done.

## Partner setup

1. Run the sealed path as today (`sealed_mail_mcp` with
   `SEALED_MAIL_OUTBOX` and `SEALED_MAIL_ALLOWLIST`).
2. Create an OAuth client in the partner's own Google Cloud project (scope
   `gmail.compose` only) or Entra app registration (delegated
   `Mail.ReadWrite` only). The partner owns the client and consent.
3. Obtain an access token by the partner's own means and expose it to the
   relay process only: `HAVEN_RELAY_GMAIL_TOKEN` or `HAVEN_RELAY_GRAPH_TOKEN`.
   A different source can be injected as any `() -> str` token provider.
4. Set the partner recipient allowlist, e.g.
   `HAVEN_RELAY_ALLOWLIST=alice@partner.example,bob@partner.example`.
5. Run, in the same process as the stack that owns the audit DB (preferred:
   construct `MailRelay(config=..., provider=..., storage=stack.engine.storage)`)
   or, with the MCP server stopped:

   ```
   python -m governed_stack.mail_relay --spool artifacts/sealed_mail/outbox \
       --partner pilot-1 --provider gmail
   ```

6. Check the JSON summary. `outcome_unknown` means look in Drafts before
   clearing that entry from `.mail_relay_state.json`.

## Limits (honest)

- **Single audit writer.** `AuditStorage` keeps the chain tip in memory per
  process. Two processes writing the same audit DB fork the chain (and
  `verify_chain` then fails, which also stops the relay). Run the relay in the
  stack's process, or while the MCP server is stopped.
- **Final decision (bound to #36):** the relay refuses a draft when any
  signed `stack_tightened` row overrides its govern() entry (read from the
  signed intent: `overrides_entry_id` / `stack_final_for`). If #36's
  final-row write itself fails, the stack returns BLOCK and the sealed
  adapter spools nothing; that failure leaves no row until the failed-write
  trace (#38) lands.
- `verify_chain()` runs over the full chain each run (one RSA verify per row).
- Refusals are terminal per spool file: changing the allowlist does not
  re-try an earlier refusal until its entry is removed from the state file.
- POSIX only (`fcntl.flock`); on other platforms `run()` returns
  `relay_error` and uploads nothing.
- If the completion row cannot be written after a successful upload, the
  pre-row stays unmatched, so the checker flags it for a manual Drafts check;
  the run stops and reports `audit_write_failed`.
- If the pre-row write fails, nothing is uploaded and the draft stays
  `in_flight` in the state file (not retried automatically).
- Tested only against fakes. No live Gmail or Graph call has been made.

## In-process Gmail sink (`mail_relay_gmail_sink.py`)

`GmailDraftSink.deliver(approval)` is the in-process path for the pilot: the
gate's ALLOW is sealed into a signed `DraftApproval` (`seal_approval`) that
binds the recipients and expires (default 15 min after the govern() row), and
the sink creates ONE Gmail draft from it. It reuses this module's
re-verification, allowlist, error digests and pre/post row format, so
`find_unfinished_uploads`, `relay_status` and `scripts/audit_verify.py` flag
its unfinished creates too, and the spool relay never re-uploads a draft the
sink already made (and vice versa). It closes two spool-path gaps: recipients
are not bound to anything signed here (an edit to another allowlisted address
with a recomputed `content_sha256` is uploaded), and there is no approval
expiry. See [`PILOT_PARTNER_DRAFTS.md`](PILOT_PARTNER_DRAFTS.md).

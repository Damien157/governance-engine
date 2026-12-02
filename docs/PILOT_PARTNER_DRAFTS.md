# Pilot: governed mail lands in the partner's Gmail Drafts

The assistant proposes a mail. The gate decides. On ALLOW, the approved text
appears as **one draft in the partner's own Gmail Drafts folder**. The
partner reads it and presses **Send** in Gmail themselves. Nothing in this
code can transmit mail.

Module: `src/governed_stack/mail_relay_gmail_sink.py` (builds on the #41 relay,
`docs/MAIL_RELAY.md`). Tests: `tests/test_mail_relay_gmail_sink.py` (fake
transport only; no real Google call has been made).

## How a partner connects

1. **OAuth client in the partner's own Google Cloud project**, scope
   `https://www.googleapis.com/auth/gmail.compose` only. The partner owns the
   client and the consent.
2. **Token goes to the sidecar/relay process only**, never to the assistant.
   Supply it as a `() -> str` token provider (for example
   `env_token("HAVEN_RELAY_GMAIL_TOKEN")` in the sidecar's environment). The
   repo ships, mints, refreshes and stores no tokens.
3. **Recipient allowlist** for the partner (empty refuses everything).
4. **Wire it in** where the stack runs (same process as the audit DB):

   ```python
   from governed_stack import GovernedMail
   from governed_stack.mail_relay_providers import env_token
   from governed_stack.mail_relay_gmail_sink import GmailDraftSink, partner_drafts_backend
   from governed_stack.sealed_mail import SealedMailAdapter

   sink = GmailDraftSink(
       storage=stack.engine.storage,
       partner_id="pilot-1",
       recipient_allowlist=["alice@partner.example"],
       token_provider=env_token("HAVEN_RELAY_GMAIL_TOKEN"),
   )
   adapter = SealedMailAdapter(partner_drafts_backend(sink), mail=GovernedMail(stack=stack),
                               recipient_allowlist=["alice@partner.example"])
   ```

   The assistant's only mail tool stays `sealed_mail_mcp` (`propose_draft`).
5. Run `python scripts/audit_verify.py` (or `relay_status`) daily: exit 3 means
   a draft create may or may not have happened; check Drafts by hand.

## What the partner sees

- A normal Gmail draft: To, Cc, Subject and plain-text body exactly as the
  gate approved them. No Bcc, no attachments (an envelope carrying either is
  refused).
- Nothing for BLOCK or REVIEW: no draft appears. The decision and reason codes
  are in the signed audit log (hashes only, never the text or addresses).
- At most one draft per approval, even if the delivery is retried, the
  process restarts, or the #41 spool relay sees the same approved draft.

## What can never happen (and how it is enforced)

| Never | Enforced by | Test |
|---|---|---|
| Mail transmitted by this code | No transmit endpoint or name in the sink or the HTTP client (`mail_relay_providers.py`); every request passes `drafts_create_only`, which lets only `POST .../users/me/drafts` through | `TestNoSendPath` (text + AST scan, guard, lint), plus a `tearDown` on every sink test asserting only `users.drafts.create` was hit |
| A draft for REVIEW or BLOCK | `seal_approval` needs decision ALLOW + bound content + a signed govern() ALLOW row for exactly that subject/body; `deliver` takes only a `DraftApproval` | `TestNonAllowCreatesNothing` |
| Changed recipients, subject or body | Signed approval row binds the content hash (to, cc, subject, body) and a recipients digest; `deliver` recomputes and compares | `TestRecipients`, `test_tampered_approval_body_refused` |
| A stale or reused approval | Signed `expires_at` (default 15 min after the govern() row, max 24 h); one approval per govern() entry | `TestExpiryAndReuse` |
| Two drafts from one approval | Signed chain history + per-storage lock; unfinished or unknown creates are never retried | `TestIdempotency`, `TestPendingRowFlagged` |
| A failed create reported as success | Pre-row before the call (no row, no call); completion row after (ALLOW only on a 2xx with an id); a missing completion row is flagged | `TestFailuresFailClosed`, `TestPendingRowFlagged` |
| Error text, token, body or addresses in the audit log | Keyed error digest only; rows hold hashes and counts | `test_crafted_exception_text_never_stored`, `test_recipients_body_token_never_in_sink_or_approval_rows` |

Revert checks: `scripts/mutation_cases.py` cases `pd-*` undo each guard and
name the tests that must go red (`python scripts/mutation_check.py --case pd-...`).

## Honest limits

- **The scope is wider than the code.** `gmail.compose` is the narrowest Google
  scope that can create drafts, and it also permits transmitting mail; Google
  has no drafts-only scope. The guarantee is code-level, not scope-level. The
  real boundary is that the token lives only in the sidecar (credentials
  boundary, PR #44, not merged at the time of writing): an agent that holds
  the token, or a raw Gmail tool, can transmit regardless of this code.
- **No real Google call has been made.** All tests use a recording fake
  transport. The first live run should be on a pilot mailbox.
- **Recipients are bound at seal time**, from the in-process ALLOW envelope.
  govern() does not scan recipients (by design); routing policy is the
  sealed adapter's and the sink's allowlists.
- **Single audit writer** (same as #41): run the sink in the stack's process.
- **Someone with the audit signing key and DB write access** can forge rows.

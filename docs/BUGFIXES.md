# Bug → solution log

Damien: “best solutions come from bug fixes — apply the same to our bug finds.”
This file records documented findings turned into real fixes (not honesty labels).

HAIS sigmoid **m=0.5** unchanged. Sketches stay off the live `govern()` decision path.
No real sends. No GitHub push required for local verification.

Full useful map: [UNIFIED_USEFUL.md](UNIFIED_USEFUL.md).

## 0.6.1 — content-swap seal (envelope binding)

| Bug | Solution |
|-----|----------|
| **Content-swap after ALLOW** — `GovernedMail.check` returned `to`/`subject` but **omitted `body`**; `bus_mail_side_effect(..., body=...)` could close over different text than gated. Same class of gap for calendar description/location and social text. | Gate envelopes include exact approved content (`body`; `summary`/`description`/`location`; `text`). Factories are `bus_*_side_effect(connector)` only — closed-over content kwargs raise `TypeError`. Side effects read only from envelope; missing keys → `ContentBindingError`. |


## Integrity — require_persisted_key missing PEM (sidecar / LocalPEM)

| Bug | Solution |
|-----|----------|
| **`require_persisted_key` stub in sidecar** — `_build_stack` did `pass` then built `CryptoEngine` **without** the flag; LocalPEM only refused `path=None`, so a missing PEM path still **auto-generated** under production `GOVERNANCE_REQUIRE_PERSISTED_KEY=1`. | LocalPEM raises `FileNotFoundError` when require is set and the path is missing; sidecar passes `require_persisted_key` into `CryptoEngine`; `rotate()` still intentionally creates after backup (`require=False`). |

## Control QP result ignored by the decision

| Bug | Solution |
|-----|----------|
| **QP outcome never gated `govern()`** — the `control` step stored `status`/`feasible` in `solver` but the decision never read them; a solver exception only added note `qp_solver_error:…`. An infeasible or crashed safety solve could return **ALLOW**. | Fixed in #31 (tighten-only, via `GovernedStack._qp_failure_reason` + `_tighten`): solver exception → reason `qp_solver_error`; `feasible` not true, `fail_closed`, or status outside the OK set (incl. `cbf_only_after:*`) → `qp_not_feasible:<status>`; any of these → **BLOCK** (`error_code=GOV_INTERNAL`). Never loosens REVIEW/BLOCK; runs after the ops layer, so an approval voucher cannot reopen it. The CGE audit row keeps the pre-solver decision (`audit.ops_decision`); since the audit final-decision fix a linked `stack_final` entry records the final BLOCK (`audit.final_entry_id`). The override is recorded as `audit.qp_tightened = {from, to, reason}` plus a note. Tests: `tests/test_stack_qp_status_feedback.py` (failure modes, classifier) and `tests/test_governed_stack_qp_block.py` (real CVXOPT ALLOW + infeasible BLOCK, carried over from #32). |
| **Audit log recorded the pre-solver decision** — the ops layer (CGE) wrote its signed row before the HAIS cap, the haven2 latch and the control QP ran, so an action the stack finally BLOCKed still read **ALLOW** (or REVIEW) in the audit chain; the override lived only in the response envelope. | Fixed (`fix/audit-final-decision`): when the stack's final decision differs from the logged one, `GovernedStack` appends a linked entry (`result=stack_tightened`, signed intent `{stack_final_for, overrides_entry_id, overrides_entry_hash, from, to, reasons, qp_tightened}`, mirrored unsigned in metadata) to the same hash chain; it advances the #35 truncation anchor and is never queued for review. The original row is not edited. If that write fails the decision is BLOCK with reason `audit_final_write_failed`. Envelope gains `audit.final_entry_id`. Tests: `tests/test_audit_final_decision.py`. Limit: readers must join on `overrides_entry_id` to see the final outcome; the first row alone still shows the ops decision. |
| **A failed final-decision audit write left no audit trace** — when the linked `stack_tightened` row (or the overridden row lookup) failed, the stack went BLOCK but only the response envelope said so. | Fixed (#38): on failure the stack rolls back the thread's connection, writes one minimal signed BLOCK row `result=stack_final_write_failed` (signed intent `{stack_final_write_failed_for, overrides_entry_hash?, from, to, error_class, error_size_bucket, error_hmac?}` (keyed digest since `fix/keyed-error-digest`), not queued for review); if that also fails it appends a sha256-hashed, prev-linked JSON line (with last chain tip/seq) to `audit_fallback_path` (default `<db>.final_write_failures.jsonl`). Decision stays BLOCK; `govern()` never raises. Envelope gains `audit.final_write_trace`. Tests: `tests/test_audit_final_write_trace.py`. Limit: fallback file is hash-linked, not signed (tail truncation / full rewrite undetected). |
| **3DM solver errors never gated `govern()`** — the `3dm` step caught an exception, added note `3dm_solver_error:…` and left the decision **ALLOW**; a malformed result was never checked. | Fixed (`fix/3dm-error-feedback`, tighten-only, same shape as #31): `GovernedStack._3dm_failure_reason` returns `3dm_solver_error` on an exception, or `3dm_result_invalid:<field>` for a missing field, a non-finite or out-of-range `hit_imprint_reversed`, negative/non-integer `abs_S`/`abs_L`, or non-bool `in_L`; any of these → **BLOCK** (`error_code=GOV_INTERNAL`), recorded as `audit.qp_tightened`; since #36 the linked `stack_final` audit entry records the final BLOCK. A sampler miss (`in_L` False) is a result, not a failure. Runs after the ops layer, so a voucher cannot reopen it. Tests: `tests/test_stack_3dm_error_feedback.py`. |

## 0.4.4 — bug→fix pass

| Bug | Solution |
|-----|----------|
| **GOV_LATCH_CLOSED rarely set (LIVE)** — `control`/`3dm` with Haven2 transistor closed stayed ALLOW and only noted “solvers skipped”. | **BLOCK** with reason `transistor_closed` → `error_code=GOV_LATCH_CLOSED`. Query / mail / calendar / social unchanged (latch does not block those). |
| **Smuggled routing fields ignored (LIVE contracts)** — scan models used `extra="ignore"`, so `to`/`attendees`/… dropped silently. | `MailScanIntent` / `CalendarScanIntent` / `SocialScanIntent` (+ `parse_intent` / `validate_*_scan` / stack path) raise `IntentValidationError` / BLOCK `GOV_INTENT_INVALID` with `scan_intent_forbids:<key>`. `GovernIntent` general path stays tolerant. |
| **Adaptive Re overshoot (MATH / fluids)** — public `adaptive_re_update` was unclamped. | **Clamped is the default** (`adaptive_re_update` → clamped). Unclamped renamed/kept as `adaptive_re_update_unclamped` for regression only. |
| **OSQP PositionCBF not forward-invariant (SKETCH)** — demo surrogate barrier failed closed-loop invariance. | Replaced with a relative-degree-2 **HOCBF** so closed-loop tests `assertTrue(forward_invariant)`. Legacy surrogate kept as `SurrogatePositionCBFBroken` for regression. **Not** wired into live `govern()`. |

## 0.4.3 — concurrent audit hash-chain race

| Bug | Solution |
|-----|----------|
| Concurrent audit writers could race on hash-chain linking when timestamps were assigned outside the single-writer lock. | Assign monotonic timestamp **under** the audit write lock; soak test covers concurrent append + verify. |

## Audit-log truncation guard (fail closed)

| Bug | Solution |
|-----|----------|
| The signed SHA-256 hash chain could not detect a dropped **tail**: deleting the last N rows, deleting the per-key `audit.db`, or restoring an older copy left a chain that still verified, so decisions carried on as if nothing happened (pinned as a known limitation in `test_math_audit_hashchain.py`). | `AuditStorage` now keeps a **signed head anchor** `{seq, head_hash}` in a sidecar file `<db_path>.anchor` (outside the DB). After each committed append it is atomically advanced (temp file + `os.replace`), and only forward, and only when the previously anchored head is still at the same position in the chain. `verify_chain()` (run before every decision) returns `anchor_ok`/`anchor_reason`. A chain shorter than `seq`, a different hash at position `seq`, an anchor with a bad signature or unreadable contents, or an anchor deleted while the process is running sets `valid=False`, and `execute_governed_action` returns a terminal **BLOCK** with reason `audit_truncation:<reason>`. That BLOCK is never REVIEW, is never served from the decision cache, and no approval voucher can reopen it. A legacy DB with no anchor gets one on first open, but only if its chain verifies. Tests: `tests/test_audit_truncation_guard.py`. |

**Limits (by design, documented):**
- An attacker who controls both the log *and* the anchor file (for example, deletes both, or restores an old DB together with its old anchor) is not detected. The anchor is in a separate file, not on separate trust infrastructure. Stronger options would be to pin `seq/head_hash` externally (a WORM bucket, a transparency log, or a remote witness) or to hold the anchor where the DB writer cannot write.
- Deleting the anchor *and* truncating while the engine is stopped looks like a legacy DB on the next open, so it is re-bootstrapped and accepted. While the process is running, deleting the anchor is caught (`anchor_missing`).
- Anyone holding the signing key can forge an anchor. The anchor gives no more protection than the key.
- A crash between the DB commit and the anchor write leaves the anchor one entry behind. That is still sound, because it only guards a shorter prefix, so it is not flagged.
- The anchor binds the DB file's basename (`audit.db`), not its full path. Anchors for different keys are told apart by living next to their own DB. Copying another key's anchor that uses the same signing key and has a matching prefix is not detected.
- Recovery after a real incident is a deliberate operator step: restore the correct DB, or remove the anchor after investigating. Until then the guard keeps blocking.

## Audit rows: metadata and policy_reasons hashed and signed (hash body v2)

| Bug | Solution |
|-----|----------|
| The audit hash chain and RSA-PSS signature covered `{id, ts, decision, result, envelope, prev_hash, engine_version, environment_id}` only. The `metadata` and `policy_reasons` columns were outside the hash, so anyone with write access to `audit.db` could rewrite why a decision was made (reasons such as `pii:*`, `human_review:approved_via_voucher:*`, `qp_not_feasible:*`, and override links in metadata) and `verify_chain()` still passed. | New column `audit_log.hash_schema` (`INTEGER NOT NULL DEFAULT 1`; existing DBs get it with `ALTER TABLE`, so every legacy row is v1). Every new row is written as **v2**: `metadata` and `policy_reasons` are stored as canonical JSON (`sort_keys`, separators `,` `:`; `None` → `{}` / `[]`), and the hashed + signed body adds `hash_schema: 2` plus the exact stored text of both columns. The version is **never inferred from the row's content**. It is bound twice: (1) `hash_schema: 2` is inside the signed v2 body, so a v2 row relabelled 1 recomputes a different hash and its signature fails; (2) a signed cutover record (`audit_meta.hash_schema_cutover = {first_v2_id}`, written in the same transaction as the first v2 row) fixes positions: rows before it must be v1, it and every later row must be v2. An unknown or NULL `hash_schema`, a v2 row with a NULL metadata/policy_reasons, a missing/forged/moved cutover record while v2 rows exist, or a row whose version disagrees with the boundary are all marked broken (`valid=False`). The truncation anchor needs no change: it signs `head_hash`, which for v2 rows already covers both columns. Canonical JSON uses `allow_nan=False`: a NaN/Infinity in `metadata` or `policy_reasons` raises `ValueError` in `log_decision` before any SQL runs, and `execute_governed_action` turns that audit-write failure into **BLOCK** (`audit_log_unavailable`, `logged=False`); previously such values were stored and signed as nonstandard `NaN` text. `verify_chain()` marks a row broken on any `ValueError`/`KeyError`/`TypeError` from the hash body and keeps checking, so every bad row is reported. Tests: `tests/test_audit_sign_metadata.py` (including hard-coded known-answer vectors for the v1 and v2 body bytes and SHA-256). |

Limits:
- Legacy v1 rows (written before this change) stay unsigned for `metadata` / `policy_reasons`. Re-signing history would rewrite the chain; they are left as they were.
- `verification_score`, `risk_signal`, `anomaly_signal` and `trace_id` are still outside the hash (follow-up: hash body v3).
- A v1 writer (an old binary) appending to a migrated DB after the cutover produces rows that fail verification. This is deliberate (tighten-only): all writers must be upgraded together.
- A broken row still feeds `integrity_pressure` as before (it is not a terminal BLOCK on its own like `audit_truncation:*`); that existing engine behaviour is unchanged here.
- Anyone holding the signing key can forge rows and the cutover record, as before.
- The cutover boundary is a guard against old-format writers, not against key theft. Tail deletion is not detected by v2 hashing or the cutover; that is the #35 head anchor's job, within its own limits (above).

## Plain-mail bio gap (one shared mail bio check)

| Bug | Solution |
|-----|----------|
| **Plain mail had no bio check** — only `SealedMailAdapter` ran the bio seal. Plain `GovernedMail.check` / `require_allow`, the `ActionBus` `mail` channel and sidecar `channel=mail` sent subject + body straight to `govern()`, whose default mail policy ALLOWed bio-risky text (pinned in `test_sealed_mail.py` as `raw["decision"] == "ALLOW"`). Attachments were not accepted or scanned on any mail path. The sealed seal also only caught exact substrings, so case-preserving spacing / punctuation / full-width / zero-width / lookalike variants of an existing trigger phrase passed. | New `governed_stack/mail_bio.py` holds the **one** mail bio check (`mail_bio_check` + `mail_bio_check_async`). Plain `GovernedMail`, the sidecar mail path and `SealedMailAdapter.bio_seal` all call it; the judge is the bio channel's (`judge_bio_request`). It scans subject + body + attachment text (attachments are `str` or `{"text", "name"/"filename"}`; anything else → REVIEW `attachment_not_scannable`); To/Cc/From are never passed in. Tighten-only: a BLOCK/REVIEW is returned before `govern()` runs (so no approval voucher reaches it) and is audited with `enqueue_review=False` (digests and counts only, no text or addresses). Scanner exception → REVIEW `<prefix>:bio_seal_error`; timeout (`bio_timeout_s`, default judge timeout + 2 s) → REVIEW `<prefix>:bio_seal_timeout`; a malformed scanner result is never ALLOW. If the raw text is clean, the same judge also scores two mechanical normal forms (`canonical_forms`: NFKC, format-char removal, casefold, small Cyrillic/Greek lookalike map, dash/whitespace/punctuation folding); a denial there adds `<prefix>:bio_seal_normalized`. Tests: `tests/test_mail_bio_gap.py`. |

**Residuals (not fixed here):**
- Semantic paraphrase (reworded or word-reordered text) is only as good as the configured classifier; the default is the offline stub heuristic. Fully reversing word order of a block phrase is not caught.
- The lookalike map is a short explicit list, not the Unicode confusables table (UTS #39).
- The timeout stops waiting but cannot kill the worker thread; a hung classifier thread keeps running in the background.
- Binary attachments (PDF, images) are not text-extracted; they are REVIEW, not scanned. `SealedMailAdapter.propose_draft` has no attachment input.
- Sealed mail runs the shared check twice (its own seal, then plain `GovernedMail.check`): extra latency, no loosening.
- The bio/content scan does not look at recipients; recipient routing is enforced separately by the operator allowlist. #64: exact addresses only, fail closed (`sealed_mail_mcp` refuses to start, exit 2; the sidecar drafts endpoint returns `503` and `/ready` fails when `GOVERNANCE_DRAFT_ALLOWLIST` is empty or malformed). #66: any `*` is rejected, and the `deploy/no-creds` healthcheck probes `/ready`. Residual: the sidecar process still boots (`/health` stays 200), there are no `@domain` rules, and the dev opt-out (`…_ALLOW_ANY_RECIPIENT=1`) removes the restriction.

## Mail + bio channel: one normalising pipeline, strictest stage wins (combines #48 and #49)

| Bug | Solution |
|-----|----------|
| In #48 the normalised second look in `mail_bio.mail_bio_check` ran only when the raw judgement was ALLOW_CANDIDATE: a raw REVIEW skipped it, so a normalised BLOCK was lost (raw REVIEW + normalised BLOCK returned REVIEW). The normalisation lived only in mail, so `GovernedBio` / `channel=bio` judged the same variant differently. The structural phrase match was raw-substring only (#49 found spacing/punctuation variants slipping on every path). A bio REVIEW on plain mail skipped `govern()`, so it could soften a `govern()` BLOCK to REVIEW. Bytes attachments were REVIEW without being decoded; recipient display names were not scanned. | `bio_semantic_judge.judge_bio_request` is now THE pipeline for every caller (GovernedBio via `govern_bio_request`, sidecar bio, plain/bus/sidecar/sealed mail via `mail_bio_check`). It always runs every stage (raw, `canonical_1`, `canonical_2` from `bio_policy.canonical_forms`) and keeps the most severe (BLOCK > REVIEW > ALLOW_CANDIDATE; tie keeps raw); `BioJudgement.stage` / audit `stage` records which. `classify_bio` and the stub scorer's risk-raising cue lists use `bio_policy.phrase_hit` (raw, then `canonical_text`: NFKC, Cf removed, casefold, lookalikes, punctuation/space folded) — from #49. Plain mail: a bio REVIEW (clinical-only, scanner error, timeout) still calls `govern()` without a voucher, only as a floor: a `govern()` BLOCK makes it BLOCK (`mail:govern_floor_block`), an ALLOW never releases it. Bytes attachments are decoded strictly (UTF-16 with BOM, else UTF-8); undecodable, binary (control bytes) or >10 MiB content is REVIEW `attachment_not_scannable`, never a TypeError. Recipient addresses are never scanned; only `Name <addr>` display names (free text) are. Tests: `tests/test_mail_bio_combined.py`. |

Limits: the stage pipeline runs the semantic judge up to three times (the mail timeout default is scaled by the stage count). Clinical-only mail is REVIEW and, as before, not queued (no reviewer can approve mail into a send). Lookalike map is still a short explicit list (not UTS #39).

## Residual known issues

- `adaptive_re_update_unclamped` remains available and can overshoot by design (opt-in regression).
- TG Dedalus fluids smoke: incomplete without Dedalus / `sym_grad` (harness documents skip).


## Integrity — multi-tenant PEM + auth compare (sidecar)

| Bug | Solution |
|-----|----------|
| **Shared default PEM fallback** under multi-tenant + `REQUIRE=1` — missing `tenants/<id>/signing_key.pem` silently reused the process default key. | `_resolve_tenant_signing_key` raises `FileNotFoundError` (refusing shared default); `TenantRegistry.from_env` passes require and **preflight_stacks()** so failure is at start, not first `/v1/check`. |
| API-key / master-key string `==` | `hmac.compare_digest` on master and single-tenant equality checks. |
| Lazy tenant build vs `/ready` under require | `preflight_stacks()` eager-builds all tenants when require is set. |

## Integrity — Haven2 switch_times vs history_p_hat (0-based)

| Bug | Solution |
|-----|----------|
| Engine passed `t=t_before+1` into the latch, so `switch_times` were 1-based while `history_p_hat` was seeded at t=0 and `c_scores` / zeta used 0-based `arange` — same physical step got different `(t+1)^σ` weights (`Z_C` vs `Z_E`/`Z_R`). | Leave `TransistorLatch._t` alone (0-based); do not seed `history_p_hat`; regression asserts `history_p_hat[τ] ==` switched step’s `p_hat`. |

Full map: [UNIFIED_USEFUL.md](UNIFIED_USEFUL.md).

## Integrity — tool gate fail-closed (whole-intent scan, non-dict payload, rm flags)

| Bug | Solution |
|-----|----------|
| **Tool args unscanned** — generic intents dropped extra top-level keys (`cmd`, `argv`) before policy; JSON escaping hid `\t`/`\n` from `\s`, so `rm\t-rf /`, a second line, or an argv list ALLOWed. | `intent_to_govern_dict` keeps extra top-level keys for generic `GovernIntent`; `PolicyEngine.evaluate` also scans a normalised view of every string leaf (whitespace collapsed, per line + whole, string lists joined as argv). |
| **Split rm flags** — `rm -r -f /`, `--recursive --force` missed `tool_rm_rf_root`. | `_RM_RF_ANY`: any order/mix of `-r/-R/--recursive` + `-f/--force`, separate or combined. `rm file.txt` / `rm -f build.log` still ALLOW. |
| **#27 regression** — non-dict `payload` + prose alias (`body`/`summary`/`text`) was silently dropped → ALLOW. | `_fold_prose_scan_fields` raises `IntentValidationError` → BLOCK `GOV_INTENT_INVALID`. |
| String `payload` crashed `stack._govern_inner` (`AttributeError` on `.get`). | `govern()` BLOCKs any non-dict payload with `GOV_INTENT_INVALID`; difficulty lookup made type-safe. |
| **Review gaps** — `rm -r /` / `rm -r -I /` ALLOWed; `rm -rf -- /`, `'/'`, `"/"`, `/.` only REVIEWed; zero-width / fullwidth / quote / backslash tricks (`r\u200bm`, `ｒｍ`, `r''m`, `r\\m`) ALLOWed; tuple dict key raised `TypeError`; `rm -rf /home/me/proj/dist` false-positive BLOCK. | Root rule needs only recursive (`_RM_R_ANY`), accepts `--`/`/.`/`..`; scan text is NFKC-folded, Cf-stripped, plus a quote/backslash-stripped shell view (dict keys scanned too); `GovernedTool.check` BLOCKs non-str keys with `GOV_INTENT_INVALID`; root = system dir or one level below (deeper → REVIEW). Also BLOCK `find / … -delete`/`-exec rm -r` and `base64 -d … \| sh`. |

## Integrity — agent could hold raw provider credentials (gate bypass)

| Bug | Solution |
|-----|----------|
| **Nothing kept provider credentials out of the agent** — sealed connectors and `lint_no_bypass.py` only constrain code that chooses to use them; an agent process with a Gmail token (env, file, mounted secret, keychain, or arriving later) or a network route to providers can skip every gate. The lint is static and dodged by `os.environ[name]` / `getattr`. | **Boundary (enforcing, deployment):** `deploy/no-creds/docker-compose.yml` — agent on its own UID, no secrets, `internal: true` network, internet only via a default-deny allowlist proxy; sidecar on a Unix socket with no network (`create_unix_server`, `run_sidecar.py --unix-socket`); only the relay (now #41's `mail_relay`, split mode; `provider_relay` removed in feat/agent-boundary) mounts the provider secret and has egress. **Tripwires (detect only):** `credential_boundary` self-test (env by name + value shape, env-pointed files, known credential files, mounted secret dirs, keychains, provider reachability direct + via proxy; `require_clean` / CLI refuse to start; `BoundaryWatch` for later arrivals); lint docstring relabelled TRIPWIRE. Compose parsed + invariant-tested; run by hand with `docker compose up` + `tests/boundary/check_agent_boundary.py` (CI job held back pending review; feat/agent-boundary), which also closed spool forgery (sidecar writes the spool; seal row + one-use ALLOW claim) and the audit key in the agent container. Tests: `tests/test_credential_boundary.py`. See [NO_RAW_CREDENTIALS.md](NO_RAW_CREDENTIALS.md). |

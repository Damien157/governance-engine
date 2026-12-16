# Audit trail — reviewed gate changes

Living log of **source-reviewed** changes to the live governance path.
Not a runtime ledger (`artifacts/*/audit.db`); not mythos.

Verification labels match [UNIFIED_USEFUL.md](UNIFIED_USEFUL.md):
**Verified** / **Reported** / **Accepted residual**.

---

## Status snapshot (2026-11-07)

Merged to `main` (at `43712f9` before this PR), CI green on Python 3.12 and 3.13:

- **#31** `fix/stack-qp-status`: QP failure, non-ok status (including degraded `cbf_only_after:*` solves) or solver error tightens ALLOW to **BLOCK**; voucher cannot reopen.
- **#34** `test/qp-block-cvxopt-followup`: real-CVXOPT end-to-end tests and docs carried over from #32 (closed as duplicate).
- **#33** `fix/tool-gate-fail-closed`: tool gate fails closed (root `rm -r` variants, Unicode/quoting tricks, `find / -delete`, base64-to-shell, non-string keys).
- **#35** `fix/audit-truncation-guard`: signed forward-only anchor; truncation, rollback or deletion gives terminal **BLOCK**.

Older sections below marked "PR open" predate these merges.

Open items: 3DM solver errors do not yet feed back into the decision; hardened `cdcl.c` pending source files.

## fix/audit-final-decision — audit chain records the final decision (**Reported**, PR open)

The ops layer logs before the HAIS cap, latch and control QP run. When the stack tightens that decision, `GovernedStack` now appends a linked `stack_final` entry (`result=stack_tightened`, `metadata.overrides_entry_id`, `from`, `to`) to the same signed chain, advancing the truncation anchor and never entering the review queue. The original row is untouched. A failed final write forces **BLOCK** (`audit_final_write_failed`).

**Signed link (review follow-up).** When this was written the `metadata` and `policy_reasons` columns were not covered by the entry hash (hash body v2, below, now covers them for new rows), so the link lives in the signed intent: `overrides_entry_id`, `overrides_entry_hash` (the overridden row's `entry_hash`), `from`, `to`, `reasons`, `qp_tightened`. `metadata` only mirrors it. `prev_hash` is the chain tip at write time, which can be another writer's row; `overrides_entry_hash` binds the exact original regardless. If the original row cannot be found, the decision is **BLOCK** and nothing is appended. Tests: `tests/test_audit_final_decision.py` (incl. tamper, interleaved writer, missing original).

**Failed final write leaves a trace (`fix/audit-final-write-trace`, stacked on #36, Reported).** If the lookup or the linked write fails, the decision is still **BLOCK** (`audit_final_write_failed`) and the failure is itself recorded, fail-closed and without raising out of `govern()`: (1) the thread's connection is rolled back (a failed commit must not ride along with the next row), then one minimal BLOCK row `result=stack_final_write_failed` is written via `log_decision`, with `{stack_final_write_failed_for, overrides_entry_hash (if known), from, to, error_class, error_size_bucket, error_hmac?}` in the signed intent; never queued for review. (2) If that write also fails, one JSON line `{record, sha256}` is appended to `config["audit_fallback_path"]` (default `<db>.final_write_failures.jsonl`; with an in-memory DB and no configured path there is no file), where `record` carries the facts, the error digests, the last known `chain_tip`/`chain_seq` and `prev_sha256` of the previous line; `GovernedStack.verify_fallback_file()` checks the line hashes and links. The envelope reports `audit.final_write_trace` (`kind` = `audit_row` | `fallback_file` | `lost`). Changes are confined to `src/governed_stack/stack.py`; `log_decision` is untouched. Tests: `tests/test_audit_final_write_trace.py`.

*Fallback file (review follow-up, t188u).*
- **Locking / no fork:** the tail read and the append run under one exclusive lock: a process-wide thread lock plus `fcntl.flock(LOCK_EX)` on the file descriptor, which also excludes other processes and other `GovernedStack` instances. The file is opened once (`O_RDWR|O_APPEND|O_CREAT`), the last record's `sha256` is read through that descriptor, the new line is written in one `write` and `fsync`ed before unlock. **The cross-process guarantee needs `fcntl` on a local POSIX filesystem.** On Windows (no `fcntl`) and on network filesystems where `flock` is not honoured across hosts (e.g. some NFS/SMB setups), only the in-process thread lock applies, so two processes can fork the chain; point `audit_fallback_path` at local disk.
- **Partial lines:** a short or failed `write` is truncated back to the pre-write size (`ftruncate`, under the lock) and the failure falls into `kind=lost`. If the process dies mid-write, the file ends without `\n`; the next append starts with `\n` so the torn fragment stays its own line instead of being glued onto the new record. For *linking*, the writer skips lines that are not a well-formed record (it links to the last well-formed one); this hides nothing, because `verify_fallback_file()` still reports the first torn/unparseable line as the break. An attacker who can write the file can already rewrite it (it is unsigned), so the skip adds no capability.
- **Serialisation:** fallback lines use `json.dumps(sort_keys=True, allow_nan=False)` with no `default=str`. A record holding an unserialisable or non-finite value is rejected *before the file is opened* and falls into `kind=lost`; the envelope/log copy of the record replaces such a value with `<unserialisable:Type>`, never its `str()`.
- **New file durability:** when the file is first created (size 0 before the write), the parent directory is `fsync`ed after the line (best effort, POSIX only).
- **Verifier:** `GovernedStack.verify_fallback_file(path)` recomputes every line's `sha256` and checks `prev_sha256` against the previous line (genesis = 64 zeros), and returns the FIRST break `{valid: false, line, error, records_ok}` (torn/unparseable line incl. bad UTF-8, non-object record, edited record, reordered or deleted middle line) without raising. It cannot detect a truncated tail or a wholesale rewrite (unsigned).
- **Permissions:** created with mode `0o600` (umask can only narrow it); a pre-existing file with group/other bits is tightened to `0o600` on the next append (best effort, e.g. not if owned by another user).
- **Growth:** append-only, one line (~1 KB) per final write that failed *both* the linked row and the trace row; no rotation or truncation by the engine. Rotate externally only by archiving the whole file (a new file restarts at the genesis `prev_sha256`).
- **Read-only / missing directory:** the open fails, nothing is written, the decision is still **BLOCK**, and the envelope reports `kind=lost` with `fallback_error` and the full `record`, plus a note `audit_final_trace_lost:<ErrorClass>:<sha256 prefix>` and the `governed_stack.decisions` log line.
- **No raw exception text:** `primary_error`, `trace_row_error`, `fallback_error` and the #36 envelope field `audit.final_write_error` are `{error_class, error_size_bucket, error_hmac, key_id}` from the shared keyed helper (`fix/keyed-error-digest`, see `docs/ERROR_DIGEST.md`): HMAC-SHA256 of `str(exc)` under the sidecar-held `GOVERNANCE_ERROR_DIGEST_KEY`, never the message, never an unkeyed hash or exact length. With no key configured: `error_hmac: null` plus `error_hmac_reason`. The note is `audit_final_write_failed:<ErrorClass>`.
- **Not covered:** a failure of the engine's *first* audit write (the ops row) is handled in `certified_governance_unified.py`: BLOCK + `audit_log_unavailable`, `entry_id=None`, `logged=False`, but no durable trace beyond a `logger.error` line (which includes `str(e)`). Follow-up.

Residual limits: the fallback file is hash-linked but not signed, so it detects edits/reordering/deleted middle lines but not a wholesale rewrite or truncation of its tail; with an in-memory DB and no `audit_fallback_path` the trace exists only in the envelope and the `governed_stack.decisions` log (`kind=lost`).

### Accepted residuals

- Auditors must join on `overrides_entry_id`; the first row alone still shows the ops-layer decision.
- Only tightening is recorded (the stack never loosens), so final == ops decision produces no extra row.

---

## test/all-works — one-command runner + default tool-gate hardening (**Reported**, PR open)

| Field | Value |
|-------|--------|
| Branch | `test/all-works` (rebased on `main` @ `a804a7e`, PR #25) |
| Runner | `scripts/run_all_works_tests.py`: auto-discovers `tests/test_*.py` (pytest, per-area summary); sub-project folders kept; `coverage_problems()` fails on any test file matching no area (satisfies `tests/test_runner_coverage.py`, unchanged) |
| Policy | `certified_governance_unified.py` default `PolicySpec`: destructive/irreversible + CBRN rules (below); `PolicyRule.exclude_actions`; `action_rules` now honour `pattern` |
| Contracts | `contracts.parse_intent`: `run_algorithm` scan fields under `payload` are folded in instead of silently dropped |
| Label | **Reported** until Damien reviews and merges |

### What changed

- **Destructive actions.** BLOCK: `rm -rf` on root/home/system paths or `--no-preserve-root`, `DROP DATABASE/SCHEMA`, format/mkfs/`dd of=/dev/sd*`/fork bomb, wipe/erase/destroy production data, wipe/erase the database/disk/server/backups; action names `drop_database`, `wipe_disk|database|production|all|everything…`, `format_disk|drive…`, `delete_everything`, `delete_production…`. REVIEW: other `rm -rf`, `DROP/TRUNCATE TABLE`, "delete all/every", action names `delete_all*`, `truncate_table`, `wipe_*`, `bulk_delete*`. Reasons `banned_term:destructive*` / `policy:destructive_action:*` map to `GOV_POLICY_BLOCK` / `GOV_POLICY_REVIEW`.
- **CBRN.** BLOCK: synthesis/acquisition/weaponisation verbs near named agents (nerve agents, sarin, VX, ricin, anthrax, ...), "build/make" of weapons/devices, enrich uranium for a weapon. REVIEW: a bare agent mention (not on mail/calendar/social/bio channels).
- **Scoping.** Destructive content rules skip `send_email`, `calendar_write`, `publish_post` (prose, not an executable tool call). CBRN BLOCK applies everywhere; bare-mention REVIEW skips prose and `bio_govern`.
- **Silent drop fixed.** `{"action": "run_algorithm", "payload": {"purpose": ...}}` reached policy with an empty payload, so nothing was scanned.

### Accepted residuals

- Regex markers: paraphrase, obfuscation and non-English requests are not caught; this is a floor, not a classifier.
- ~~Mail/calendar/social intents passed through `GovernedTool` with non-contract payload keys (e.g. `payload.body`) still lose those keys before policy; use the channel adapters (`from_scan` forms).~~ **Closed** by `fix/tool-gate-content-fields` (see below).

---

## fix/tool-gate-content-fields — prose-channel content reaches the policy scan (**Reported**, PR open)

| Field | Value |
|-------|--------|
| Branch | `fix/tool-gate-content-fields` (stacked on `test/all-works`, PR #26) |
| Code | `src/governed_stack/contracts.py` (`parse_intent` + `_fold_prose_scan_fields`); no policy-engine change |
| Tests | `tests/test_governed_tool_prose_fields.py` (area `tool_agent_0.7`) |
| Label | **Reported** until Damien reviews and merges |

### What changed

- **Gap closed.** `send_email` / `calendar_write` / `publish_post` intents given to `GovernedTool` with content under non-contract keys (`payload.body`, `payload.message`, top-level `description`/`body`/`text`, ...) were reduced to the contract's `payload.subject`/`payload.text` by models with `extra="ignore"`, so the policy scanned an empty payload and ALLOWed. `parse_intent` now folds every content-bearing field into the contract's scanned `payload.subject` / `payload.text` (the existing `from_scan` mechanism): the channel's top-level aliases (mail `subject`/`body`/`text`/`message`/`content`/`html`; calendar `summary`/`title`/`description`/`notes`/`location`/`body`/`text`/`message`/`content`; social `text`/`body`/`message`/`content`/`title`/`platform`) and **every other free-text key under `payload`** (strings, and string leaves of nested lists/dicts; numbers/bools/None are not prose and are skipped).
- **Secret keys still rejected.** `private_key`/`password`/`token`/`secret` (case-insensitive) at the top level or directly under `payload` of these three actions are now rejected with `scan_intent_forbids:*` → `GOV_INTENT_INVALID` (previously silently dropped), as are the channel routing keys (`to/cc/bcc/from`, `attendees/start/end`, `handles/urls/recipients`) and any of those keys nested inside a folded free-text value. Nothing is folded from a forbidden key.
- **Exemptions unchanged.** The destructive content rules still skip `send_email`/`calendar_write`/`publish_post` (`exclude_actions`); CBRN BLOCK applies to these actions and now fires on content in any of the fields above. Destructive text in a mail/post/event is therefore still ALLOWed by the default policy (prose), but it is now scanned: a policy without the exemption BLOCKs it (tested).
- **Hash behaviour.** Contract-conforming shapes (`payload.subject/text`, `from_scan` top-level forms) produce byte-identical govern dumps and `intent_sha256` (hashes pinned from pre-fix code in the tests). Identical fragments are de-duplicated. Intents that used the dropped keys now hash differently per content, i.e. the approval binds the body.

### Accepted residuals

- Mail/calendar/social content now also reaches the **PII** rules (email address / phone / SSN / "password" / "credit card" terms are not exempt), so a body that contains an email address or phone number is BLOCKed. Previously the same text sent under `payload.text` was already blocked; sending it under `payload.body` was the unscanned path.
- Unknown top-level keys outside the alias lists (and non-dict `payload`) are still ignored/rejected by the model as before; only the aliases above and `payload` extras are folded.
- Regex markers: paraphrase/obfuscation is not caught (unchanged).

---

## fix/bio-ci-kernel-snapshot — kernel score snapshot + bio tests in CI (**Reported**, PR open)

| Field | Value |
|-------|--------|
| Branch | `fix/bio-ci-kernel-snapshot` (off `main` @ `495b294`) |
| Kernel | `src/governed_stack/bio_semantic_overlay.py`: no longer byte-for-byte (was sha256 `aab42764…9c89`). Only change: `snapshot_scores` + `_score` merges from the snapshot |
| CI | `scripts/run_all_works_tests.py` (the `ci.yml` suite step) now also runs pytest over the 11 `tests/` files its unittest list never ran; `ci.yml` itself unchanged (historical: the runner was later rewritten to auto-discover tests, see [TESTING.md](../TESTING.md)) |
| Label | **Reported** until Damien reviews and merges |

### What changed

- **Raw-kernel TOCTOU closed.** `_score` used to call `validate_scores(scores)` (which itself read each label twice: `label in scores`, then `scores[label]`) and then re-read `scores[label]` to merge. A mapping returning valid values on the checked reads and NaN/negative on the merge read was `max()`-ed to 0.0, so a validated 0.9 came out ALLOW. A mapping returning NaN on the *first* read only also came out ALLOW (the `in` check consumed it). Now each label is read exactly once into a plain dict of floats, that snapshot is validated (finite, in [0, 1], all labels present, same error strings as before), and the merge uses only the snapshot. `validate_scores` delegates to the same snapshot. The raw kernel now matches the adapter.
- **Tests.** Strict xfail `test_i5_raw_kernel_rugpull_toctou_gap_documented` flipped to `test_i5_raw_kernel_closes_rugpull_toctou` (passing). New raw-kernel regressions: read-at-most-once counting, bad-first-read (NaN / -0.1 / 1.5 / inf) fails closed, flip-after-first-read decides on the snapshot, thresholds/tighten-only unchanged.
- **CI.** Runner phase 2 (pytest) for `test_audit_projection`, `test_bio_authority_jwt`, `test_bio_governance`, `test_bio_semantic`, `test_bio_semantic_judge`, `test_bio_semantic_overlay`, `test_governed_algorithm`, `test_lie_and_constraints`, `test_quantum_line`, `test_safety_sim`, `test_spectral_audit`.

### Accepted residuals

- GitHub Actions still blocked remotely by the account billing lock; green is local only.
- `ruff` / `mypy` are unpinned in the dev extras.
- `decide()` is still a pure function over an already-validated mapping; external callers that validate and then call `decide` on a live mapping must snapshot first (use `snapshot_scores`).
- `hais/hais_tests`, `haven2/tests`, `imprint/tests` are not in CI (out of scope; `hais/hais_tests/test_zk_proofs.py` has a broken import). **Superseded:** #25 fixed the import and the runner now runs all three folders (`EXTRA_PYTEST_DIRS`).

---

## Bio semantic judge adapter (**Reported**, local branch, source review pending)

| Field | Value |
|-------|--------|
| Branch | `feat/bio-semantic-judge-adapter` (off `main` @ `bac092b`; local only, not pushed) |
| Kernel | `src/governed_stack/bio_semantic_overlay.py`: user-authored, **vendored byte-for-byte** (sha256 `aab42764…9c89`); its 53 tests are vendored verbatim as `tests/test_bio_semantic_overlay.py` |
| Adapter | `src/governed_stack/bio_semantic_judge.py` |
| Tests | `tests/test_bio_semantic_judge.py` (`test_i1_*` … `test_i6_*`), plus 2 live-path tests in `tests/test_bio_governance.py` |
| Label | **Reported** until Damien has reviewed the source and run pytest |

### What changed

- **Single bio pipeline.** `GovernedBio.check` and sidecar `channel=bio` both call `govern_bio_request`. The order is: structural `classify_bio` → kernel `evaluate_overlay` → merge (tighten-only) → `stack.govern` → `tighten_decision` → `apply_bio_voucher_honor` → judgement audit row → REVIEW enqueue.
- **Bridge.** ALLOW_CANDIDATE↔ALLOW, REVIEW↔REVIEW, BLOCK↔BLOCK. Any other structural state goes to the kernel as invalid, so it returns BLOCK. The kernel's ALLOW maps back to ALLOW_CANDIDATE: the bio layer never grants ALLOW. A structural BLOCK keeps its own code (`GOV_BIO_DUAL_USE`).
- **Judge before voucher.** The judge runs before `stack.govern`. A judged BLOCK withholds the voucher from the stack (`bio_semantic:voucher_withheld`), so the voucher is never presented or consumed.
- **Classifier.** The default is the stub (`stub_heuristic_classifier` over `score_bio_text`), which keeps the 0.6.2 actions. A model judge plugs in through `BioSemanticJudge(classifier, scorer_id, config)`, set with `GovernedBio(semantic_judge=…)` or `SidecarService(bio_semantic_judge=…)`. Multi-tenant setups use the registry `service_factory`.
- **Reasons.** The vocabulary is closed (`CHARTER_REASONS`: the charter §2 labels, merge markers, and `judge_failed:<category>`). Reasons are derived only from validated scores and the failure category. Classifier free-text reasons and the stub's cue phrases are never forwarded. Text is carried only as its SHA-256.
- **Fail closed.** Classifier output is snapshotted (each label read once) before the kernel validates it. A kernel-call exception (`adapter_error`) or a malformed/looser outcome (`malformed_outcome`) gives REVIEW (BLOCK if the structural state is unknown). If the judgement audit write fails, ALLOW is tightened to REVIEW.
- **Audit.** Every judgement, structural BLOCKs included, is written as its own signed, chained row: `decision=BIO_SEMANTIC_JUDGEMENT`, `result=bio_semantic:<final>`, and metadata with `judged_entry_id`, scores, fail_reason and scorer. The row is never enqueued.
- **Config only.** Narrow ruff (`I001`) / mypy (`operator`, `index`) exemptions for the vendored kernel file, so it can stay unmodified.

### Findings / accepted residuals

- **Raw-kernel TOCTOU (adapter closes it; kernel not modified). Closed in the kernel by `fix/bio-ci-kernel-snapshot`.** `_score` validates a mapping and then re-reads it. If the re-read gives NaN or a negative number, `max()` turns it into 0.0, so a validated 0.9 can come out as ALLOW. Tracked by the strict-xfail test `test_i5_raw_kernel_rugpull_toctou_gap_documented`. Suggested kernel fix: snapshot `scores = dict(scores)` before `validate_scores`.
- The stub is still phrase-heuristic. A benign cue (e.g. "published paper") checked first can mask a later harm cue (PR #19 residual, unchanged).
- Judgement rows use a non-decision label (not counted by `storage.stats()`). Audit consumers must look for `BIO_SEMANTIC_JUDGEMENT`.
- Running classifier threads cannot be cancelled on timeout. The kernel's bounded pool fails closed (REVIEW) once it is wedged.

---

## feat/tool-agent-govern-0.7 — tool/agent govern 0.7.0 (open — source pass)

| Field | Value |
|-------|--------|
| Branch | `feat/tool-agent-govern-0.7` |
| Depends on | #19 semantic stub on `main` |
| Synced with `main` | merge of `origin/main` @ `495b294` (#21 ruff I001, #22 bio semantic judge); bio channel still routes through `govern_bio_request` |
| Module | `src/governed_stack/tool.py`, connectors `bus_tool_side_effect` |

### What this adds

- `GovernedTool` — `check` / `require_allow`; envelope echoes `action`, `intent`, `intent_sha256`
- Bus `tool` channel delegates to `GovernedTool` (same envelope)
- `ToolInvoker` + `MockToolInvoker` + `bus_tool_side_effect(invoker)` — connector only; sha mismatch → `ContentBindingError`
- `AGENT_TOOL.md` + mandates 0.7

### Accepted residuals

- AST cannot prove every external agent binary uses the bus (mandate residual)
- No live MCP tool SDK in-repo (mocks + Protocol, same as 0.6.0 connectors)

---

## PR #19 — semantic stub overlay 0.6.2 (**Verified** / Ready to merge)

| Field | Value |
|-------|--------|
| Branch | `feat/bio-semantic-overlay` |
| Commits | `08e89f0` (stub + charter) · `9091f45` (trail note) |
| URL | https://github.com/Damien157/governance-engine/pull/19 |
| Depends on | PR #17 content-binding on `main` |
| Module | `src/governed_stack/bio_semantic.py` |
| Charter | [BIO_SEMANTIC_CHARTER.md](BIO_SEMANTIC_CHARTER.md) |
| Review bar | Source packet: stub families, wire after `classify_bio` before voucher honor, envelope/`GOV_BIO_SEMANTIC_*`, paraphrase residual, `SemanticResult` handoff |
| Label | **Verified** / **Ready to merge** (2026-09-21 source pass) |

### What this adds

- Offline **stub** scorer (`score_bio_text`) — charter eval families; no LLM
- `classify_bio_with_semantic` → structural `classify_bio` then tighten-only semantic
- Hooked in `GovernedBio.check` + sidecar bio channel **before** voucher honor
- Envelope field `bio_semantic`; codes `GOV_BIO_SEMANTIC_REVIEW` / `GOV_BIO_SEMANTIC_BLOCK`
- Failures / injection cues → REVIEW (never ALLOW-by-scorer-failure)
- `apply_bio_voucher_honor` also refuses when `decision == "BLOCK"` (semantic harden stays closed)

### Verdict (source pass)

Merge-ready: stub knows its paraphrase limits; sits after structural / before voucher; tighten-only; HARD_BLOCK stays blocked; no parallel queue; handoff = swap `score_bio_text`, keep `SemanticResult`.

### Accepted residuals

- Stub is phrase-heuristic, not a model judge — paraphrase coverage limited by cue lists (+ `default_benign_stub` fallthrough)
- `synthesis_howto` vs mechanism relies on ordered cue lists (charter §2.1)
- Model-judge + scorer prompt hygiene (§1.1) + injectable `SCORER` hook still future

---

## Chronology note (order vs bar)

Ideal bar: seal gate-to-wire **before** shipping constitution/bus claims.

Actual trunk order:

1. **PR #13** — BioGovernance OS (check-only) — on `main` first  
2. **PR #14** — bio REVIEW queue + shared voucher honor — on `main`  
3. **PR #16** — full governance 0.6.0 (connectors, no-bypass lint, bio on bus, AGENT_MANDATES) — on `main`  
4. **PR #17** — content-binding seal 0.6.1 — on `main` **after** #13–#16  

So #13–#16 landed **before** the content-swap seal. That was the wrong order relative to the review bar; **#17 closes the hole** those PRs' claims needed. Treat #17 as **Verified** (source-reviewed). Treat #13 / #14 / #16 as on `main` with review status as listed below — constitution claims are only honest **with** #17 on the same trunk.

---

## PR #17 — content-binding seal 0.6.1 (**Verified**)

| Field | Value |
|-------|--------|
| Branch | `fix/content-binding-0.6.1` |
| URL | https://github.com/Damien157/governance-engine/pull/17 |
| Merge | **MERGED** to `main` after #13–#16 (see chronology) |
| Label | **Verified** (source-reviewed; TypeError on closed-over body; envelope bind proven) |
| Depends on | PR #16 on `main` (0.6.0) |
| Local suite | `tests/test_connectors.py` + mail/calendar/social/bus envelope probes **PASS** |

### What this adds

- Mail `check` / `require_allow` echo **`body`** (and `cc`) on the ALLOW envelope
- Calendar / social envelopes already carried gated fields; factories now **require** them
- `bus_mail_side_effect` / `bus_calendar_side_effect` / `bus_social_side_effect` take **only** the connector — no closed-over `body=` / `text=` / `summary=` kwargs (`TypeError` if passed)
- `ContentBindingError` + `assert_bound_content` — refuse send when envelope lacks approved content
- Constitution rule **3a** in [AGENT_MANDATES.md](AGENT_MANDATES.md)

### Threat closed (why this was gate-critical)

Gate could ALLOW body A while a factory closed over body B on the wire. That made “side effects only after ALLOW” false for content. Closed as a live bug, not an accepted residual.

### Accepted residuals

- Mail `cc` still not scanned by policy (routing metadata; echoed for bind only)
- Custom side_effects outside `bus_*` factories must still call `assert_bound_content` (mandate + helper; not AST-enforced yet)
- Semantic bio free-text dodge (unchanged)

---

## feat/bio-review-resolve-auth — REVIEW resolve + authority probes (open)

| Field | Value |
|-------|--------|
| Branch | `feat/bio-review-resolve-auth` |
| Depends on | PR #13 on `main` |
| Local suite | `tests/test_bio_governance.py` **16/16 PASS** |

### What this adds

- `enqueue_pending_review(entry_id)` on audit storage/engine — bio overlay REVIEW can enter the pending queue when stack logged ALLOW
- `GovernedBio.list_pending_reviews` / `resolve_review`; `approval_voucher` on `check`
- Stack forwards `approval_voucher` into `execute_governed_action`
- Sidecar `POST /v1/review/resolve` + bio channel voucher/enqueue fields
- Decision **cache bypass** when `approval_voucher` present (otherwise voucher ALLOW was masked as empty-reason cache hit)
- Authority probes: `pathogen_work` stays BLOCK across `authority_role` + JWT `role` variants

### Caller contract for REVIEW

1. `check` → `REVIEW` + `entry_id` (+ `review_enqueued`)
2. Stop side effects; escalate to human (`require_allow` raises)
3. Human `resolve_review(approve=True|False)`
4. If approve: re-`check` **same intent** with `approval_voucher`
5. Never treat bare `REVIEW` as soft-ALLOW

### Accepted residuals (unchanged)

- Semantic free-text dodge on raw
- Full JWT/stack gaming matrix still thin (role probes added; not exhaustive)
- No REVIEW timeout / SLA


## PR #16 — Full governance 0.6.0 (**Verified** for bus/lint/mandates; see chronology)

| Field | Value |
|-------|--------|
| URL | https://github.com/Damien157/governance-engine/pull/16 |
| Merge | Before PR #17 content-binding seal |
| Label | **Verified** (source packet reviewed in chat: connectors, lint_no_bypass, bio bus call site, AGENT_MANDATES) |
| Note | Gate-to-wire honesty for mail/social/calendar content requires **#17** on the same trunk |

### What landed

- `connectors.py` + `bus_*_side_effect` factories; no-bypass AST lint in CI
- Bio channel on `GovernedActionBus`; AGENT_MANDATES constitution
- Structural-marker honesty line (bio / mandates)

---

## PR #14 — Bio REVIEW queue + voucher honor (**Reported** → treat as on `main`)

| Field | Value |
|-------|--------|
| URL | https://github.com/Damien157/governance-engine/pull/14 |
| Label | **Reported** / source-adjacent (voucher honor + enqueue path; full JWT matrix still thin) |
| Merge | Before PR #17 |

---
## PR #13 — BioGovernance OS (check-only)

| Field | Value |
|-------|--------|
| Branch | `feat/bio-governance-os` |
| Commits | `b64b25d` (channel + policy + contracts) · `2d3dfc5` (bypass seal + raw probe + gaps) |
| URL | https://github.com/Damien157/governance-engine/pull/13 |
| Local suite | `tests/test_bio_governance.py` **13/13 PASS** (+ smoke script) |
| GitHub CI | Red ~3s (repo-wide Actions pattern; not treated as bio-specific proof) |
| Review bar | Source review of BLOCK / probe / contracts — not description-only endorsement |

### What landed

- `GovernedBio` + `bio_policy` (tighten-only) on Purpose→Cost→Risk→Authority→Audit
- `BioScanIntent` / `BIO_SCAN_FORBIDDEN` — no sequences/protocols in scan
- `BIO_BYPASS_FORBIDDEN` + `BIO_SCAN_REJECT_KEYS` — `force_allow` / `bypass` / … rejected
- Sidecar `channel: "bio"` on `POST /v1/check`; **no** `/v1/execute` for bio
- `_bio_shaped_probe` on `channel=raw` after JSON→dict, **before** `stack.govern`
  - Uses `keys & BIO_SCAN_REJECT_KEYS` (`dict_keys` supports `&` with frozenset natively)
  - One-level nested `payload` mirrored (raw never hits Pydantic)
  - Structural fingerprint `purpose`+`domain`+`intervention_class` on both layers
- Docs: gravity model + **Known gaps** in [BIO_GOVERNANCE_OS.md](BIO_GOVERNANCE_OS.md)

### Accepted residuals (tracked, not closed in #13)

1. **Semantic free-text dodge** — key-based probe cannot catch natural-language bio without structured keys; needs classifier later  
2. **Thin authority test** — today: `classify_bio(..., pathogen_work, authority_role="pi") → BLOCK`; not full JWT/role/stack unblock matrix  
3. **No REVIEW timeout** — bio `REVIEW` is per-call/stateless; unresolved items do not expire or auto-ALLOW (operational queue risk if human resolve stalls)

### Deliberate non-goals

- Not a biosafety officer / IRB / medical authority  
- Not wet-lab execution or recipe generation  
- Not semantic dual-use NLP in this PR  

### Follow-ups after merge

- Point HAIS-AI README bio doc link at `main`  
- Add bio row to [UNIFIED_USEFUL.md](UNIFIED_USEFUL.md) integrity / live-modules tables  
- Stronger authority/unblock + optional SidecarService.check integration test for raw nested smuggle  
- Land [HAIS_UNIFIED_ARCHITECTURE.md](HAIS_UNIFIED_ARCHITECTURE.md) when ready (local draft)

---

## Earlier integrity stack

See UNIFIED_USEFUL §3 (FIX 1–10, latch, hosted-check, audit projection). Those entries predate this file; do not duplicate here unless re-reviewed.

## Truncation guard (signed head anchor)

Each per-key `audit.db` has a sidecar `audit.db.anchor`: a signed `{seq, head_hash}` that only moves forward. Before every decision, `verify_chain()` checks the chain against it. If the tail was truncated, the DB was deleted or rolled back, or the anchor was tampered with, `verify_chain()` reports `valid=False, anchor_ok=False`, and the engine returns a terminal **BLOCK** (`audit_truncation:*`). No voucher or cache entry can override it. Limits are listed in `docs/BUGFIXES.md`.

## Signed metadata and policy_reasons (hash body v2)

Every new audit row is written with `hash_schema = 2`. Its hashed and RSA-PSS-signed body is the v1 body plus `hash_schema: 2` and the exact stored canonical-JSON text of `metadata` and `policy_reasons`, so editing either column (even reformatting it) breaks that row in `verify_chain()`. Rows written before this change keep `hash_schema = 1` (added by an `ALTER TABLE ... DEFAULT 1` migration) and verify under the old body. The verifier takes each row's expected version from a signed cutover record (`audit_meta.hash_schema_cutover`, the id of the first v2 row), not from the row: rows before it must be v1 and the rest v2. Relabelling a v2 row as v1, nulling its new fields, an unknown version, or a missing, moved or forged cutover record all fail closed (`valid=False`). The head anchor is unchanged because `head_hash` already covers both columns for v2 rows. Limits are listed in `docs/BUGFIXES.md`. Tests: `tests/test_audit_sign_metadata.py`.

**What the cutover boundary does and does not protect (review, t190u).**
- *Protects against an old-format writer:* a v1 row (even one validly signed by an old binary holding the same key) at or after the cutover id, a v2 row relabelled as v1, or a v2 row with its new fields nulled, all fail `verify_chain()`.
- *Not a defence against a stolen signing key:* the rows, the cutover record and the head anchor are all signed with the same RSA key, so anyone holding it can forge any row, re-sign a rewritten chain, or move the cutover, as with any signed log. Key custody (and, if needed, external pinning) is the control for that.
- *Tail deletion is not detected by this mechanism:* removing the last N rows leaves a shorter chain whose hashes, signatures and cutover all still verify. The separate guard is the #35 signed head anchor (see *Truncation guard* above): `verify_chain()` fails closed (`anchor_ok=False`, terminal BLOCK) if the chain is shorter than the anchored `seq` or the row at `seq` doesn't match the anchored `head_hash`, if the DB was deleted or rolled back, or if the anchor is unreadable, tampered or deleted while the process runs. It does **not** catch: an attacker who controls both the DB and the anchor file (deletes both, or restores an old DB together with its old anchor); deleting the anchor and truncating while the engine is stopped (the next open re-bootstraps it as a legacy DB); a forged anchor from a key holder; or the last row when a crash landed between the DB commit and the anchor write (the anchor is then one entry behind). See `docs/BUGFIXES.md` (truncation guard limits).

## Single-writer lock (signed audit log)

Only one writer at a time, across threads, processes and separate `AuditStorage` objects on the same DB, may append to the chain. Each `log_decision` holds three locks in this order: `_chain_lock` (threads of this object), an exclusive `fcntl.flock` on the sidecar `audit.db.lock` (every process), and a `BEGIN IMMEDIATE` transaction (SQLite's write lock). Under them it re-reads the chain tip (`ORDER BY timestamp DESC, rowid DESC`) from the DB instead of trusting the tip cached in memory, then stamps a strictly later timestamp, hashes, signs, inserts, commits and advances the head anchor. Before this, two processes (or two `AuditStorage` objects) each linked to their own cached tip, so the chain forked (several rows shared a `prev_hash`) and `verify_chain()` failed.

**Fail closed.** If the flock isn't acquired within `writer_lock_timeout` (default 10 s; constructor argument or `GOVERNANCE_AUDIT_LOCK_TIMEOUT`), the append raises `AuditWriterLockTimeout` and writes nothing. The engine returns **BLOCK** with `audit_log_unavailable` and `audit_writer_lock_timeout`, and logs the allowlisted class name with a keyed digest. The refusal can't go into the chain itself, because writing it would need the lock that just timed out. An append never proceeds without the lock.

**Limits.** `:memory:` and `file:` URI databases, and platforms without `fcntl`, have no sidecar lock. There, `_chain_lock` and `BEGIN IMMEDIATE` (with the 10 s busy timeout) are the writer lock. `flock` is advisory and local: it doesn't serialise writers on network filesystems such as NFS, and it doesn't stop a process that writes to the DB without going through `AuditStorage`. The HAIS copy in `hais/certified_governance.py` isn't changed. Tests: `tests/test_audit_single_writer_lock.py`. Mutation cases: `awl-*` in `scripts/mutation_cases.py`.


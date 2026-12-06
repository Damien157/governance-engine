# Governed Stack — one front door

A **governed request stack** that composes Damien O’Driscoll’s existing packages without rewriting them.

**Package version:** `0.7.0` (semantic bio stub + content-binding; builds on 0.6.0 connectors + no-bypass + bio bus).

**Unified useful map (this arc):** [`docs/UNIFIED_USEFUL.md`](docs/UNIFIED_USEFUL.md) — live path, verified behavior, integrity fixes, queued bug→fix, roadmap gaps.

**Bug→fix log:** [`docs/BUGFIXES.md`](docs/BUGFIXES.md) (newest first: content-swap seal, control-QP result now tightens the decision, audit-log truncation guard, signed metadata/policy_reasons, one shared mail bio check; older 0.4.x entries kept).

**Agent mandates:** [`docs/AGENT_MANDATES.md`](docs/AGENT_MANDATES.md) — bus-only connectors; bio REVIEW contract.

**Full-system roadmap:** [`docs/FULL_GOVERNANCE_ROADMAP.md`](docs/FULL_GOVERNANCE_ROADMAP.md) (0.7.0 semantic stub; 0.6.1 content-binding; 0.6.0 connectors + no-bypass + bio bus; remaining: tool/agent deepen, tenancy/KMS).

**Front door:** `HavenUnified` (alias `GovernedUnified`) → `GovernedStack.govern(intent, token)` → mail/calendar/social/algorithm/bio adapters.

**Pilot path (real traffic):** the drafts-only sealed mail connector — `sealed_mail_mcp` (one tool, `propose_draft`) → recipient allowlist → bio seal → mail gate → draft built from the ALLOW envelope. Nothing is ever sent; a person presses Send. See [`docs/SEALED_MAIL.md`](docs/SEALED_MAIL.md) and [`docs/PILOT_BRIEF.md`](docs/PILOT_BRIEF.md).

This is **not** a theory of everything, AGI, a formal certificate authority product, or a quantum / DNA computer. Imprint’s “superposition” is a weighted classical draw over matchings; Haven2’s “transistor” is a discrete latch on energy residual; HAIS caps capability from telemetry.

## Three tiers

| Tier | Module | Path | On decision path? |
|------|--------|------|-------------------|
| **live** | `GovernedStack` | `src/governed_stack/stack.py` | **Yes** — ops → HAIS → Haven2 → optional QP/3DM |
| **live** | `GovernedActionBus` | `src/governed_stack/action_bus.py` | **Yes** — mutation facade: require_allow before side_effect |
| **live** | `GovernedMail` | `src/governed_stack/mail.py` | **Yes** — outbound mail gate |
| **live** | `GmailDraftSink` (partner drafts) | `src/governed_stack/mail_relay_gmail_sink.py` | **No** — runs only after a mail ALLOW; turns a signed, recipient-bound, expiring approval into ONE draft in the partner's Gmail Drafts (`users.drafts.create` only). Can only refuse; no transmit call exists. See [`docs/PILOT_PARTNER_DRAFTS.md`](docs/PILOT_PARTNER_DRAFTS.md) |
| **live** | `GovernedCalendar` | `src/governed_stack/calendar.py` | **Yes** — calendar write gate |
| **live** | `GovernedPost` | `src/governed_stack/social.py` | **Yes** — outbound social/post gate |
| **live** | `GovernedAlgorithm` | `src/governed_stack/algorithm.py` | **Yes** — algorithm run/deploy gate (Purpose→Cost→Risk) |
| **live** | `GovernedBio` | `src/governed_stack/bio.py` | **Yes** — bio intent gate (check-only) |
| **live** | `connectors` | `src/governed_stack/connectors.py` | **Yes** — bus side_effect factories (mocks for tests) |
| **live** | `HavenUnified` | `src/governed_stack/unified.py` | **Yes** — thin facade |
| **live** | `GovernedDecisionEngine` | `src/governed_stack/runtime_bridge.py` | **Yes** — decide adapter (constitution/halt → govern) |
| **core** | `ZKEnhancedGovernanceEngine` (unified v1.1) | `certified_governance_unified.py` | Yes (preferred ops layer; `crypto=`) |
| **core** | `CertifiedGovernanceEngine` (+ optional ZK) | `hais/certified_governance.py`, `hais/zk_enhanced_governance.py` | Fallback ops layer |
| **core** | `SovereignKernel` | `hais/hais_unified_kernel.py` | Yes — sigmoid **m=0.5**, cap `exp(-2.2·S·τ)` |
| **core** | `Haven2Engine` | `haven2/src/haven2` | Yes — energy + latch |
| **core** | `CLFCBFQPController` | `src/governance_engine` | Yes — only when `action=control` and ALLOW |
| **core** | imprint 3DM | `imprint/src/imprint` | Yes — only when `action=3dm` and ALLOW |
| **sketch** | `HAIS3SATSolver` | `solvers/hais_3sat.py` | **No** |
| **sketch** | invariant topology diagnostics | `diagnostics/invariant_topology.py` | **No** |
| **sketch** | unified control sketch (incomplete) | `solvers/unified_control_sketch.py` | **No** — does not replace HOCBF |
| **sketch** | Taylor–Green fluids | `fluids/hais_taylor_green.py` | **No** |
| **sketch** | TG Dedalus smoke | `fluids/smoke_taylor_green.py` | **No** — smoke exists; full TG not default |
| **sketch** | `HavenSovereignEngine` | `haven/haven_sovereign_engine.py` | **No** |
| **sketch** | production governed pipeline | `hais/hais_production_governed_pipeline.py` | **No** — random candidates, not real 3DM; own kernel copy (m=0.5); does **not** overwrite `hais_unified_kernel.py` |
| **sketch** | GovernanceKernel runtime v0.2 | `hais/hais_governance_unified_runtime_v02.py` | **No** — teaching kernel; not live gate |

Sketches stay **importable** via `HavenUnified` helpers (`run_3sat_demo`, `run_topology_diagnostics`, `run_control_sketch`, `haven_sovereign_demo`, `fluids_smoke`, `run_production_pipeline_sketch`) but are **never** consulted for ALLOW / BLOCK / REVIEW.

Inventory helpers: `governed_stack.catalog.TIERS`, `describe()`, `import_check()`.

## Live pipeline

1. **Ops** — `execute_governed_action` (stop solvers on error / BLOCK). PolicyEngine unchanged.
2. **HAIS** — `hais_unified_kernel.SovereignKernel.evaluate_state`; if `capability_cap < 0.25`, override to **BLOCK**.
3. **Haven2** — step energy; expose realm / `p_hat` / open.
4. **Solvers** (only if ALLOW **and** (transistor open **or** `action == "query"`)):
   - `action == "3dm"` → one demo 3DM collapse via imprint
   - `action == "control"` → one QP step from `u_nom` (live `governance_engine`, not the incomplete control sketch)
     - if that step has `feasible=False`, a non-`optimal` status, `fail_closed=True`, or a solver error, the envelope is tightened to **BLOCK** (tighten-only; never loosens), with reason `qp_not_feasible:<status>` / `qp_solver_error` and `audit.qp_tightened` recorded

Envelope: `{decision, reasons, entry_id, hais{cap,risk,instability}, haven2{realm,p_hat,open}, solver?, audit?, notes?}`.

## Setup (one venv)

```bash
cd governance-engine   # your checkout
source .venv/bin/activate
pip install -r requirements.txt    # runtime deps (matches pyproject)
# optional pinned freeze: pip install -r requirements.lock.txt
pip install -r hais/requirements.txt
pip install -e ".[dev]"            # optional; PYTHONPATH also works
```

`ensure_import_paths()` adds repo root (for `diagnostics/`, `solvers/`, `fluids/`, `haven/`) plus `hais/`, `imprint/src`, `haven2/src`, and `src/`.

## Demo

```bash
.venv/bin/python scripts/unify_demo.py
.venv/bin/python scripts/govern_demo.py
```

`unify_demo.py` prints the manifest, runs `import_check`, one ALLOW govern query, mail + calendar ALLOW checks, one 3sat solve, one topology summary, skips heavy fluids if Dedalus is missing, and exits 0 when live imports are OK.

## Sealed mail connector (drafts only)

The product path for a design partner. The assistant's **only** mail tool is this MCP server; it can propose drafts, never send.

```bash
SEALED_MAIL_OUTBOX=artifacts/sealed_mail/outbox \
SEALED_MAIL_ALLOWLIST=alice@partner.example,bob@partner.example \
SEALED_MAIL_USER=partner-assistant \
.venv/bin/python -m governed_stack.sealed_mail_mcp
```

Recipient policy fails closed: the server refuses to start with an empty or malformed `SEALED_MAIL_ALLOWLIST` (same rule as the relay). `SEALED_MAIL_ALLOW_ANY_RECIPIENT=1` is a dev-only opt-out. The sidecar's `POST /v1/mail/draft` follows the same rule via `GOVERNANCE_DRAFT_ALLOWLIST` (503 + `/ready` failure when unset). Drafts reach the partner's mailbox through `mail_relay` or `GmailDraftSink`, which hold the provider token; the assistant never does.

## Outbound mail gate

`GovernedMail` puts `GovernedStack.govern()` in front of outbound email. The gate itself only decides; the actual send happens in a `side_effect` run by `GovernedActionBus` after ALLOW (see below). Recipients (`To`/`Cc`) stay out of the scanned intent; subject and body are governed — **BLOCK means do not send**.

```bash
.venv/bin/python scripts/governed_mail.py --to alice@example.com --subject "Lunch" --body "Are you free tomorrow?"
```

**Never call Gmail send/reply/forward/create_draft until `GovernedMail.check` returns ALLOW.** Prefer `require_allow` / `HavenUnified().mail`. Agent rules: `src/governed_stack/AGENT_MAIL.md`.

## Calendar write gate

`GovernedCalendar` puts `GovernedStack.govern()` in front of calendar creates/updates without ever writing events. Attendees/start/end stay out of the scanned intent; summary → `subject`, description+location → `text` — **BLOCK means do not create**.

```bash
.venv/bin/python scripts/governed_calendar.py --summary "Team sync" --description "Weekly status" --attendee alice@example.com
```

**Never call Calendar create/update until `GovernedCalendar.check` returns ALLOW.** Prefer `require_allow` / `HavenUnified().calendar`. Agent rules: `src/governed_stack/AGENT_CALENDAR.md`.

## Outbound social / post gate

`GovernedPost` (alias `GovernedOutboundText`) puts `GovernedStack.govern()` in front of LinkedIn/X/etc. posts without ever publishing. Recipients and URLs stay out of the scanned intent; optional platform tag → `subject`, body → `text` — **BLOCK means do not publish**. There is no official LinkedIn connector in the plugin catalog; the gate is ready when one appears.

```bash
.venv/bin/python scripts/governed_post.py --platform linkedin --body "Excited to share a short update on our governance stack."
```

**Never call social publish/create_post until `GovernedPost.check` returns ALLOW.** Prefer `require_allow` / `HavenUnified().post`. Agent rules: `src/governed_stack/AGENT_SOCIAL.md`.

## Bio intent gate

`GovernedBio` (`src/governed_stack/bio.py`) is check-only: structural classification (`bio_policy.py`) plus a tighten-only semantic layer (`bio_semantic*.py`, offline stub scorer by default, no LLM). Basic/educational → ALLOW; declared interventional → REVIEW (human-resolvable with a voucher); dual-use / pathogen / enhancement → BLOCK that no voucher can reopen. The same check runs on mail text. On the bus, the `bio` channel executes metadata/ticket side effects only.

```bash
.venv/bin/python scripts/bio_governance_smoke.py
```

Contract: [`docs/BIO_GOVERNANCE_OS.md`](docs/BIO_GOVERNANCE_OS.md), [`docs/AGENT_MANDATES.md`](docs/AGENT_MANDATES.md).

## Algorithm run / deploy gate

`GovernedAlgorithm` puts `GovernedStack.govern()` in front of algorithm run/deploy without ever executing. Scans Purpose (purpose/summary), Cost (time/space/energy/speedup), and Risk (notes/security_margin) — **BLOCK means do not run or deploy**. Speedup is a Cost claim; security lives under Risk; energy is a Cost estimate. It does not certify complexity claims. Charter: [`docs/ALGORITHM_GOVERNANCE_MAIN.md`](docs/ALGORITHM_GOVERNANCE_MAIN.md).

```python
from governed_stack import GovernedAlgorithm
r = GovernedAlgorithm().check_sync(
    purpose="batch_dedupe",
    summary="Nightly anonymized id dedupe",
    time_cost="O(n log n)",
    energy_cost="low",
    risk_notes="read-only replica",
)
```

**Never run/deploy an algorithm until `GovernedAlgorithm.check` returns ALLOW.** Prefer `require_allow` / `HavenUnified().algorithm`. Agent rules: `src/governed_stack/AGENT_ALGORITHM.md`.

## Governed action bus (no bypass)

`GovernedActionBus` is the **only** public mutation helper: every outbound
mail / calendar / social / tool side effect must pass `require_allow` (or
tool `govern`) **before** the callback runs. BLOCK/REVIEW raise `SendBlocked`
(`ActionDenied`) — no “check optional, send anyway.”

```bash
.venv/bin/python scripts/governed_action_demo.py          # dry-run ALLOW + BLOCK
.venv/bin/python scripts/send_governed_mail.py \
  --to alice@example.com --subject "Lunch" --body "Are you free tomorrow?"
```

```python
from governed_stack import GovernedActionBus, ActionDenied

bus = GovernedActionBus()

def send_mock(result):
    print("would send", result["to"])  # real Gmail only here, after ALLOW
    return {"mock": True}

try:
    bus.execute_sync(
        "mail",
        to="alice@example.com",
        subject="Lunch",
        body="Are you free tomorrow?",
        side_effect=send_mock,
    )
except ActionDenied as exc:
    print("refused", exc.result["decision"])  # side_effect never called
```

Channels: `mail` | `calendar` | `social` | `tool` (raw `GovernIntent` /
`parse_intent`) | `bio` (metadata/ticket side effects only). Algorithm run/deploy is
gated by `GovernedAlgorithm` (decide-only; not a bus channel). The HTTP sidecar remains **check-only** — `POST /v1/execute`
is refused; mutations are library-side only.

## Customer ops

Customer-operable live gate: stdlib HTTP sidecar (check-only), multi-tenant lite (API-key → isolated audit DB) + per-tenant rate limits, concurrent audit soak, threat model, runbook, and example env.

- Runbook: [`docs/CUSTOMER_OPS.md`](docs/CUSTOMER_OPS.md)
- Threat model: [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md)
- Example env: [`config/customer.env.example`](config/customer.env.example)
- Sidecar: `src/governed_stack/sidecar.py` via `scripts/run_sidecar.py`
- Optional thin `Dockerfile` (tests do not need Docker)

```bash
.venv/bin/python scripts/key_ops.py generate --path artifacts/customer/signing_key.pem
# optional: export $(grep -v '^#' config/customer.env.example | xargs)  # edit first
.venv/bin/python scripts/run_sidecar.py
curl -s http://127.0.0.1:8080/health
curl -s http://127.0.0.1:8080/ready
```

`POST /v1/check` decides ALLOW/REVIEW/BLOCK for mail/calendar/social/raw — **never sends**. Mutations: in-process `GovernedActionBus` only (`POST /v1/execute` refused). Auth: single `GOVERNANCE_API_KEY` or multi-tenant `GOVERNANCE_API_KEYS` / `GOVERNANCE_TENANTS_JSON` (`X-API-Key` → tenant). Rate limit: `GOVERNANCE_RATE_LIMIT_PER_MIN` (default 60) on `/v1/*`. Operator loop: `scripts/review_ops.py`, `scripts/audit_verify.py`, `scripts/metrics_report.py`.

## Keys (signing)

Production-posture providers live in `src/governed_stack/key_providers.py` and are
re-exported from `certified_governance_unified` for backward compatibility.

| Provider | Role |
|----------|------|
| `LocalPEMKeyProvider` | File-backed RSA-3072 (default for demos/tests) |
| `EnvKMSKeyProvider` | **Local** KMS-shaped stand-in: key from `GOVERNANCE_SIGNING_KEY_PEM` / `GOVERNANCE_SIGNING_KEY_PATH`; `private_pem` is always `None` (not a cloud HSM SDK) |
| `RotatingKeyProvider` | Active PEM + `signing_keys.json` sidecar for verify-after-rotate |

Refuse ephemeral keys when `GOVERNANCE_REQUIRE_PERSISTED_KEY=1` or config `require_persisted_key=True`.

```bash
.venv/bin/python scripts/key_ops.py generate --path artifacts/mail/signing_key.pem
.venv/bin/python scripts/key_ops.py public --path artifacts/mail/signing_key.pem
.venv/bin/python scripts/key_ops.py check --path artifacts/mail/signing_key.pem
.venv/bin/python scripts/key_ops.py rotate --path artifacts/mail/signing_key.pem
```

## Observability (decision metrics)

Live-path only (`GovernedStack.govern` → `stack.metrics` / `HavenUnified.metrics`).
Sketches do not record. Module: `src/governed_stack/observability.py`.

```bash
# Cron-friendly audit chain verify (exit 0/1):
.venv/bin/python scripts/audit_verify.py --db artifacts/mail/audit.db
# Offline decision counts from audit DB + optional metrics JSON:
.venv/bin/python scripts/metrics_report.py --db artifacts/mail/audit.db
```

## Contracts (typed intents)

Live-gate only (`src/governed_stack/contracts.py`). Pydantic v2 models for
`GovernIntent` and channel scan intents (`MailScanIntent`, `CalendarScanIntent`,
`SocialScanIntent`). Scan models intentionally omit routing fields (no To/Cc,
attendees/start/end, handles/URLs).

`GovernedStack.govern()` validates dict / BaseModel intents; on failure it
returns **BLOCK** with `error_code=GOV_INTENT_INVALID` (does not raise).
Adapters build scan intents via `validate_*_scan` → `dump_for_govern()`.
Non-ALLOW envelopes may include a stable `error_code` when reasons map cleanly
(`GOV_POLICY_BLOCK`, `GOV_POLICY_REVIEW`, `GOV_HAIS_CAP`, `GOV_AUTH_FAILED`,
`GOV_RATE_LIMIT`, …). Sketches do not use pydantic contracts.

## Operator tools

### Runtime bridge

`GovernedDecisionEngine` (`src/governed_stack/runtime_bridge.py`, also `hais/hais_os.py`) is the live **decide** adapter: optional constitution pre-check + human halt, then `GovernedStack.govern`. It does **not** put tau/fatigue on mail/calendar and does **not** replace `certified_governance_unified` / RSA-PSS audit. Sketch teaching kernel stays at `hais/hais_governance_unified_runtime_v02.py`.

```bash
cd governance-engine   # your checkout
PYTHONPATH=src:hais:. .venv/bin/python hais/hais_main.py
```

`HavenUnified.runtime` / `.decide` share the same stack as mail/calendar/social.

Read-only audit report over a durable mail/calendar/social audit DB (defaults to `artifacts/mail/audit.db` when present):

```bash
.venv/bin/python scripts/audit_report.py
.venv/bin/python scripts/audit_report.py artifacts/calendar/audit.db -n 20
.venv/bin/python scripts/audit_report.py --hours 48 -n 5
```

Prints `storage.stats` plus the last N decisions (`decision`, `reasons`, `entry_id`).

### Review ops

Human operators can list / approve / deny pending `REVIEW` entries (and optionally issue a single-use approval voucher) against a durable audit DB. Defaults to `artifacts/mail/audit.db`; override with `--db`. Never sends mail or calendar events.

```bash
.venv/bin/python scripts/review_ops.py list
.venv/bin/python scripts/review_ops.py list --json
.venv/bin/python scripts/review_ops.py approve <entry_id> --notes "ok"
.venv/bin/python scripts/review_ops.py deny <entry_id>
.venv/bin/python scripts/review_ops.py voucher <entry_id>   # prints single-use JWT
.venv/bin/python scripts/review_ops.py --db artifacts/calendar/audit.db list
```

`--resolved-by` defaults to `damien`. Demo on a throwaway DB: `scripts/review_path_demo.py`.

CI gates **ruff** (`E`/`F`/`I`) and **mypy** on `src/governed_stack` only (see `[tool.ruff]` / `[tool.mypy]` in `pyproject.toml`). The `certified_governance_unified.py` monolith is **not** type-checked to perfection in this pass (`files = ["src/governed_stack"]`; followed imports use `ignore_errors` / `follow_imports=silent`). mypy `python_version` is **3.12** (numpy stubs / CI 3.12–3.13); runtime `requires-python` stays `>=3.10`. `pip install -e ".[dev]"` pulls pytest, ruff, and mypy.


Topology diagnostics harness (sketch only; off decision path):

```bash
.venv/bin/python -m diagnostics.invariant_topology --seed 2026
```

## Fluids note

Dedalus TG **smoke** lives under `fluids/smoke_taylor_green.py`. `HavenUnified.fluids_smoke()` returns `{"skipped": "dedalus"}` when Dedalus is not installed — full TG is **not** the default path and is never wired into ALLOW decisions.

## Tests

**Full bug-finding harness** (live gates + maths + sketches + CDCL; sectioned LIVE / MATH / SKETCH / EXTERNAL report):

```bash
cd governance-engine   # your checkout
.venv/bin/python scripts/test_harness.py
```

CI / all-works unittest suite (includes `tests.test_math_cores`):

```bash
.venv/bin/python scripts/run_all_works_tests.py
# local CI mirror (same command as GitHub Actions):
bash scripts/ci_local.sh
# or just the unified end-to-end class:
.venv/bin/python -m unittest tests.test_all_works -v
# previous focused modules still work:
.venv/bin/python -m unittest tests.test_unified tests.test_governed_stack tests.test_governed_mail tests.test_governed_calendar tests.test_governed_social tests.test_runtime_bridge -v
# pytest maths (also invoked by test_harness.py):
.venv/bin/python -m pytest tests/test_lie_and_constraints.py tests/test_safety_sim.py -v
```

CI (`.github/workflows/ci.yml`, Python 3.12/3.13): `pip install -e ".[dev]"`, then **`ruff check src/governed_stack`**, **`mypy src/governed_stack`**, then `python scripts/run_all_works_tests.py`. Local mirror: `bash scripts/ci_local.sh` (same order). Prefer `scripts/test_harness.py` locally when hunting maths / sketch bugs. Spectral honesty FIX 1–4: `.venv/bin/python scripts/spectral_fix_exercises.py`.

## Layout

```
governance-engine/
  src/governed_stack/     # HavenUnified + GovernedStack + gates (mail/calendar/social/algorithm/bio/tool)
                          #   action_bus + connectors (sealed side effects), sealed_mail + sealed_mail_mcp,
                          #   mail_relay + GmailDraftSink, sidecar (HTTP, check-only), key_providers,
                          #   audit_anchor / rekor_anchor, observability, contracts, runtime_bridge, catalog
  certified_governance_unified.py  # preferred ops (v1.1)
  src/governance_engine/  # CLF-CBF-QP (live control)
  hais/                   # CGE + ZK + SovereignKernel (+ production pipeline sketch)
  haven2/src/haven2/      # energy + latch
  imprint/src/imprint/    # 3DM pipeline
  diagnostics/            # sketch
  solvers/                # sketch + CDCL SAT solver, separate from the governance product (see solvers/README.md)
  examples/               # unified_works.py demo / cross-check (not a test, not the product)
  fluids/                 # sketch (TG / Dedalus smoke)
  haven/                  # sketch (HavenSovereign)
  scripts/unify_demo.py
  scripts/govern_demo.py
  scripts/governed_mail.py
  scripts/governed_calendar.py
  scripts/governed_post.py
  scripts/audit_report.py, audit_verify.py, audit_anchor.py, review_ops.py, key_ops.py
  scripts/send_governed_mail.py, governed_action_demo.py, sealed_mail_demo.py, run_sidecar.py
  deploy/no-creds/        # agent with no provider credentials; sidecar + relay split
  tests/test_unified.py
  tests/test_governed_*.py
```

Inner packages keep their own READMEs and tests; this README is the single front door for the unified stack.

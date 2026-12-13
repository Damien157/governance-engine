# Threat model — governed request gate (operator view)

Short, honest model for operators running the customer-ops sidecar / `GovernedStack`.
Not a formal certification, penetration-test report, or SaaS security whitepaper.

Package context: **0.5.x** — action bus + hosted check + integrity fixes (`REQUIRE` missing PEM, multi-tenant shared-PEM refuse, `compare_digest`); builds on 0.4.x latch/audit soak.

## Assets

| Asset | Why it matters |
|-------|----------------|
| **Signing private key** (PEM / env PEM) | Signs audit chain entries and (demo) JWTs. Theft → forged audit + forged tokens. |
| **Audit SQLite DB** (and WAL/SHM sidecars) | Hash-chained, signed decision history. Tamper without key fails `verify_chain()`; with key, rewrite is possible. |
| **API keys** (`GOVERNANCE_API_KEY` / `GOVERNANCE_API_KEYS` / tenants JSON) | Map callers to tenants and authorize `/v1/*`. Leak → cross-tenant check abuse (lite isolation). |
| **REVIEW vouchers** (JWT jti, single-use after ALLOW+log) | Human-approved bypass of policy REVIEW for one intent. Replay / theft → unintended ALLOW. |
| **Decision metrics / logs** | Operational signal; may reflect policy outcomes and latency (not a secret store). |

## Trust boundaries

1. **Caller → sidecar network** — HTTP on a bind address you choose (`GOVERNANCE_HOST`/`PORT`). No TLS termination in-process; put a reverse proxy if you need it.
2. **API key → tenant** — Multi-tenant **lite**: process-local registry, isolated audit DB paths, optional per-tenant PEM. Not hard multi-tenant SaaS isolation (no separate processes/VMs by default).
3. **Adapters → `govern()`** — Mail/calendar/social adapters scan content fields only; recipients/attendees/handles stay out of band. Adapters **never** send/create/publish.
4. **Ops engine → audit + HAIS** — Live path: ops decide → HAIS SovereignKernel (**m=0.5**) → Haven2. Sketches are importable demos and stay **off** `govern()`.

## Threats and mitigations

| Threat | Mitigation in this tree | Residual risk |
|--------|-------------------------|---------------|
| **Key theft** (disk/env) | Local PEM permissions; `GOVERNANCE_REQUIRE_PERSISTED_KEY` refuses missing/ephemeral PEM and (multi-tenant) shared default fallback; optional rotate via `RotatingKeyProvider` + `signing_keys.json` | No HSM/cloud KMS SDK; host compromise wins |
| **Audit tamper** | SHA-256 hash chain + RSA signatures; `scripts/audit_verify.py` / `verify_chain()` | Attacker with signing key can rewrite a plausible chain |
| **Intent injection / PII in To** | Recipients not placed in scanned intent; policy PII rules on subject/body; redact before audit envelope | Callers can still put PII in scanned fields; To is out-of-band by convention |
| **Sealed-mail recipient routing** (draft to an unintended address) | Operator recipient allowlist, exact match. Fail closed since #64: `sealed_mail_mcp` refuses to start and the sidecar drafts endpoint returns `503` (with `/ready` failing) when the allowlist is empty or malformed; `*` in any form is rejected, not treated as a wildcard. The `deploy/no-creds` sidecar healthcheck probes `/ready`, so a bad policy keeps the agent from starting. `…_ALLOW_ANY_RECIPIENT=1` is an explicit dev opt-out | The sidecar refuses drafts rather than refusing to boot (`/health` stays 200 by design); a deployer who sets the dev opt-out has no recipient policy; entries are exact strings, so the list is only as good as the operator's addresses (no domain rules) |
| **Mis-spelt / unknown decision strings** (`"block"`, `" BLOCK"`, `None`) read as "not blocked" by an exact compare | `governed_stack.decision_norm` normalises at construction (`BioPolicyResult`, `BioGovernResult`, `DecisionEnvelope`, `DraftPayload`). Only `BLOCK` ignores case and surrounding whitespace. `ALLOW`, `ALLOW_CANDIDATE` and `REVIEW` are honoured only when spelled exactly, so a mis-spelt `REVIEW` (`"review"`, `" review"`) or `ALLOW`, and any unknown value (`"MAYBE"`, `""`, `None`, a non-string), fails closed to `BLOCK` (with `GOV_DECISION_INVALID` where the model has an `error_code`; an existing hard-block code is kept). `tools/find_exact_decision_compares.py src/` runs as its own CI step and in the test suite, and fails on any un-normalised compare in `src/` | The scanner is syntactic: it does not follow a decision through a variable, and ALLOW-only compares are exempt (they fail closed). `hais/`, `scripts/` and `examples/` are not scanned (10, 5 and 5 hits today). Normalisation runs at construction: assigning `decision` on an existing mutable instance is not re-checked (the downstream helpers and `DraftPayload.as_dict` re-canonicalise) |
| **API-key timing** | Master + single-tenant equality use `hmac.compare_digest` | Multi-tenant mapped keys still use `dict.get` on `_api_key_index` — **accepted residual** (hash lookup ≠ linear `==`; full constant-time multi-secret compare would scan all keys). |
| **Injected `crypto_factory` / `crypto=`** | Default path builds `CryptoEngine` with `require_persisted_key` (LocalPEM fail-closed) | `TenantRegistry(crypto_factory=…)` or pre-injected `crypto=` skips that constructor — **accepted residual** (no in-tree callers today). A future KMS/HSM injector must enforce its own fail-closed key presence; do not assume PR #1/#2 cover that hook. |
| **Rate abuse** | Sidecar in-memory sliding window per tenant (`GOVERNANCE_RATE_LIMIT_PER_MIN`); ops user rate signals | Process-local only; restart resets; not Redis/distributed |
| **REVIEW voucher replay** | Single-use jti revoke after durable ALLOW+log; hard gates still apply | Stolen unused voucher still works until use/expiry |
| **Sketch confusion** | Catalog/README mark sketches off-path; soak/tests exercise live `govern()` only | Operators wiring sketches into production themselves |
| **Concurrent audit corruption** | `AuditStorage` WAL + **single-writer** `_chain_lock` held across tip→ts→hash→INSERT; monotonic timestamps under lock; soak `tests/test_audit_soak.py` (threads in one process) | Identical intents may cache-hit (TTL) and skip a new row — expected. |
| **Agent holds provider credentials / route** (bypasses every gate) | Deployment boundary in `deploy/no-creds/` (agent: own UID, no secrets, internal-only network, allowlist proxy; only `relay` holds the provider secret). Tripwires: `credential_boundary` self-test + `lint_no_bypass.py`. See [`NO_RAW_CREDENTIALS.md`](NO_RAW_CREDENTIALS.md). | Compose file is parsed in CI, **not executed**; self-test and lint detect only (agent code can skip them); spool forgery by an agent with outbox write — **accepted residual** (draft only). |
| **Multi-process audit writers** | In-process lock + soak only | Multiple processes writing one audit DB are **not** supported for hash-chain integrity — **accepted residual**; one writer process per DB. |

## Explicit non-claims

- **Not** multi-tenant SaaS hard isolation (no per-tenant process/cgroup/network policy by default).
- **Not** HSM / cloud KMS; `EnvKMSKeyProvider` is a **local** KMS-shaped stand-in.
- **Not** formal certification (Common Criteria, SOC2 evidence pack, etc.).
- **Not** a mail/calendar/social sender — check-only gate.
- **Not** an SLA; measure latency via `/metrics` in your environment.
- HAIS **m=0.5** is fixed on the live kernel; do not “tune” sketches into the decision path.

## Operator checks

```bash
.venv/bin/python scripts/audit_verify.py --db <audit.db> --key <signing_key.pem>
.venv/bin/python -m unittest tests.test_audit_soak -v   # concurrent soak
.venv/bin/python scripts/audit_soak.py                  # manual soak
```

See also: [`CUSTOMER_OPS.md`](CUSTOMER_OPS.md), repo `README.md` (customer-ops section).

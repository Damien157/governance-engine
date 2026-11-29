# Keyed error digest (`governed_stack/error_digest.py`)

Exception and provider text can carry secrets: query values, row content, a
one-time code, a bearer token. It is never stored, logged or returned in clear.
Every path that used to keep exception text, or an unkeyed hash of it, now
calls one helper and keeps only:

```json
{"error_class": "RuntimeError", "error_size_bucket": "<32" | "<256" | ">=256", "error_hmac": "<hex>"}
```

## Why keyed, and why no length

#36 stored `sha256(str(exc))` and `error_len`. For long, unpredictable text
that's fine. For short or predictable text it is reversible: anyone who can
read the audit DB, fallback file, relay state or logs can hash every candidate
of the right length (all 10^6 six-digit codes, every suffix of a known token
prefix) and match. The exact length narrows the search further.

Now:
- `error_hmac` = HMAC-SHA256 under a key the log reader doesn't hold, so a
  copy of the log alone can't be brute-forced. The key holder can still
  correlate an error against their own records.
- `error_len` is gone; `error_size_bucket` is one of `<32`, `<256`, `>=256`.
- Only `str(exc)` (or a provider's detail text) is digested. `repr`, `args`,
  `__cause__`, `__context__` and tracebacks are never read. An exception whose
  `__str__` raises or returns non-text is digested as a fixed marker. The
  helper never raises.
- Exception class names that don't look like identifiers become `<unnamed>`.

## Key

| Variable | Meaning |
|---|---|
| `GOVERNANCE_ERROR_DIGEST_KEY` | hex, at least 32 bytes (64 hex chars) |
| `GOVERNANCE_ERROR_DIGEST_KEY_FILE` | path to a file with at least 32 raw bytes, or hex |

Generate one with `python -c "import secrets; print(secrets.token_hex(32))"`.

**No key, or a short/unreadable one: fail safe.** The digest is class + bucket
only, with no hash of any kind (never an unkeyed fallback). A one-time warning
names the variable, never its value. The key never appears in a digest, a row,
a log line or an error message.

## Who holds the key (#44 / #45)

The key belongs to the process that writes audit rows and runs provider calls:
the governed stack / sidecar and the mail relay. It must not be visible to the
agent process.

- With #44's deployment (separate users/containers, sidecar with no agent
  access), set the key only in the sidecar's environment or mount the key file
  only into the sidecar container.
- #45's tripwire refuses provider credentials in the agent process. When #45
  lands, `GOVERNANCE_ERROR_DIGEST_KEY` / `_KEY_FILE` should be added to its
  agent-forbidden list (follow-up; not changed here because #45 isn't merged).
- In a single-process dev setup where the agent runs the stack in-process, the
  agent can read the key. That's the same limit #45 documents: the HMAC then
  protects copies of the log (backups, shared DBs, exported files), not the
  live process.

Rotating the key breaks correlation of old digests with new ones. That's
intended; old digests stay unreadable.

## Paths converted

| Path | Was | Now |
|---|---|---|
| `GovernedStack._error_digest` (#36 `audit.final_write_error`, #38 trace row / fallback file / `trace_row_error` / `fallback_error`) | `{error_class, error_sha256, error_len}` | shared helper |
| `mail_relay_providers.error_digest` + `ProviderError.digest` (#41 rows, state file, run summary) | `{error_class, error_sha256, error_len}` | shared helper |
| `stack.py` QP / 3DM solver errors | note `qp_solver_error:<message>`, `solver.error = str(exc)` | note `qp_solver_error:<Class>[:hmac16]`, `solver.error` = digest |
| `stack.py` `govern_error` log | `error=str(exc)` | digest |
| engine first audit write failure log | `Audit log write failed ...: <message>` | `<Class>[:hmac16]` |
| engine top-level `execute_governed_action` error | `{"error": str(e)}` -> reason `ops_error:<message>` | `{"error": "<Class>", "error_digest": {...}}` -> `ops_error:<Class>` |
| engine chain-verification / anchor bootstrap / anchor update / ZK proof logs | message interpolated | `<Class>[:hmac16]` |

`ops_error:` reasons now carry only a class name. Auth failures raise
`GovernanceAuthError` (a `ValueError` subclass), so `ops_error:GovernanceAuthError`
still maps to `GOV_AUTH_FAILED`; an intent-mismatched voucher raises
`VoucherMismatchError` (still `GOV_INTERNAL`). The stack replaces any ops error
text that doesn't look like a class name with `unrecognised`.

## Not changed (known)

- `hais/certified_governance_unified.py` and `hais/certified_governance.py` are
  the separate HAIS sub-project copies; they aren't on the stack's import path.
- `IntentValidationError` messages (built from the caller's own intent) and
  policy-spec load errors (the operator's own file) are unchanged.
- The engine's `logger` name is rebound to `certified_governance.zk` by the ZK
  section of the same file, so engine log lines appear under that name.

Tests: `tests/test_error_digest.py`, `tests/test_audit_final_decision.py`
(crafted / hostile / chained / no-key), `tests/test_mail_relay.py::TestCraftedErrorText`,
shared probe `tests/_leak_probe.py`.

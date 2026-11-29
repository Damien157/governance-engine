# Keyed error digest (`governed_stack/error_digest.py`)

Exception and provider text can carry secrets: query values, row content, a
one-time code, a bearer token. It is never stored, logged or returned in clear.
Every path that used to keep exception text, or an unkeyed hash of it, now
calls one helper and keeps only:

```json
with a key:    {"error_class": "RuntimeError", "error_size_bucket": "<32" | "<256" | ">=256",
                "error_hmac": "<hex>", "key_id": "<8 hex>"}
no/bad key:    {"error_class": "...", "error_size_bucket": "...",
                "error_hmac": null, "error_hmac_reason": "no_key" | "bad_key"}
helper failed: {"error_class": "<unknown>", "error_size_bucket": "<unknown>", "digest_failed": true}
```

## Key location is the security boundary (read this first)

The HMAC only protects against brute force by someone who has the log but
**not the key**. Until #44's separate containers and #45's forbidden-names
check have landed, any process that can read `GOVERNANCE_ERROR_DIGEST_KEY`
(or the file named by `GOVERNANCE_ERROR_DIGEST_KEY_FILE`) can read the key,
including the agent process if it runs in the same environment. Anyone with
both the key and the log can try every 6-digit code again. So today the
brute-force protection depends entirely on the key being set only in the
sidecar / stack / relay process and nowhere the agent can see it. Nothing in
this repo enforces that yet.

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
- Exception class names are kept only for **allowlisted** classes, at most
  40 characters of `[A-Za-z0-9_.]` (checked with `re.fullmatch`, so a
  trailing `\n` or `\r` can't slip through `$`): Python built-in exceptions
  and this repo's exception classes (`REPO_EXCEPTIONS`, as `Class` or
  `module.Class`), plus `ProviderError.<kind>` for the relay's known kinds.
  From an exception object the decision is by class identity
  (`builtins.ValueError is cls`, `sys.modules[mod].<name> is cls`), so a
  run-time `type("ValueError", ...)`, a spoofed `__module__`, or a class named
  after a token (`sk_live_...`) is stored as `<invalid>`. The only
  non-builtin standard-library classes allowed are `sqlite3.OperationalError`
  and `sqlite3.IntegrityError` (`STDLIB_EXCEPTIONS`), matched by identity
  (`cls is sqlite3.OperationalError`) and labelled with that dotted name, because
  the audit write path raises them and "audit write failed" is where the type
  matters most. Their subclasses, a fake class named `OperationalError`, and
  every other `sqlite3`/third-party class stay `<invalid>`.
- If the helper itself ever fails, the result says so (`digest_failed: true`,
  `<unknown>` class and bucket) instead of looking like a real small error.
- `key_id` is the first 8 hex of `HMAC-SHA256(key, b"governance-error-digest-key-id")`,
  present whenever `error_hmac` is set. It's stable for a key and changes on
  rotation, so "identical errors stopped matching" is explainable from the log.
  It is not a hash of the key itself.

## Key

| Variable | Meaning |
|---|---|
| `GOVERNANCE_ERROR_DIGEST_KEY` | hex, at least 32 bytes (64 hex chars) |
| `GOVERNANCE_ERROR_DIGEST_KEY_FILE` | path to a file with at least 32 raw bytes, or hex |

Generate one with `python -c "import secrets; print(secrets.token_hex(32))"`.
Recommended file location for the sidecar: `/run/secrets/governance_error_digest_key`.

The key is converted to `bytes` exactly once (`key_status` / `coerce_key`):
hex text is decoded, raw bytes are used as they are, and anything else (wrong
type, non-hex text, under 32 bytes, unreadable file) is `bad_key`. It is never
silently dropped.

**No key, or a bad one: fail safe and visible.** The digest carries
`"error_hmac": null` and `"error_hmac_reason": "no_key"` or `"bad_key"`, never
an unkeyed hash. A one-time warning names the variable, never its value. The
key never appears in a digest, a row, a log line or an error message.

**Required mode.** Set `GOVERNANCE_ERROR_DIGEST_REQUIRED=1` (or stack config
`error_digest_required: true`) in the sidecar. Then `GovernedStack(...)` and
`MailRelay(...)` refuse to start with `ErrorDigestKeyError` when the key is
missing or unusable; the message names the variables only.

## Who holds the key (#44 / #45)

The key belongs to the process that writes audit rows and runs provider calls:
the governed stack / sidecar and the mail relay. It must not be visible to the
agent process.

- With #44's deployment (separate users/containers, sidecar with no agent
  access), set the key only in the sidecar's environment or mount the key file
  only into the sidecar container.
- #45's tripwire refuses provider credentials in the agent process, but its
  name rules (provider prefixes such as `GMAIL_`, `SLACK_`) do **not** match
  `GOVERNANCE_ERROR_DIGEST_KEY`. Change needed in #45 (not made here):
  - `credential_guard.py`: add
    `AGENT_FORBIDDEN_NAMES = frozenset({"GOVERNANCE_ERROR_DIGEST_KEY", "GOVERNANCE_ERROR_DIGEST_KEY_FILE"})`
    and flag `name.upper() in AGENT_FORBIDDEN_NAMES` in `find_raw_credentials`
    (non-empty value, name only in the error).
  - `find_credential_files`: flag readable entries in `SECRET_DIRS` whose
    normalised name starts with `GOVERNANCE_ERROR_DIGEST_KEY` (covers
    `/run/secrets/governance_error_digest_key`), and the path named by
    `GOVERNANCE_ERROR_DIGEST_KEY_FILE` if it is readable, by path only.
  - Lint: `error_digest.key_status` reads `os.environ` through a variable;
    it should go on #45's reviewed list (it reads only `GOVERNANCE_*` names).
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

## Mutation check

`scripts/mutation_check.py` proves each fix above has a test that goes red
when the fix is undone. Cases (from #51, #52, #53 and the sqlite allowlist)
live in `scripts/mutation_cases.py`; each patch anchor must match exactly once.

    python scripts/mutation_check.py --list
    python scripts/mutation_check.py [--case ID ...] [--out report.txt]
    python scripts/mutation_check.py --self-test

Per case: green baseline, apply patch, run the named tests (must be red),
restore the original bytes in `finally` and verify by hash. Every run uses
`python -B` with `PYTHONDONTWRITEBYTECODE=1` and first deletes all
`__pycache__` dirs and `.pyc` files under the repo: CPython trusts a cached
`.pyc` when source size and mtime-second match, so a same-size mutation such
as `MIN_KEY_BYTES = 32` -> `16` could otherwise silently run old bytecode.
`--self-test` (also run by `tests/test_mutation_check.py`) reproduces that
trap and shows the harness still catches it.

# No raw provider credentials in the agent — a TRIPWIRE, not a seal

**Status:** tripwire. It catches misconfiguration and casual bypass. It is
**not** the security boundary, and nothing here should be described to a
partner or buyer as one.

## Rule

Provider tokens — Gmail / Google OAuth, Microsoft Graph / Outlook, X /
Twitter, Slack, and the draft relay's `HAVEN_RELAY_*` tokens — live only in the
sealed sidecar / connector process. The agent process (anything that builds a
`GovernedStack` or `GovernedActionBus`) must not be able to see one: a token
the agent can read lets it call the provider directly and skip `govern()`.

## What the code does

### Runtime check — `governed_stack.credential_guard.assert_agent_environment()`

Runs, fail closed (`RawCredentialError`):

1. in `GovernedStack.__init__` (before any engine exists);
2. in `GovernedActionBus.__init__` (a stack built earlier may predate a change);
3. again immediately before **every** bus `side_effect` (tokens can arrive
   after startup);
4. whenever the host calls it (e.g. on a timer) — it is cheap and idempotent.

It flags:

| Source | How | Reported as |
|---|---|---|
| Env var with a provider name | prefix (`GMAIL_`, `GOOGLE_`, `GRAPH_`, `MS_GRAPH_`, `OUTLOOK_`, `AZURE_`, `MSAL_`, `X_`, `TWITTER_`, `SLACK_`, `HAVEN_RELAY_`, …) + a credential segment (`TOKEN`, `SECRET`, `PASSWORD`, `CREDENTIALS`, `WEBHOOK`, `REFRESH`, `BEARER`, `API_KEY`, `ACCESS_KEY`, `CONSUMER_KEY`, …) | name |
| Env var with an odd name but a known token **value shape** | `xox?-`, `xapp-` (Slack), `ya29.` / `1//0…` (Google), long `AAAA…` (X bearer) | name |
| Well-known credential files readable by the agent | gcloud ADC / credential DBs, Azure MSAL cache, `~/.slack/credentials.json`, `~/.twurlrc`, Google quickstart `token.json` / `credentials.json` / `client_secret.json` in the cwd | path |
| Mounted secrets | provider-named entries in `/run/secrets`, `/var/run/secrets` | path |

Errors and log lines carry **names and paths only**. Values are matched in
memory and never stored, logged or returned; files are checked for existence
and readability and **never opened**. Empty env values are ignored.

Not flagged on purpose: `GOVERNANCE_*` (the gate's own config and API key),
LLM keys (`OPENAI_API_KEY`, …) and GitHub tokens — the agent legitimately
needs some of these and they do not reach a gated channel. See "Decisions".

### Sidecar allowlist — `HAVEN_PROCESS_ROLE=sidecar`

The process meant to hold tokens (the sealed connector / relay) is launched
with `HAVEN_PROCESS_ROLE=sidecar` in **its own** environment. With that role
the check returns `"sidecar"` and does not inspect credentials. Unset means
`agent`; any other value is refused (fail closed). Never set it in the agent's
launch environment.

### Lint — `scripts/lint_no_bypass.py`

Outside `SEALED_CONNECTOR_PREFIXES` (`connectors.py`, `sealed_mail.py`,
`sealed_mail_mcp.py`, `mail_relay*`, `credential_guard.py`) the lint fails on:

- literal provider-token env reads: `os.environ["GMAIL_TOKEN"]`,
  `os.environ.get/pop/setdefault(...)`, `os.getenv(...)`, or any `*env*`
  helper called with a provider-token name (same classifier as the runtime
  check, loaded from `credential_guard.py`);
- **dynamic** env access: `os.environ[name]`, `getenv(var)`,
  `os.environ.get(var)`, `os.environ.items()/keys()/values()`, iterating
  `os.environ` — unless the enclosing `Class.function` is listed in
  `DYNAMIC_ENV_REVIEWED` (today: `EnvKMSKeyProvider.__init__` and
  `sidecar._env`, both `GOVERNANCE_*` only). `os.environ.copy()` for a
  subprocess env is not flagged;
- provider SDK imports (`googleapiclient`, `google.oauth2`, `msal`, `msgraph`,
  `tweepy`, `slack_sdk`, …), provider client construction (`WebClient`,
  `ConfidentialClientApplication`, `build("gmail", …)`, …) and provider API
  hosts in non-docstring strings.

### Tests

`tests/test_credential_guard.py`; `tests/conftest.py` is the explicit test
mode: the pytest session (playing the agent) removes provider vars from its
own env up front and reports their names. It does not relax the check.

## What it does not do (honest limits)

- It runs **inside the agent's own process**. An agent with shell access can
  find tokens elsewhere on disk, in a keychain, under an unlisted path or an
  encoded value; read them between checks; spawn a process with
  `HAVEN_PROCESS_ROLE=sidecar`; or edit this code.
- Static lint is dodgeable (`getattr(os, "environ")`, `exec`, `subprocess`,
  raw sockets, code outside the scanned globs).
- `os.environ` can diverge from the process's original env block
  (`/proc/self/environ`); that is not read.

## The real boundary (follow-up, not in this PR)

**The agent process holds no credentials and has no network route to the
providers, so only the sidecar can reach them:**

1. Run the sidecar / connector (and #41's relay) as a **separate OS user or
   container** that owns the tokens (file mode 0600, or a secret manager
   only that identity can read). The agent's user cannot read them.
2. **Egress block** for the agent: deny the agent's user/container network
   access to `*.googleapis.com`, `graph.microsoft.com`,
   `login.microsoftonline.com`, `api.x.com` / `api.twitter.com`,
   `slack.com` — only the sidecar may reach them.
3. Agent ↔ sidecar over a local socket / spool the sidecar re-verifies
   (as #41 already does: chain, digest, ALLOW row).
4. Keep this tripwire on as a canary for drift.

## How #41 (draft relay) fits

#41 reads `HAVEN_RELAY_GMAIL_TOKEN` / `HAVEN_RELAY_GRAPH_TOKEN` per upload in
the partner-side relay process. Under this rule that process runs with
`HAVEN_PROCESS_ROLE=sidecar`; the same names in the agent's env trip the
check. `mail_relay*` is pre-listed as a sealed connector so #41's
`provider_from_env` does not trip the lint. The two PRs do not depend on each
other but both edit `scripts/lint_no_bypass.py` (docstring, imports,
`lint_paths`, `self_check`), so whichever merges second needs a rebase.

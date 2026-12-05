# No raw credentials in the agent process

Goal: the agent process holds **no** provider credentials or signing keys
and has **no** network route to providers (mail, calendar, social, …). Only
the relay can reach them, and only with what the governance gate approved and
sealed, once.

This page separates what **enforces** that from what only **detects** drift.
Do not read a tripwire as a seal.

## Enforcement (the boundary) — deployment, not Python

`deploy/no-creds/docker-compose.yml` is the enforcing artifact (carried from
PR #44 by Universe; relay swapped for #41's `mail_relay`). Its shape:

| Service | User | Network | Secrets (mounted only here) | Reaches |
|---|---|---|---|---|
| `sidecar` (gate, audit signing key, draft spool writer) | 10001 | `network_mode: none` | `governance_signing_key`, `governance_error_digest_key`; `HAVEN_PROCESS_ROLE=sidecar` | nothing; serves a Unix socket |
| `agent` (your image; default: repo `agent` stage) | 10002 | `agent_internal` (`internal: true`) | **none**; mounts only the socket volume | sidecar socket; the internet **only** via `egress-proxy` |
| `egress-proxy` (tinyproxy) | nobody | `agent_internal` + `egress` | none | only hosts in `egress-proxy/filter` (your model API); default deny |
| `relay` (`governed_stack.mail_relay`, split mode) | 10003 | `egress` | `relay_signing_key`, `provider_token`; gate **public** key as a config | providers (Drafts endpoints only) |
| `anchor-publisher` (PLACEHOLDER) | 10004 | `anchor_internal` (`internal: true`) | `governance_anchor_signing_key` | only `rekor.sigstore.dev`, via `anchor-egress-proxy` |

Draft flow: agent `POST /v1/mail/draft` on the socket -> the sidecar runs
`SealedMailAdapter` (govern() + a signed **seal row** binding the govern
`entry_id` to the full content hash incl. recipients) and writes the spool ->
the relay opens a read-only snapshot of the gate DB verified with the gate's
public key, re-verifies the draft against the govern row AND the seal, then
**claims** the ALLOW row (atomic UPSERT in its own signed DB; at most once;
reopened only for the same content after `retry_later`) before any upload.
The agent cannot write the spool (no volume, not in group 10011), and no
signing key is mounted into its container. The relay never holds the gate key.

**Status: run by hand; the CI job is NOT in this repo yet.**
`tests/boundary/check_agent_boundary.py` (credential scan + TCP/TLS to provider
hosts, direct and via the proxy, plus raw IPs, must fail; the gate socket must
answer) was run inside the agent container after `docker compose up` on a dev
box, and fails when run in the relay container (control). The workflow that
would run both on every push/PR (`agent-boundary.yml`) is held back as a patch
pending Damien's review (pushing a workflow needs the GitHub `workflow` scope,
deliberately not granted). Until it is pushed from his login, green CI does not
cover the boundary.

## Tripwires (detect only)

These run inside the agent's own process (or as a static scan of this repo).
They catch misconfiguration and casual bypass. They are not the security
boundary.

### Runtime — `governed_stack.credential_boundary`

Agent self-test: env vars by **name** and by **value shape** (odd names do
not hide a token), files an env var points at, known credential files,
`token.json`-style files in the working dir, every readable file in
`/run/secrets`, `/var/run/secrets`, `/etc/secrets`, keychain stores, and TCP
reachability of provider hosts (direct and through `HTTPS_PROXY`).
`require_clean()` / the CLI refuse to start (exit 3, no `exec`);
`BoundaryWatch` re-checks on demand and on a timer for things that arrive
after start-up.

`tests/boundary/check_agent_boundary.py` uses this scanner (and
`credential_guard` below) when it runs inside the agent container.

### Runtime — `governed_stack.credential_guard.assert_agent_environment()`

Fail-closed tripwire (`RawCredentialError`) that runs:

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
| Governance secrets (`AGENT_FORBIDDEN_NAMES`) | env vars `GOVERNANCE_ERROR_DIGEST_KEY` / `_FILE` and `GOVERNANCE_ANCHOR_SIGNING_KEY` / `_FILE` with a non-empty value | name |
| Governance key files | the readable file either `*_KEY_FILE` var points to, and secret-dir entries whose normalised name starts with `governance_error_digest_key` or `governance_anchor_signing_key` | path |

Errors and log lines carry **names and paths only**. Values are matched in
memory and never stored, logged or returned; files are checked for existence
and readability and **never opened**. Empty env values are ignored.

The error-digest HMAC key (docs/ERROR_DIGEST.md) and the audit-head anchor
signing key belong to the sidecar / relay / anchor-publisher, not the agent.
If the agent can read them, the HMAC or signature protects nothing against
the agent, so they trip the check like a provider token.

`HAVEN_RELAY_GMAIL_TOKEN` / `HAVEN_RELAY_GRAPH_TOKEN` (the draft relay's
tokens) in the agent's env also trip the check. The relay process itself is
launched with the sidecar role below.

Not flagged on purpose: other `GOVERNANCE_*` names (the gate's own config and
API key), LLM keys (`OPENAI_API_KEY`, …) and GitHub tokens — the agent
legitimately needs some of these and they do not reach a gated channel.

#### Sidecar allowlist — `HAVEN_PROCESS_ROLE=sidecar`

The process meant to hold tokens (the sealed connector / relay / sidecar) is
launched with `HAVEN_PROCESS_ROLE=sidecar` in **its own** environment. With
that role the check returns `"sidecar"` and does not inspect credentials.
Unset means `agent`; any other value is refused (fail closed). Never set it
in the agent's launch environment.

The role is read **once**, when `governed_stack.credential_guard` is first
imported, and cached (`_STARTUP_ROLE`). A later
`os.environ["HAVEN_PROCESS_ROLE"] = "sidecar"` does not switch the check
off: if the process started as `agent` and the live value now says anything
else, the check refuses (`RawCredentialError` naming `HAVEN_PROCESS_ROLE`).
Passing an explicit `environ` mapping (tests / launchers) is read instead
and can only make the role stricter: an unknown role in either side wins
(refused), then `agent` in either wins. The mapping never changes the cache.

### Lint — `scripts/lint_no_bypass.py`

A static scan for direct connector calls and for raw credential access.
Outside `SEALED_CONNECTOR_PREFIXES` (`connectors.py`, `sealed_mail.py`,
`sealed_mail_mcp.py`, `mail_relay*`, `credential_guard.py`) the lint fails on:

- literal provider-token env reads: `os.environ["GMAIL_TOKEN"]`,
  `os.environ.get/pop/setdefault(...)`, `os.getenv(...)`, or any `*env*`
  helper called with a provider-token name (same classifier as
  `credential_guard`);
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

Modules whose provider host names are a DENY/probe list
(`credential_boundary.py`) are exempt from the host-name rule only; every
other raw-credential rule still applies.

In every `src/**/*.py` (sealed connectors included) it also fails on any
**write** to `HAVEN_PROCESS_ROLE` — `os.environ[...] =` / `del`,
`setdefault` / `pop` / `update` (dict or keyword), `os.putenv` / `unsetenv`,
by literal or the `ROLE_ENV` constant — and on assigning or `setattr`-ing
`_STARTUP_ROLE` outside `credential_guard.py`.

`error_digest.key_status` is not on the reviewed list: it reads the env
through a local `env` alias, which the lint does not recognise as
`os.environ`, so it is not flagged (it reads only
`GOVERNANCE_ERROR_DIGEST_KEY[_FILE]`). That alias form is itself a lint
blind spot.

### Tests

- `tests/test_credential_guard.py` for the tripwire; `tests/conftest.py` is
  the explicit test mode: the pytest session (playing the agent) removes
  provider vars from its own env up front and reports their names. It does
  not relax the check.
- `tests/test_credential_boundary.py`, `tests/boundary/check_agent_boundary.py`,
  `tests/test_boundary_check_unit.py`, and `tests/test_log_leak_check_unit.py`
  for the deployment scanners and leak check.

### Why these are tripwires (honest limits)

- Code in the agent process can skip or patch them; an agent with shell
  access can find tokens elsewhere on disk, in a keychain, under an unlisted
  path or an encoded value; read them between checks; spawn a process with
  `HAVEN_PROCESS_ROLE=sidecar`; set the role in its own env before
  `governed_stack` is first imported; patch `_STARTUP_ROLE` from code by a
  form the lint misses; or edit this code.
- Shape rules miss opaque tokens under innocuous names; the egress probe
  tests a fixed host:port list (raw IPs, other ports, DoH, unlisted providers
  are invisible to it); D-Bus Secret Service, cloud metadata endpoints and
  other processes' memory are not inspected; anything between two checks is
  missed.
- In a single-process dev setup where the agent runs the stack in-process,
  the stack legitimately holds the digest key, so `credential_guard` will
  refuse unless the process is started as `sidecar` — which is the same as
  saying the agent and the key share a process (see docs/ERROR_DIGEST.md).
- Static lint is dodgeable (`getattr(os, "environ")`, `exec`, `subprocess`,
  raw sockets, code outside the scanned globs).
- `os.environ` can diverge from the process's original env block
  (`/proc/self/environ`); that is not read.

## Residuals

- **Socket = full gate API.** Any process with the socket can call every
  `/v1/*` endpoint, including `/v1/review/resolve`. Put an API key on the
  sidecar (`GOVERNANCE_API_KEY`) and keep resolve off the agent's path.
- **One ALLOW, one draft.** govern() reuses an `entry_id` for identical
  subject/body, so the same text to two different recipient sets: the second
  is refused (`allow_row_consumed_by_other_content`). Intended by "each ALLOW
  row at most once"; re-propose with changed text if needed.
- **Error-digest key is sidecar-only**, so relay error digests report
  `error_hmac_reason: no_key` (class + size bucket only). Mount a separate
  relay digest key if relay digests must be keyed.
- **Anchor publisher is a placeholder** (no sink; Rekor sink is a separate
  PR). The local truncation anchor (#35) is not checked on the relay's gate
  snapshot.
- `sealed_mail_mcp` in-process in an agent container now has no persisted key
  and no spool access; use the sidecar endpoint instead.
- **Out of scope:** cloud-metadata (169.254.169.254) blocking (use the
  runtime's metadata-off settings); Kubernetes manifests / NetworkPolicy.

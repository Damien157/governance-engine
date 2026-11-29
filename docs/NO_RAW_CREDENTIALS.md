# No raw credentials in the agent process

Goal: the agent process holds **no** provider credentials and has **no**
network route to providers (mail, calendar, social, …). Only the provider
relay can reach them, and only with what the governance gate approved.

This page separates what **enforces** that from what only **detects** drift.
Do not read a tripwire as a seal.

## Enforcement (the boundary) — deployment, not Python

`deploy/no-creds/docker-compose.yml` is the enforcing artifact. Its shape:

| Service | User | Network | Secrets | Reaches |
|---|---|---|---|---|
| `sidecar` (governance check, audit key) | 10001 | `network_mode: none` | audit signing key on its own volume | nothing; serves a Unix socket |
| `agent` (your image) | 10002 | `agent_internal` (`internal: true`, no route off host) | **none** | sidecar socket; the internet **only** via `egress-proxy` |
| `egress-proxy` (tinyproxy) | nobody | `agent_internal` + `egress` | none | only hosts in `egress-proxy/filter` (your model API); default deny |
| `relay` (`governed_stack.provider_relay`) | 10003 | `egress` | `provider_token` (only service with a secret) | providers |

What enforces: the OS/container runtime — separate UIDs, no secret mounted
into the agent, an internal-only network, and an allowlisting proxy with
`FilterDefaultDeny Yes`. If those hold, agent code cannot reach a provider or
read a provider credential whatever it does with `os.environ`, `getattr`,
or `importlib`.

**Status: not executed.** CI parses the compose file and asserts the
invariants (agent: no secrets, internal-only networks, tripwire entrypoint,
distinct UID; relay is the only service with secrets; sidecar has no network;
proxy allowlist admits no provider host). Nobody has run `docker compose up`
on it in the PR that added it. Verify on your host (e.g. from the agent
container: `python -m governed_stack.credential_boundary` must print clean,
and `curl -x http://egress-proxy:8888 https://gmail.googleapis.com` must fail).

## Transport (supports the boundary, does not create it)

- `governed_stack.sidecar.create_unix_server` / `run_sidecar.py --unix-socket`
  (env `GOVERNANCE_UNIX_SOCKET`): the sidecar on an `AF_UNIX` socket, mode
  `0660`, so the agent needs no network to reach the gate.
  `UnixHTTPConnection` is the agent-side client.
- `governed_stack.provider_relay`: loads the provider credential **from a
  file** (mounted secret) only; verifies every spooled draft
  (`decision == ALLOW`, `kind == draft`, recomputed `content_sha256`) and
  moves anything else to `rejected/` without calling the backend. Ships a
  log-only backend; a real Gmail/Graph backend is a plug-in
  (`--backend module:factory`).

## Tripwires (detect only)

- `governed_stack.credential_boundary` — agent self-test:
  env vars by **name** and by **value shape** (odd names do not hide a token),
  files an env var points at, known credential files, `token.json`-style
  files in the working dir, every readable file in `/run/secrets`,
  `/var/run/secrets`, `/etc/secrets`, keychain stores, and TCP reachability of
  provider hosts (direct and through `HTTPS_PROXY`). `require_clean()` /
  the CLI refuse to start (exit 3, no `exec`); `BoundaryWatch` re-checks on
  demand and on a timer for things that arrive after start-up.
- `scripts/lint_no_bypass.py` — static scan for direct connector calls.

Why these are tripwires: code in the agent process can skip or patch them;
shape rules miss opaque tokens under innocuous names; the egress probe tests a
fixed host:port list (raw IPs, other ports, DoH, unlisted providers are
invisible to it); D-Bus Secret Service, cloud metadata endpoints and other
processes' memory are not inspected; anything between two checks is missed.

## Residuals

See the PR description / `docs/BUGFIXES.md` entry; summary:

- **Accepted:** spool forgery — the agent container can write the outbox, so
  it can write a self-consistent draft that never went through the gate. The
  relay's digest check proves integrity, not authorization. Bounded to a
  draft (no send path). Follow-up: bind each spooled draft to its signed
  ALLOW audit row (`entry_id`).
- **Accepted:** `sealed_mail_mcp` runs in-process with `GovernedStack` inside
  the agent container (stdio MCP), so the sealed-mail audit signing key is
  reachable from the agent container. Moving draft proposals behind the
  Unix-socket sidecar removes that; out of scope here.
- **Out of scope:** a real provider backend for the relay; cloud-metadata
  (169.254.169.254) blocking (use the runtime's metadata-off settings);
  Kubernetes manifests / NetworkPolicy; systemd units.

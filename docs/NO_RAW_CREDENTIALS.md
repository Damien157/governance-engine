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

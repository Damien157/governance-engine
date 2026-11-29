# deploy/no-creds secrets

Files under `deploy/no-creds/secrets/` (gitignored, never committed). Each is
mounted into ONE service only; the agent gets none.

| File | Mounted into | What |
|---|---|---|
| `governance_signing_key.pem` | sidecar | gate audit signing key (RSA PEM) |
| `governance_signing_key.pub.pem` | relay (config, public) | verifies the gate audit chain |
| `governance_error_digest_key` | sidecar | error-digest HMAC key (>= 32 bytes) |
| `relay_signing_key.pem` | relay | relay's own audit DB key |
| `provider_token` | relay | Gmail / Graph access token (Drafts scope only) |
| `governance_anchor_signing_key` | anchor-publisher | anchor signing key (placeholder service) |

Dev/CI: `deploy/no-creds/make-dev-secrets.sh` generates throwaway values and
prints file names only. Production: provision from your secret store. Compose
(non-swarm) bind-mounts secret files with host permissions, so make each file
readable by its service UID (sidecar 10001, relay 10003, anchor-publisher
10004) and nobody else on the host.

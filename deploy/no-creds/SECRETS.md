Put the provider credential (e.g. a Gmail OAuth refresh token) in
deploy/no-creds/secrets/provider_token (mode 0400, never committed).
Only the `relay` service mounts it. The agent and sidecar never see it.

#!/bin/sh
# DEV/CI ONLY: generate throwaway secrets for deploy/no-creds/ into
# ./secrets (gitignored). Production: provision each from your secret store;
# see SECRETS.md. Prints file names only, never contents.
set -eu
cd "$(dirname "$0")"
mkdir -p secrets
umask 077
gen_rsa() { [ -s "secrets/$1" ] || openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "secrets/$1" 2>/dev/null; }
gen_rsa governance_signing_key.pem
gen_rsa relay_signing_key.pem
[ -s secrets/governance_signing_key.pub.pem ] || openssl pkey -in secrets/governance_signing_key.pem -pubout -out secrets/governance_signing_key.pub.pem
[ -s secrets/governance_error_digest_key ] || openssl rand -hex 32 | tr -d '\n' > secrets/governance_error_digest_key
# Anchor key: ECDSA P-256 PEM (governed_stack.anchor_key, #56), separate from every other key.
[ -s secrets/governance_anchor_signing_key ] || openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out secrets/governance_anchor_signing_key 2>/dev/null
[ -s secrets/provider_token ] || printf 'dev-placeholder-not-a-real-token' > secrets/provider_token
# Compose (non-swarm) bind-mounts secret files with host permissions, and
# each service runs as its own non-root UID: make them readable inside the
# one container each is mounted into. Isolation comes from mounting each
# secret into one service only, not from these modes.
chmod 0444 secrets/*
ls -1 secrets

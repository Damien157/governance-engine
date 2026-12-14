#!/usr/bin/env bash
# Tag a governance-engine release, only after the commit has passed CI and the
# same checks pass locally. Creates the tag locally; pushing is up to you.
#
#   scripts/release.sh <tag> [commit]      e.g. scripts/release.sh v2.1.0
#
# Defaults: commit = HEAD, which must be origin/main. Requires: a clean tree on
# main, the `gh` CLI signed in (to confirm CI passed on that exact commit), and
# the dev + solver dependencies installed (`pip install -e ".[dev]"` and
# `pip install -r requirements.txt`), as CI has.
set -euo pipefail

die() { echo "ERROR: $*" >&2; exit 1; }

TAG_NAME="${1:-}"
TARGET="${2:-HEAD}"

if [[ -z "$TAG_NAME" ]]; then
  echo "Usage: scripts/release.sh <tag-name> [commit]   (e.g. scripts/release.sh v2.1.0)"
  echo ""
  echo "Existing tags (most recent first):"
  git tag --sort=-creatordate | head -n 10 || true
  exit 1
fi
[[ "$TAG_NAME" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] \
  || die "tag must look like v1.2.3 or v1.2.3-rc.1, got '${TAG_NAME}'"

cd "$(git rev-parse --show-toplevel)"

echo "==> 1. Tags and target"
git fetch --tags --quiet origin
git fetch --quiet origin main
git rev-parse -q --verify "refs/tags/${TAG_NAME}" >/dev/null && die "tag '${TAG_NAME}' already exists"

[[ "$(git rev-parse --abbrev-ref HEAD)" == "main" ]] \
  || die "expected branch 'main', on '$(git rev-parse --abbrev-ref HEAD)'"
[[ -z "$(git status --porcelain)" ]] || { git status --short >&2; die "working tree is not clean"; }

TARGET_FULL="$(git rev-parse --verify "${TARGET}^{commit}")" || die "no such commit: ${TARGET}"
[[ "$(git rev-parse HEAD)" == "$TARGET_FULL" ]] \
  || die "HEAD ($(git rev-parse --short HEAD)) is not the target (${TARGET_FULL:0:7})"
[[ "$(git rev-parse origin/main)" == "$TARGET_FULL" ]] \
  || die "target ${TARGET_FULL:0:7} is not origin/main ($(git rev-parse --short origin/main)); pull or push first"

echo "==> 2. CI passed on ${TARGET_FULL:0:7}"
command -v gh >/dev/null || die "the gh CLI is needed to confirm CI passed"
CI_OK="$(gh run list --commit "$TARGET_FULL" --workflow CI --status success --limit 1 \
          --json databaseId --jq 'length')" || die "could not query CI runs (is gh signed in?)"
[[ "$CI_OK" == "1" ]] || die "no successful CI run for ${TARGET_FULL:0:7}; wait for CI or fix it"

echo "==> 3. The same checks CI runs"
python3 scripts/lint_no_bypass.py --self-check
python3 scripts/lint_no_bypass.py
python3 tools/find_exact_decision_compares.py src/
ruff check src/governed_stack
mypy src/governed_stack
python3 certified_governance_unified.py          # engine self-test; non-zero on any failure
python3 scripts/run_all_works_tests.py

[[ -z "$(git status --porcelain --untracked-files=no)" ]] \
  || { git status --short >&2; die "the checks modified tracked files"; }

echo "==> 4. Tag"
if git config --get user.signingkey >/dev/null; then
  git tag -s "$TAG_NAME" "$TARGET_FULL" -m "governance-engine ${TAG_NAME}"
  echo "Signed tag '${TAG_NAME}' created at ${TARGET_FULL:0:7}."
else
  git tag -a "$TAG_NAME" "$TARGET_FULL" -m "governance-engine ${TAG_NAME}"
  echo "Annotated (unsigned) tag '${TAG_NAME}' created at ${TARGET_FULL:0:7}."
  echo "Set git config user.signingkey to make signed tags."
fi
echo "Push with: git push origin ${TAG_NAME}"

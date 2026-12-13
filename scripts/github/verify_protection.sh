#!/usr/bin/env bash
set -euo pipefail
REPO="${1:?uso: verify_protection.sh OWNER/REPO}"
failed=0
for b in dev test main; do
  types=$(gh api "repos/$REPO/rules/branches/$b" --jq '.[].type' 2>/dev/null || true)
  for type in pull_request required_status_checks non_fast_forward deletion; do
    if grep -Fxq "$type" <<<"$types"; then echo "PASS $b $type"; else echo "FAIL $b $type"; failed=1; fi
  done
done
exit "$failed"

#!/usr/bin/env bash
set -euo pipefail
REPO="${1:?uso: verify_protection.sh OWNER/REPO}"
for b in dev test main; do
  name="protect-$b"
  id=$(gh api "repos/$REPO/rulesets" --jq ".[] | select(.name == \"$name\") | .id")
  if [[ -z "$id" ]]; then
    echo "FAIL $b: ruleset $name no encontrado" >&2
    exit 1
  fi
  ruleset=$(gh api "repos/$REPO/rulesets/$id")
  jq -e '
    .enforcement == "active" and
    (.bypass_actors | length == 0) and
    any(.rules[]; .type == "pull_request" and
      .parameters.required_approving_review_count == 1 and
      .parameters.require_code_owner_review == true) and
    any(.rules[]; .type == "required_status_checks" and
      any(.parameters.required_status_checks[];
        .context == "DevSecOps Gate" and .integration_id == 15368))
  ' <<<"$ruleset" >/dev/null
  types=$(gh api "repos/$REPO/rules/branches/$b" --jq '.[].type')
  for type in pull_request required_status_checks non_fast_forward deletion; do
    grep -Fxq "$type" <<<"$types"
  done
  echo "PASS $b: active, no bypass, 1 approval + code owner, DevSecOps Gate required"
done

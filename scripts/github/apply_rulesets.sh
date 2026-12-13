#!/usr/bin/env bash
set -euo pipefail
REPO="${1:?uso: apply_rulesets.sh OWNER/REPO}"
for b in dev test main; do
  f=".github/rulesets/$b.json"; name=$(jq -r .name "$f")
  id=$(gh api "repos/$REPO/rulesets" --jq ".[] | select(.name == \"$name\") | .id" || true)
  if [[ -n "${id:-}" ]]; then
    gh api -X PUT "repos/$REPO/rulesets/$id" --input "$f" >/dev/null
    echo "actualizado $name ($id)"
  else
    gh api -X POST "repos/$REPO/rulesets" --input "$f" >/dev/null
    echo "creado $name"
  fi
done

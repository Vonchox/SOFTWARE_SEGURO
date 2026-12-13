#!/usr/bin/env bash
set -euo pipefail
id="${1:?ID}"; pr="${2:?PR}"; out="docs/EVIDENCIAS/$id"; mkdir -p "$out"
 gh pr view "$pr" --json number,title,baseRefName,headRefName,mergeStateStatus,statusCheckRollup,url > "$out/pr.json"
 gh pr checks "$pr" > "$out/checks.txt" || true
 gh pr view "$pr" --json headRefOid > "$out/head.json"
echo "Evidencia recolectada en $out"

#!/usr/bin/env bash
set -euo pipefail
id="${1:-}"
case "$id" in
  --help|-h|"") echo "Uso: run_scenario.sh <E01|E02|...|E12> [--watch]"; exit 0;;
esac
branch="feature/${id,,}-scenario"
git switch dev >/dev/null 2>&1 || git switch -c dev main
git switch -c "$branch" >/dev/null
patch="demo/patches/${id}.patch"
if [[ -f "$patch" ]]; then git apply "$patch"; fi
mkdir -p docs/EVIDENCIAS/"$id"
echo "Rama preparada: $branch" >&2
echo "PR destino sugerido: $([[ $id == E01 || $id == E02 || $id == E08 || $id == E09 || $id == E10 || $id == E12 ]] && echo dev || echo según flujo)"

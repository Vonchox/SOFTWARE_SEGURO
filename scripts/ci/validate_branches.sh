#!/usr/bin/env bash
set -euo pipefail
base="${BASE_REF:?}"; head="${HEAD_REF:?}"; head_repo="${HEAD_REPO:?}"; base_repo="${BASE_REPO:?}"
fail() { echo "::error title=Flujo de ramas inválido::$1"; exit 1; }
[[ "$head_repo" == "$base_repo" ]] || fail "No se aceptan PRs desde forks"
case "$base" in
  dev)
    [[ "$head" =~ ^feature/[A-Za-z0-9._/-]+$ ]] || fail "Hacia dev solo se acepta feature/* (origen: $head)"
    stage="dev" ;;
  test)
    [[ "$head" == "dev" ]] || fail "Hacia test solo se acepta dev (origen: $head)"
    stage="test" ;;
  main)
    [[ "$head" == "test" ]] || fail "Hacia main solo se acepta test (origen: $head)"
    stage="main" ;;
  *) fail "Rama destino no gobernada: $base" ;;
esac
echo "stage=$stage" >> "${GITHUB_OUTPUT:?}"
echo "Flujo válido: $head -> $base (etapa $stage)"

#!/usr/bin/env bash
set -euo pipefail

# Orquesta un escenario E01–E12 del plan contra GitHub y deja la evidencia en
# docs/EVIDENCIAS/<ID>/. El registro de escenarios (demo/patches/manifest.json)
# es la única fuente de verdad: qué parche, qué rama destino y qué resultado se
# espera, de modo que la ejecución y la verificación local no pueden divergir.
#
# Uso: scripts/demo/run_scenario.sh <E01..E12> [--watch|--no-watch] [--close]
#       make demo-scenario ID=E02 FLAGS=--watch

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

usage() {
  cat <<'EOF'
Uso: scripts/demo/run_scenario.sh <E01..E12> [--watch|--no-watch] [--close] [--force]

  --watch      espera a que termine el gate (por defecto)
  --no-watch   solo crea el PR y sale
  --close      cierra el PR al terminar (para escenarios que no deben mergearse)
  --force      re-ejecuta un escenario que ya tiene evidencia (E07)

Requiere `gh` autenticado y un árbol de trabajo limpio. El script cambia de
rama; al salir vuelve a la rama en la que estabas y borra las variables de
simulación que haya creado.
EOF
}

ID="${1:-}"
shift || true
WATCH=1
CLOSE=0
FORCE=0
for arg in "$@"; do
  case "$arg" in
    --watch) WATCH=1 ;;
    --no-watch) WATCH=0 ;;
    --close) CLOSE=1 ;;
    --force) FORCE=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "opción desconocida: $arg" >&2; usage; exit 2 ;;
  esac
done

[[ "$ID" =~ ^E(0[1-9]|1[0-2])$ ]] || { usage; exit 2; }
command -v gh >/dev/null 2>&1 || { echo "Falta el cliente gh" >&2; exit 2; }
git diff --quiet && git diff --cached --quiet || {
  echo "El árbol de trabajo está sucio: haz commit o stash antes de ejecutar un escenario" >&2
  exit 2
}

REPO="$(gh repo view --json nameWithOwner --jq .nameWithOwner)"
TIMEOUT="${DEVSECOPS_SCENARIO_TIMEOUT:-1800}"

SPEC="$(python3 - "$ID" <<'PY'
import json, sys
manifest = json.load(open("demo/patches/manifest.json", encoding="utf-8"))
if sys.argv[1] not in manifest:
    sys.exit(f"escenario sin registro en el manifiesto: {sys.argv[1]}")
print(json.dumps(manifest[sys.argv[1]]))
PY
)"

field() {
  python3 -c '
import json, sys
value = json.loads(sys.argv[1]).get(sys.argv[2])
if value is None:
    print("")
elif isinstance(value, str):
    print(value)
else:
    print(json.dumps(value))
' "$SPEC" "$1"
}

TITLE="$(field title)"
TARGET="$(field target)"
BASE_REF="$(field base)"
PATCH="$(field patch)"
FIX_PATCH="$(field fix_patch)"
HEAD_OVERRIDE="$(field head)"
EXPECTED_BRANCH_BLOCK="$(field expected_branch_block)"

# ── limpieza garantizada ─────────────────────────────────────────────────────
ORIGIN_BRANCH="$(git rev-parse --abbrev-ref HEAD)"
EVID_OUT="docs/EVIDENCIAS/$ID"
EVID="$(mktemp -d "${TMPDIR:-/tmp}/evidencia-$ID-XXXXXX")"
CREATED_VARS=()
restore() {
  git switch -q "$ORIGIN_BRANCH" 2>/dev/null || true
  # La evidencia se recolecta en una carpeta temporal: si se escribiera dentro
  # del repo, git la borraría al volver a la rama original.
  if [[ -d "$EVID" ]]; then
    mkdir -p "$EVID_OUT"
    cp -r "$EVID"/. "$EVID_OUT"/ 2>/dev/null || true
    rm -rf "$EVID"
  fi
  local var
  for var in "${CREATED_VARS[@]:-}"; do
    [[ -n "$var" ]] || continue
    gh variable delete "$var" --repo "$REPO" >/dev/null 2>&1 || true
    echo "variable $var eliminada"
  done
}
trap restore EXIT

set_var() {
  gh variable set "$1" --repo "$REPO" --body "$2" >/dev/null
  CREATED_VARS+=("$1")
  echo "variable $1=$2 activada (se borrará al salir)"
}

echo "── Escenario $ID: $TITLE"

# ── utilidades ───────────────────────────────────────────────────────────────
gate_status() { # <pr> → pass|fail|pending|cancel|skipping
  gh pr checks "$1" --repo "$REPO" --json name,bucket 2>/dev/null |
    python3 -c '
import json, sys
try:
    checks = json.load(sys.stdin)
except Exception:
    print("pending")
    raise SystemExit
for check in checks:
    if check.get("name") == "DevSecOps Gate":
        print(check.get("bucket") or "pending")
        break
else:
    print("pending")
'
}

wait_gate() { # <pr> → imprime el estado final del gate
  local pr="$1" status="pending" deadline=$((SECONDS + TIMEOUT))
  if [[ "$WATCH" -eq 0 ]]; then
    echo "gate=pendiente (--no-watch)" >&2
    echo "pending"
    return 0
  fi
  echo "esperando el gate del PR #$pr (máx ${TIMEOUT}s)…" >&2
  while (( SECONDS < deadline )); do
    status="$(gate_status "$pr")"
    if [[ "$status" != "pending" && "$status" != "" ]]; then
      break
    fi
    sleep 15
  done
  echo "gate=$status" >&2
  echo "$status"
}

open_pr() { # <base> <head> <title> <body> → número de PR
  local base="$1" head="$2" title="$3" body="$4" pr url
  pr="$(gh pr list --repo "$REPO" --head "$head" --base "$base" --state open \
        --json number --jq '.[0].number' 2>/dev/null || true)"
  if [[ -n "$pr" && "$pr" != "null" ]]; then
    echo "$pr"
    return 0
  fi
  # `gh pr create` imprime la URL del PR en stdout.
  url="$(gh pr create --repo "$REPO" --base "$base" --head "$head" \
    --title "$title" --body "$body" | tail -n 1)"
  echo "${url##*/}"
}

STEP=0
trivial_change() { # <mensaje> → deja un cambio inocuo commiteado en la rama actual
  STEP=$((STEP + 1))
  mkdir -p demo/scenarios
  {
    echo "# Escenario $ID — $TITLE"
    echo
    echo "Rama: \`$(git rev-parse --abbrev-ref HEAD)\` · intento $STEP."
    echo "Generado por \`scripts/demo/run_scenario.sh $ID\`."
    echo
    echo "Cambio inocuo: no introduce ninguna función, endpoint ni configuración nueva."
  } > "demo/scenarios/$ID.md"
  git add "demo/scenarios/$ID.md"
  git commit -q -m "[$ID] $TITLE"
}

collect() { # <pr|->
  EVIDENCE_DIR="$EVID" bash scripts/demo/collect_evidence.sh "$ID" "$1" || true
}

# ── escenario: push directo rechazado (E11) ──────────────────────────────────
run_e11() {
  local out="$EVID/direct_push.txt" branch="e11-direct-push-check" ok=0
  mkdir -p "$EVID"
  git fetch origin -q
  {
    echo "Scenario E11: direct push rejection"
    echo "Date: $(date -u +%F)"
    echo "Actor: $(gh api user --jq .login) ($(gh api user --jq .role 2>/dev/null || echo '?'))"
  } > "$out"
  local target sha before
  for target in dev test main; do
    before="$(gh api "repos/$REPO/branches/$target" --jq .commit.sha)"
    git switch -q -C "$branch" "$before"
    git commit -q --allow-empty -m "[$ID] intento de push directo a $target"
    sha="$(git rev-parse HEAD)"
    echo "" >> "$out"
    echo "Target tested: $target" >> "$out"
    echo "Command: git push origin HEAD:$target" >> "$out"
    echo "Local test commit: $sha" >> "$out"
    echo "Observed remote response:" >> "$out"
    start=$(( $(wc -l < "$out") + 1 ))
    if git push origin "HEAD:$target" >> "$out" 2>&1; then
      echo "Result: FAIL para $target (el push fue aceptado)" >> "$out"
      echo "::error::Push aceptado en $target" >&2
      return 1
    elif tail -n +"$start" "$out" | grep -Eq 'GH013|GH006'; then
      echo "Result: PASS para $target (rechazado por las reglas del repositorio)" >> "$out"
      ok=$((ok + 1))
    fi
  done
  git switch -q "$ORIGIN_BRANCH"
  git branch -D "$branch"
  echo ""
  if [[ "$ok" -eq 3 ]]; then
    echo "PASS E11: push directo rechazado en dev, test y main"
  else
    echo "FAIL E11: solo $ok de 3 ramas rechazaron el push" >&2
    return 1
  fi
  collect -
}

# ── escenario: branch-policy bloquea la combinación (E03/E04/E05) ───────────
run_branch_block() {
  if [[ "$EXPECTED_BRANCH_BLOCK" != "true" ]]; then
    echo "El manifiesto no marca expected_branch_block para $ID" >&2
    return 2
  fi
  local branch="${HEAD_OVERRIDE:-$BRANCH}"
  git fetch origin -q
  if [[ -z "$HEAD_OVERRIDE" ]]; then
    branch="$BRANCH-$(git rev-parse --short origin/dev)-$$"
    git switch -q -c "$branch" origin/dev
    trivial_change "$TITLE"
    git push -q -u origin "$branch"
  fi
  local pr
  pr="$(open_pr "$TARGET" "$branch" "[$ID] $TITLE" "Escenario de demostración: la combinación \`$branch -> $TARGET\` no está permitida por \`scripts/ci/validate_branches.sh\`.")"
  echo "PR #$pr abierto: $branch -> $TARGET"
  local status
  status="$(wait_gate "$pr")"
  collect "$pr"
  if [[ "$CLOSE" -eq 1 ]]; then
    gh pr close "$pr" --repo "$REPO" --comment "Escenario $ID cerrado: la combinación queda bloqueada." >/dev/null || true
    echo "PR #$pr cerrado"
  fi
  if [[ "$status" == "fail" ]] && grep -Eq "^branch-policy[[:space:]]+fail" "$EVID/checks.txt"; then
    echo "PASS $ID: gate en rojo (branch-policy rechaza $branch -> $TARGET)"
    return 0
  fi
  echo "FAIL $ID: gate=$status, se esperaba fail (bloqueo por política de ramas)" >&2
  return 1
}

# ── escenario: promoción de rama (E06/E07) ──────────────────────────────────
run_promotion() {
  local head="${HEAD_OVERRIDE:-$BASE_REF}" pr
  git fetch origin -q
  pr="$(open_pr "$TARGET" "$head" "[$ID] $TITLE" "Escenario de demostración: promoción \`$head -> $TARGET\` con controles de la etapa.")"
  echo "PR #$pr abierto: $head -> $TARGET"
  local status
  status="$(wait_gate "$pr")"
  collect "$pr"
  if [[ "$status" != "pass" ]]; then
    echo "FAIL $ID: gate=$status, se esperaba pass" >&2
    return 1
  fi
  echo "PASS $ID: controles en verde para $head -> $TARGET"
  if [[ "$CLOSE" -eq 1 ]]; then
    if gh pr merge "$pr" --repo "$REPO" --squash >/dev/null 2>&1; then
      echo "PR #$pr mergeado"
    else
      echo "PR #$pr NO se pudo mergear: requiere aprobación de otro revisor (1 aprobación + code owner)" | tee -a "$EVID/aprobacion.txt"
    fi
  fi
}

# ── escenario: PR con parche hacia dev (E01/E02/E09/E10/E12) ────────────────
run_patch() {
  local branch="$BRANCH" pr
  git fetch origin -q
  git switch -q -C "$branch" origin/dev

  git apply "demo/patches/$PATCH"
  git add -A
  git commit -q -m "[$ID] $TITLE"
  git push -q -u origin "$branch"
  pr="$(open_pr "$TARGET" "$branch" "[$ID] $TITLE" "Escenario de demostración \`$ID\`: $TITLE.")"
  echo "PR #$pr abierto ($branch -> $TARGET)"

  local status
  status="$(wait_gate "$pr")"

  # E10: primer commit en rojo; la corrección debe llevarlo a verde.
  if [[ -n "$FIX_PATCH" ]]; then
    if [[ "$status" != "fail" ]]; then
      echo "FAIL $ID: gate=$status tras el parche vulnerable, se esperaba fail" >&2
      collect "$pr"
      return 1
    fi
    echo "rojo confirmado; aplicando la corrección ($FIX_PATCH)…"
    git apply "demo/patches/$FIX_PATCH"
    git add -A
    git commit -q -m "[$ID] corrección: elimina la vulnerabilidad introducida"
    git push -q origin "$branch"
    status="$(wait_gate "$pr")"
    collect "$pr"
    if [[ "$status" == "pass" ]]; then
      echo "PASS $ID: rojo → verde tras el commit de corrección"
      return 0
    fi
    echo "FAIL $ID: gate=$status tras corregir, se esperaba pass" >&2
    return 1
  fi

  collect "$pr"

  local expected
  expected="$(field expected_gate)"
  if [[ "$expected" == "green" && "$status" == "pass" ]]; then
    echo "PASS $ID: gate en verde"
    return 0
  fi
  if [[ "$expected" == "red" && "$status" == "fail" ]]; then
    echo "PASS $ID: gate en rojo (bloqueo del merge)"
    return 0
  fi
  if [[ -z "$expected" ]]; then
    echo "INFO $ID: gate=$status"
    return 0
  fi
  echo "FAIL $ID: gate=$status, se esperaba $expected" >&2
  return 1
}

# ── escenario: el modelo falla y el gate se bloquea preventivamente (E08) ────
run_model_error() {
  local branch="$BRANCH" pr
  git fetch origin -q
  git switch -q -C "$branch" origin/dev
  trivial_change "$TITLE"
  # La variable se activa ANTES del push: así el primer run del gate ya nace
  # con el modelo en error y no hay ventana con un resultado verde.
  set_var DEVSECOPS_SIMULATE_MODEL_ERROR true
  git push -q -u origin "$branch"
  pr="$(open_pr "$TARGET" "$branch" "[$ID] $TITLE" "Escenario de demostración \`$ID\`: el modelo termina con exit 2 y el merge queda bloqueado de forma preventiva.")"
  echo "PR #$pr abierto con DEVSECOPS_SIMULATE_MODEL_ERROR=true"
  local status
  status="$(wait_gate "$pr")"
  collect "$pr"
  if [[ "$status" == "fail" ]]; then
    echo "PASS $ID: gate en rojo por exit 2 (bloqueo preventivo)"
    return 0
  fi
  echo "FAIL $ID: gate=$status, se esperaba fail por exit 2" >&2
  return 1
}

# ── escenario: Telegram caído no altera el bloqueo (E12) ─────────────────────
run_telegram_down() {
  set_var DEVSECOPS_SIMULATE_TELEGRAM_FAILURE true
  local out=0
  run_patch || out=$?
  # La notificación no puede haberse entregado mientras la variable esté activa.
  local runs
  runs="$(gh run list --repo "$REPO" --workflow "Security Notifier" --limit 1 \
          --json databaseId,conclusion --jq '.[0].conclusion' 2>/dev/null || echo "?")"
  echo "última ejecución del notificador: $runs (esperado: no entregado)"
  echo "Telegram: simulación activa DEVSECOPS_SIMULATE_TELEGRAM_FAILURE=true; el bloqueo del gate no depende del notificador." >> "$EVID/telegram.txt"
  return "$out"
}

# ── despacho ─────────────────────────────────────────────────────────────────
BRANCH="feature/${ID,,}-scenario"
RESULT=0
case "$ID" in
  E11) run_e11 ;;
  E03|E04|E05) run_branch_block ;;
  E06|E07)
    if [[ "$ID" == "E07" && -s "$EVID_OUT/security-report.json" && "$FORCE" -eq 0 ]]; then
      echo "E07 ya tiene evidencia (usa --force para repetirlo)"
    else
      run_promotion
    fi ;;
  E08) run_model_error ;;
  E10)
    if [[ -z "$PATCH" || -z "$FIX_PATCH" ]]; then
      echo "E10 requiere patch y fix_patch en el manifiesto" >&2
      exit 2
    fi
    run_patch ;;
  E12) run_telegram_down ;;
  *) run_patch ;;
esac || RESULT=$?

echo ""
if [[ "$RESULT" -eq 0 ]]; then
  echo "Escenario $ID completado. Evidencia en $EVID_OUT/"
else
  echo "Escenario $ID con incidencias (revisa $EVID_OUT/)." >&2
fi
exit "$RESULT"

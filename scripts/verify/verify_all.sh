#!/usr/bin/env bash
set -uo pipefail

# Verificación total (T-8.5). Tabla PASS/FAIL y sale ≠ 0 si algo falla.
# No hay `|| true` ocultando resultados: cada comprobación se registra.
#   · local: siempre.
#   · remoto: solo si hay `gh` autenticado (se omite con AVISO, no con PASS).

REPO="${REPO:-Websityn/SOFTWARE_SEGURO}"
PY="${PYTHON:-python3}"
[ -x .venv/bin/python ] && PY=.venv/bin/python
failed=0
skipped=0

ok()   { printf 'PASS  %s\n' "$1"; }
bad()  { printf 'FAIL  %s\n' "$1"; failed=$((failed + 1)); }
skip() { printf 'SKIP  %s\n' "$1"; skipped=1; }

check() { # check <descripción> <comando...>
  local desc="$1"; shift
  if "$@" >/dev/null 2>&1; then ok "$desc"; else bad "$desc"; fi
}

remote() { # solo si gh está autenticado contra GitHub
  command -v gh >/dev/null 2>&1 && gh auth status >/dev/null 2>&1
}

echo "══ local ═══════════════════════════════════════════════════════════"

for tool in git python3 make; do
  check "herramienta $tool" command -v "$tool"
done

check "árbol de trabajo limpio" test -z "$(git status --porcelain)"
check "Makefile con todos los targets" grep -q "^verify:" Makefile
check "sintaxis de los scripts bash" bash -n scripts/ci/*.sh scripts/demo/*.sh scripts/github/*.sh scripts/verify/*.sh
check "compilación de los módulos" "$PY" -m py_compile vulnminer/*.py scripts/ci/*.py scripts/demo/*.py scripts/notify/*.py
check "contratos de los workflows" "$PY" scripts/ci/lint_workflows.py
check "golden set de escenarios" "$PY" scripts/demo/check_patches.py
check "suite completa (make verify)" make verify
check "política legible (fail_closed)" grep -q "fail_closed: true" policy/security-policy.yml

# El reporte PASS se valida contra el schema (no basta con que el comando salga 0).
if "$PY" -m vulnminer analyze --repo . --base HEAD --head HEAD --stage dev \
     --policy policy/security-policy.yml --services policy/microservices.yml \
     --output reports/verify-pass.json >/dev/null 2>&1 && \
   "$PY" -c "
import json, jsonschema, sys
schema = json.load(open('security-model/schemas/security-report.schema.json'))
report = json.load(open('reports/verify-pass.json'))
jsonschema.validate(report, schema)
sys.exit(0 if report['result']['overall'] == 'PASS' and report['result']['exit_code'] == 0 else 1)
"; then
  ok "reporte PASS válido con el schema"
else
  bad "reporte PASS válido con el schema"
fi

# `emit-error-report` termina con 2 (es el código que reporta): se comprueba el
# resultado y no el código de salida del propio comando.
"$PY" -m vulnminer emit-error-report --code 2 --reason "verificación total" \
      --output reports/verify-error.json >/dev/null 2>&1
err_code=$?
if [ "$err_code" -eq 2 ] && "$PY" -c "
import json, jsonschema, sys
schema = json.load(open('security-model/schemas/security-report.schema.json'))
report = json.load(open('reports/verify-error.json'))
jsonschema.validate(report, schema)
sys.exit(0 if report['result']['overall'] == 'ERROR' and report['result']['exit_code'] == 2 else 1)
"; then
  ok "reporte ERROR válido con el schema (exit 2)"
else
  bad "reporte ERROR válido con el schema (fue $err_code)"
fi

# Códigos 0/1/2 comprobados de verdad (no solo que el comando no falle).
code_clean=$("$PY" -m vulnminer analyze --repo . --base HEAD --head HEAD --stage dev \
  --policy policy/security-policy.yml --services policy/microservices.yml \
  --output reports/verify-pass.json >/dev/null 2>&1; echo $?)
[ "$code_clean" = "0" ] && ok "código de salida 0 en repositorio limpio" || bad "código de salida 0 en limpio (fue $code_clean)"

code_err=$(SIMULATE_MODEL_ERROR=true "$PY" -m vulnminer analyze --repo . --base HEAD --head HEAD --stage dev \
  --policy policy/security-policy.yml --services policy/microservices.yml \
  --output reports/verify-error.json >/dev/null 2>&1; echo $?)
[ "$code_err" = "2" ] && ok "código de salida 2 con error simulado" || bad "código de salida 2 (fue $code_err)"

echo "══ remoto ══════════════════════════════════════════════════════════"

if ! remote; then
  skip "gh no autenticado: se omiten las comprobaciones remotas"
else
  for branch in dev test main; do
    if gh api "repos/$REPO/rules/branches/$branch" --jq '.[].type' 2>/dev/null | grep -q required_status_checks; then
      ok "ruleset $branch con required_status_checks"
    else
      bad "ruleset $branch con required_status_checks"
    fi
    # `bypass_actors` vive en el ruleset, no en la regla efectiva de la rama.
    bypass_ok=1
    for id in $(gh api "repos/$REPO/rules/branches/$branch" --jq '.[].ruleset_id' 2>/dev/null | sort -u); do
      actors=$(gh api "repos/$REPO/rulesets/$id" --jq '.bypass_actors | length' 2>/dev/null || echo "x")
      [ "$actors" = "0" ] || bypass_ok=0
    done
    if [ "$bypass_ok" = "1" ]; then
      ok "ruleset $branch sin bypass"
    else
      bad "ruleset $branch sin bypass"
    fi
  done

  perms=$(gh api "repos/$REPO/actions/permissions/workflow" --jq '.default_workflow_permissions' 2>/dev/null)
  [ "$perms" = "read" ] && ok "Actions en solo lectura" || bad "Actions en solo lectura (fue: ${perms:-desconocido})"

  for secret in TELEGRAM_BOT_TOKEN TELEGRAM_CHAT_ID; do
    if gh secret list --repo "$REPO" 2>/dev/null | grep -q "^$secret"; then
      ok "secret $secret definido"
    else
      bad "secret $secret definido"
    fi
  done

  for wf in pr-gate.yml post-merge.yml notify-security.yml; do
    if gh api "repos/$REPO/contents/.github/workflows/$wf" --jq .name >/dev/null 2>&1; then
      ok "workflow $wf en la rama por defecto"
    else
      bad "workflow $wf en la rama por defecto"
    fi
  done

  if gh run list --repo "$REPO" --workflow "DevSecOps Post-Merge" --limit 1 --json conclusion \
      --jq '.[0].conclusion' 2>/dev/null | grep -q success; then
    ok "último Post-Merge en success"
  else
    bad "último Post-Merge en success"
  fi

  # Secretos filtrados en el árbol versionado (patrón de token de Telegram).
  # Los ficheros de prueba contienen a propósito un token falso.
  if git grep -nEI '[0-9]{8,10}:[A-Za-z0-9_-]{35}' -- . \
       ':(exclude)docs/EVIDENCIAS' ':(exclude)*test_*' ':(exclude)*/tests/*' | grep -q .; then
    bad "sin tokens de Telegram versionados"
  else
    ok "sin tokens de Telegram versionados"
  fi

  # REQ-13: participación de más de un integrante.
  authors=$(git shortlog -sn --all | wc -l)
  [ "$authors" -ge 2 ] && ok "REQ-13: $authors autores distintos" || bad "REQ-13: solo $authors autor(es)"

  evidence=$(find docs/EVIDENCIAS -maxdepth 2 -name README.md 2>/dev/null | wc -l)
  [ "$evidence" -ge 2 ] && ok "evidencias presentes ($evidence README)" || bad "evidencias presentes ($evidence README)"
fi

echo "══ resultado ═══════════════════════════════════════════════════════"
if [ "$failed" -ne 0 ]; then
  echo "FAIL verificación total ($failed comprobaciones fallidas)"
  exit 1
fi
if [ "$skipped" -ne 0 ]; then
  echo "PASS verificación total (con omisiones remotas: SKIP)"
  exit 0
fi
echo "PASS verificación total"

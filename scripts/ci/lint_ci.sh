#!/usr/bin/env bash
set -euo pipefail

# Revisión estática del pipeline: nada de `|| true` aquí. Si algo no cuadra,
# este script sale con código distinto de cero y el job de CI queda en rojo.
PY="${PYTHON:-python3}"

echo "· sintaxis de los scripts bash"
bash -n scripts/ci/validate_branches.sh scripts/ci/lint_ci.sh \
        scripts/demo/run_scenario.sh scripts/demo/collect_evidence.sh \
        scripts/github/*.sh

echo "· compilación de los módulos Python"
"$PY" -m py_compile vulnminer/*.py scripts/ci/*.py scripts/demo/*.py scripts/notify/*.py

echo "· contratos de los workflows de GitHub Actions"
"$PY" scripts/ci/lint_workflows.py

if command -v shellcheck >/dev/null 2>&1; then
  echo "· shellcheck (solo avisos y errores)"
  shellcheck --severity=warning scripts/ci/*.sh scripts/demo/*.sh scripts/github/*.sh scripts/verify/*.sh
else
  echo "::warning::shellcheck no está instalado: se omite (el runner de GitHub sí lo trae)"
fi

if command -v actionlint >/dev/null 2>&1; then
  echo "· actionlint"
  actionlint .github/workflows/*.yml
else
  echo "· actionlint no está instalado: la revisión de contratos la hace lint_workflows.py"
fi

echo "PASS lint-ci"

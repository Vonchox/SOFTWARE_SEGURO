#!/usr/bin/env bash
set -euo pipefail
failed=0
check() { if "$@" >/dev/null 2>&1; then echo "PASS $*"; else echo "FAIL $*"; failed=1; fi }
check git status --porcelain
.venv/bin/python -m pytest security-model/tests scripts/ci scripts/notify -q >/dev/null || failed=1
bash scripts/ci/lint_ci.sh >/dev/null || failed=1
python3 -m vulnminer analyze --repo . --base HEAD --head HEAD --stage dev --scope diff --output reports/verify-pass.json >/dev/null || true
python3 -m vulnminer emit-error-report --code 2 --reason "verificación" --output reports/verify-error.json >/dev/null
exit "$failed"

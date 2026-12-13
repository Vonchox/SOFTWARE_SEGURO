#!/usr/bin/env bash
set -euo pipefail
bash -n scripts/ci/validate_branches.sh scripts/ci/lint_ci.sh
python3 -m py_compile scripts/ci/evaluate_gate.py scripts/ci/verify_provenance.py vulnminer/ci.py vulnminer/ci_report.py vulnminer/git_diff.py vulnminer/cli.py
if command -v shellcheck >/dev/null 2>&1; then shellcheck scripts/**/*.sh; fi
if command -v actionlint >/dev/null 2>&1; then actionlint .github/workflows/*.yml; fi

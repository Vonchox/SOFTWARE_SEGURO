#!/usr/bin/env bash
set -euo pipefail

# Descarga la evidencia de un escenario desde GitHub:
#   * datos del PR y de sus comprobaciones,
#   * los runs asociados al SHA del PR,
#   * los artefactos (reporte JSON del modelo, resultado del gate, JUnit),
#   * un README con lo observado (si aún no existe).
#
# Uso: scripts/demo/collect_evidence.sh <E01..E12> [PR]
#   EVIDENCE_DIR=<ruta>  → dónde escribir (por defecto docs/EVIDENCIAS/<ID>)

ID="${1:?uso: collect_evidence.sh <E01..E12> [PR]}"
PR="${2:-}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

[[ "$ID" =~ ^E(0[1-9]|1[0-2])$ ]] || { echo "Escenario inválido: $ID" >&2; exit 2; }
command -v gh >/dev/null 2>&1 || { echo "Falta el cliente gh" >&2; exit 2; }

OUT="${EVIDENCE_DIR:-docs/EVIDENCIAS/$ID}"
mkdir -p "$OUT"
REPO="$(gh repo view --json nameWithOwner --jq .nameWithOwner)"

if [[ -n "$PR" && "$PR" != "-" ]]; then
  gh pr view "$PR" --repo "$REPO" \
    --json number,title,state,baseRefName,headRefName,mergeStateStatus,url,headRefOid,author \
    > "$OUT/pr.json"
  gh pr checks "$PR" --repo "$REPO" > "$OUT/checks.txt" 2>/dev/null || true
  gh pr view "$PR" --repo "$REPO" --json headRefOid > "$OUT/head.json"

  HEAD_SHA="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["headRefOid"])' "$OUT/head.json")"

  # Runs asociados al commit del PR (gate, notificador, post-merge).
  gh run list --repo "$REPO" --commit "$HEAD_SHA" --limit 30 \
    --json databaseId,name,conclusion,status,headSha,url,event \
    > "$OUT/runs.json"

  # Artefactos del gate: reporte JSON, gate-result y JUnit.
  RUN_ID="$(python3 - "$OUT/runs.json" <<'PY'
import json, sys
runs = json.load(open(sys.argv[1], encoding="utf-8"))
gate = next((r for r in runs if r["name"] == "DevSecOps PR Gate"), None)
print(gate["databaseId"] if gate else "")
PY
)"
  if [[ -n "$RUN_ID" ]]; then
    rm -rf "$OUT/artifacts"
    gh run download "$RUN_ID" --repo "$REPO" --dir "$OUT/artifacts" >/dev/null 2>&1 || true
    # El reporte del modelo se copia a la raíz de la carpeta para consulta rápida.
    report="$(find "$OUT/artifacts" -name 'security-report.json' -print -quit 2>/dev/null || true)"
    [[ -n "$report" ]] && cp "$report" "$OUT/security-report.json"
    gate_json="$(find "$OUT/artifacts" -name 'gate-result.json' -print -quit 2>/dev/null || true)"
    [[ -n "$gate_json" ]] && cp "$gate_json" "$OUT/gate-result.json"
  fi

  # Resumen legible de las comprobaciones.
  python3 - "$OUT" <<'PY'
import json, pathlib, sys
out = pathlib.Path(sys.argv[1])
checks = (out / "checks.txt").read_text(encoding="utf-8", errors="replace").strip()
lines = [line.split("\t") for line in checks.splitlines() if line.strip()]
(out / "checks-resumen.md").write_text(
    "| Check | Estado |\n|---|---|\n" +
    "\n".join(f"| {c[0]} | {c[1] if len(c) > 1 else '?'} |" for c in lines) + "\n",
    encoding="utf-8",
)
PY
else
  echo "Sin PR: se guarda solo lo que ya exista en $OUT" >&2
fi

# README de la evidencia (no pisa uno ya redactado a mano).
if [[ ! -s "$OUT/README.md" ]]; then
  python3 - "$ID" "$OUT" "$PR" "$REPO" <<'PY'
import json, pathlib, sys
scenario, out, pr, repo = sys.argv[1], pathlib.Path(sys.argv[2]), sys.argv[3], sys.argv[4]
title = ""
pr_line = "sin PR"
checks_line = "—"
if pr and pr != "-":
    data = json.loads((out / "pr.json").read_text(encoding="utf-8"))
    title = data.get("title", "")
    pr_line = f"{data.get('url')} ({data.get('state')}, {data.get('headRefName')} → {data.get('baseRefName')})"
    checks_line = (out / "checks-resumen.md").read_text(encoding="utf-8") if (out / "checks-resumen.md").exists() else "—"
report = "sin reporte"
if (out / "security-report.json").exists():
    r = json.loads((out / "security-report.json").read_text(encoding="utf-8"))
    report = (f"{r['result']['overall']} (exit {r['result']['exit_code']}, "
              f"alcance {r['scope']}, {r['summary']['total']} hallazgos, "
              f"{r['summary']['blocking']} bloqueantes)")
(out / "README.md").write_text(
    f"# {scenario} — {title or 'evidencia'}\n\n"
    f"- Repositorio: {repo}\n"
    f"- PR: {pr_line}\n"
    f"- Reporte del modelo: {report}\n"
    f"- Recolección: `scripts/demo/collect_evidence.sh {scenario} {pr}`\n\n"
    f"## Comprobaciones\n\n{checks_line}\n\n"
    f"Archivos de esta carpeta: `pr.json`, `checks.txt`, `runs.json`, artefactos "
    f"descargados de Actions (`artifacts/`) y el reporte JSON del modelo.\n",
    encoding="utf-8",
)
PY
fi

echo "Evidencia en $OUT"
ls "$OUT"

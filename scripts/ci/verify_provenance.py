#!/usr/bin/env python3
"""Verifica la procedencia (provenance) del control de `test`.

El plan exige comprobar, para el SHA que hay en `test`, que:

1. existe un run **exitoso** de `DevSecOps Post-Merge` para ese SHA exacto,
2. ese run publicó el artefacto `postmerge-report-<sha>`,
3. el `security-report.json` del artefacto valida contra el JSON Schema,
4. `context.commit_id` coincide con el SHA de `test`,
5. `result.overall == PASS` y `result.exit_code == 0`.

Cualquier duda ⇒ salida 1 (fail-closed, R5): la procedencia no se asume.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = ROOT / "security-model" / "schemas" / "security-report.schema.json"


class ProvenanceError(RuntimeError):
    pass


def gh(*args: str) -> str:
    process = subprocess.run(["gh", *args], capture_output=True, text=True)
    if process.returncode != 0:
        raise ProvenanceError(process.stderr.strip() or "gh falló")
    return process.stdout.strip()


def main() -> int:
    try:
        repo = gh("repo", "view", "--json", "nameWithOwner", "--jq", ".nameWithOwner")
        test_sha = gh("api", f"repos/{repo}/commits/test", "--jq", ".sha")

        # 1) run exitoso de post-merge para ese SHA concreto
        runs = json.loads(gh(
            "run", "list", "--repo", repo, "--commit", test_sha,
            "--workflow", "DevSecOps Post-Merge", "--status", "success",
            "--limit", "20", "--json", "databaseId,headSha,conclusion,status,url",
        ))
        matching = [run for run in runs if run.get("headSha") == test_sha]
        if not matching:
            raise ProvenanceError(
                f"no hay post-merge exitoso para el SHA de test {test_sha[:12]}"
            )
        run = matching[0]
        run_id = str(run["databaseId"])

        # 2) el artefacto con el reporte tiene que existir y descargarse
        with tempfile.TemporaryDirectory(prefix="provenance-") as tmp:
            tmp_path = Path(tmp)
            try:
                gh("run", "download", run_id, "--repo", repo,
                   "--name", f"postmerge-report-{test_sha}", "--dir", str(tmp_path))
            except ProvenanceError as error:
                raise ProvenanceError(
                    f"el run {run_id} no publicó postmerge-report-{test_sha[:12]}: {error}"
                ) from error

            reports = sorted(tmp_path.rglob("security-report.json"))
            if not reports:
                raise ProvenanceError("el artefacto no contiene security-report.json")

            # 3-5) contrato del reporte
            try:
                import jsonschema
            except ImportError as error:
                raise ProvenanceError("jsonschema no está instalado") from error
            if not SCHEMA.is_file():
                raise ProvenanceError(f"falta el schema {SCHEMA}")
            schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
            report = json.loads(reports[0].read_text(encoding="utf-8"))
            try:
                jsonschema.validate(report, schema)
            except jsonschema.ValidationError as error:
                raise ProvenanceError(
                    f"el reporte no cumple el schema: {error.message}"
                ) from error

            commit_id = report.get("context", {}).get("commit_id", "")
            if commit_id != test_sha:
                raise ProvenanceError(
                    f"el reporte declara commit {commit_id[:12]}, se esperaba {test_sha[:12]}"
                )
            result = report.get("result", {})
            if result.get("overall") != "PASS" or result.get("exit_code") != 0:
                raise ProvenanceError(
                    f"el reporte de test no es PASS/0: {result.get('overall')}/"
                    f"{result.get('exit_code')}"
                )

        print(
            f"PASS procedencia test {test_sha[:12]}: run {run_id} success, "
            f"reporte PASS/0 válido y atado al SHA"
        )
        return 0
    except Exception as error:  # noqa: BLE001 - cualquier duda ⇒ no procede
        print(f"FAIL procedencia: {error}")
        return 1


if __name__ == "__main__":
    sys.exit(main())

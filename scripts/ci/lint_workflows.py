#!/usr/bin/env python3
"""Análisis estático de los workflows de GitHub Actions.

No sustituye a `actionlint` (si está instalado se ejecuta aparte en
`lint_ci.sh`), sino que añade las comprobaciones que aquí nos interesan:

* el YAML tiene que parsear (una sintaxis rota rompe el gate en silencio),
* cada job declara `timeout-minutes` (un job sin límite puede colgar el pipeline),
* los `uses:` están fijados a una versión (`@vN`) o a un SHA: nada de `@main`,
* `persist-credentials: false` en los checkout (el token no debe quedarse en disco),
* no se usa `pull_request_target` (ejecuta código del PR con permisos),
* `permissions` está declarado de forma explícita (mínimo privilegio).

Sale con código 1 si hay alguna incidencia: R5, fail-closed.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

try:
    import yaml
except ImportError:
    print("FAIL lint_workflows: PyYAML no está instalado")
    sys.exit(1)

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
PINNED = re.compile(r"^[^/@]+/[^/@]+@((v\d+(\.\d+){0,2})|[0-9a-f]{40})$")
NO_PIN = re.compile(r"@(main|master|latest|HEAD)$")


def check_workflow(path: Path) -> list[str]:
    errors: list[str] = []
    name = path.relative_to(ROOT)

    try:
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as error:
        return [f"{name}: YAML inválido: {error}"]

    if not isinstance(document, dict):
        return [f"{name}: el documento debe ser un mapa"]

    if "permissions" not in document and not all(
        "permissions" in job for job in document.get("jobs", {}).values()
    ):
        errors.append(f"{name}: falta `permissions` (mínimo privilegio)")

    if document.get("on") == "pull_request_target" or (
        isinstance(document.get("on"), dict) and "pull_request_target" in document["on"]
    ):
        errors.append(f"{name}: `pull_request_target` ejecuta código del PR con permisos")

    for job_name, job in (document.get("jobs") or {}).items():
        where = f"{name}:{job_name}"
        if not isinstance(job, dict):
            errors.append(f"{where}: el job debe ser un mapa")
            continue
        if "timeout-minutes" not in job:
            errors.append(f"{where}: falta `timeout-minutes`")
        steps = job.get("steps") or []
        for step in steps:
            if not isinstance(step, dict):
                continue
            uses = step.get("uses")
            if not uses:
                continue
            if "@main" in uses or "@master" in uses or "@latest" in uses:
                errors.append(f"{where}: acción sin fijar {uses}")
            elif not PINNED.match(uses) and not uses.startswith("./"):
                errors.append(
                    f"{where}: la acción {uses} debe fijarse a @vN o a un SHA completo"
                )
            if uses.startswith("actions/checkout") and step.get("with", {}).get(
                "persist-credentials"
            ) is not False:
                # Excepción razonada: un job que necesite publicar (tags/release)
                # debe declararlo con `permissions: contents: write`.
                permissions = job.get("permissions")
                if not (isinstance(permissions, dict) and permissions.get("contents") == "write"):
                    errors.append(
                        f"{where}: checkout sin `persist-credentials: false` "
                        f"(y el job no declara `permissions: contents: write`)"
                    )
    return errors


def main() -> int:
    if not WORKFLOWS:
        print("FAIL lint_workflows: no hay workflows en .github/workflows")
        return 1
    errors: list[str] = []
    for workflow in WORKFLOWS:
        errors.extend(check_workflow(workflow))
    for error in errors:
        print(f"::error::{error}")
    if errors:
        print(f"FAIL lint_workflows: {len(errors)} incidencia(s)")
        return 1
    print(f"PASS lint_workflows: {len(WORKFLOWS)} workflow(s) revisados")
    return 0


if __name__ == "__main__":
    sys.exit(main())

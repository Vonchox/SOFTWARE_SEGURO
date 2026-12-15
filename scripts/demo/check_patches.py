#!/usr/bin/env python3
"""Verifica localmente los escenarios con parche o con condición simulada: `make scan-fixtures`.

Para cada escenario del manifiesto que lleve parche:

1. extrae una copia limpia del árbol versionado (`git archive HEAD`),
2. aplica `demo/patches/<parche>` (si no aplica, el escenario está roto),
3. ejecuta el CLI en modo `diff` como lo haría el workflow,
4. comprueba el código de salida (0/1/2), la categoría OWASP esperada y,
   si el escenario lo pide (E10), que el commit de corrección pasa a verde.

Los escenarios sin parche pero con condición simulada (E08: el modelo falla)
se ejecutan sobre el árbol limpio con la variable de entorno correspondiente.

Es el "golden set" del T-2.10: si falla, el gate no puede demostrar nada, así
que la verificación termina con código ≠ 0 (fail-closed).
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "demo" / "patches" / "manifest.json"
GIT = ["-c", "user.email=fixtures@localhost", "-c", "user.name=fixtures"]


def run(cmd, cwd, env=None, check=True):
    process = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)
    if check and process.returncode != 0:
        raise RuntimeError(
            f"comando fallido ({process.returncode}): {' '.join(cmd)}\n{process.stderr.strip()}"
        )
    return process


def extract_tree(destination: Path) -> None:
    archive = destination / ".tree.tar"
    run(["git", "archive", "--format=tar", "-o", str(archive), "HEAD"], cwd=ROOT)
    run(["tar", "-xf", str(archive.name), "-C", str(destination)], cwd=destination)
    archive.unlink()
    run(["git", "init", "-q", "."], cwd=destination)
    run(["git", "add", "-A"], cwd=destination)
    run(["git", *GIT, "commit", "-qm", "base"], cwd=destination)


def commit_all(cwd: Path, message: str) -> None:
    run(["git", "add", "-A"], cwd=cwd)
    run(["git", *GIT, "commit", "-qm", message], cwd=cwd)


def analyze(cwd: Path, base: str, head: str, env: dict) -> tuple[int, dict]:
    output = cwd / "reports" / "scenario-report.json"
    command = [
        sys.executable, "-m", "vulnminer", "analyze", "--repo", ".",
        "--base", base, "--head", head, "--stage", "dev", "--scope", "diff",
        "--policy", "policy/security-policy.yml", "--services", "policy/microservices.yml",
        "--output", str(output),
    ]
    process = run(command, cwd=cwd, env={**os.environ, **env}, check=False)
    report = {}
    if output.is_file():
        report = json.loads(output.read_text(encoding="utf-8"))
    return process.returncode, report


def check_scenario(name: str, spec: dict, verbose: bool) -> tuple[bool, str]:
    if not spec.get("patch") and not spec.get("env"):
        return True, "sin parche local (se verifica en GitHub)"

    patch = ROOT / "demo" / "patches" / spec["patch"] if spec.get("patch") else None
    if patch and not patch.is_file():
        return False, f"no existe el parche {spec['patch']}"

    with tempfile.TemporaryDirectory(prefix=f"vulnminer-{name}-") as tmp:
        work = Path(tmp)
        extract_tree(work)

        # 1) el parche tiene que aplicarse sobre la rama base. Si no aplica,
        #    la excepción sube a main() y el escenario se reporta como FAIL.
        if patch:
            run(["git", "apply", "--check", str(patch)], cwd=work)
            run(["git", "apply", str(patch)], cwd=work)
            commit_all(work, f"{name}: aplicar parche de demostración")

        # 2) el modelo debe devolver el código esperado
        env = spec.get("env", {})
        if patch:
            code, report = analyze(work, "HEAD~1", "HEAD", env)
        else:
            # Sin parche (E08): se provoca la condición sobre el árbol limpio.
            code, report = analyze(work, "HEAD", "HEAD", env)

        expected = spec["expected_exit"]
        if code != expected:
            return False, f"exit={code}, se esperaba {expected}"
        if not report:
            return False, "el CLI no dejó reporte (cualquier salida sin reporte es un error)"

        overall = report.get("result", {}).get("overall")
        expected_overall = spec.get("expected_report_overall")
        if expected_overall and overall != expected_overall:
            return False, f"result.overall={overall}, se esperaba {expected_overall}"

        detail = f"exit={code} reporte={overall} hallazgos={report.get('summary', {}).get('total')}"

        expected_category = spec.get("expected_category")
        if expected_category:
            categories = {
                finding["category"].get("owasp_top10_2025", {}).get("id")
                for finding in report.get("findings", [])
            }
            if expected_category not in categories:
                return False, f"categorías {sorted(categories)}, se esperaba {expected_category}"
            detail += f" categoría={expected_category}"

        # E10: el commit de corrección debe pasar de rojo a verde.
        fix_patch = spec.get("fix_patch")
        if fix_patch:
            fix = ROOT / "demo" / "patches" / fix_patch
            if not fix.is_file():
                return False, f"no existe el parche de corrección {fix_patch}"
            run(["git", "apply", "--check", str(fix)], cwd=work)
            run(["git", "apply", str(fix)], cwd=work)
            commit_all(work, f"{name}: aplicar corrección")
            fix_code, fix_report = analyze(work, "HEAD~1", "HEAD", {})
            expected_fix = spec.get("expected_fix_exit", 0)
            if fix_code != expected_fix:
                return False, f"tras corregir exit={fix_code}, se esperaba {expected_fix}"
            detail += f" → corregido exit={fix_code} reporte={fix_report.get('result', {}).get('overall')}"

        return True, detail


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--only", help="Verifica un único escenario (p. ej. E02)")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()

    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    scenarios = {name: spec for name, spec in manifest.items() if not name.startswith("$")}
    if args.only:
        if args.only not in scenarios:
            print(f"Escenario desconocido: {args.only}", file=sys.stderr)
            return 2
        scenarios = {args.only: scenarios[args.only]}

    failures = 0
    for name in sorted(scenarios):
        try:
            ok, detail = check_scenario(name, scenarios[name], args.verbose)
        except Exception as error:  # noqa: BLE001 - cualquier duda cuenta como fallo
            ok, detail = False, f"{type(error).__name__}: {error}"
        print(f"{'PASS' if ok else 'FAIL'} {name}: {detail}")
        failures += 0 if ok else 1

    if failures:
        print(f"\n{failures} escenario(s) sin cumplir el resultado esperado.", file=sys.stderr)
        return 1
    print("\nTodos los escenarios con parche cumplen el resultado esperado.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

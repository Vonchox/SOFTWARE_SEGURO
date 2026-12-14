"""Contrato del CLI en integración: códigos 0/1/2 y reporte siempre presente (REQ-06).

Se ejecuta el CLI como lo hace el workflow (subproceso) sobre un repositorio
temporal, de forma que se comprueba el comportamiento observable y no solo las
funciones internas.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = ROOT / "security-model" / "schemas" / "security-report.schema.json"

VULNERABLE = """
export function loadForeignRecord(request, repository) {
  const record_id = request.params.id;
  return repository.findById(record_id);
}
"""


def make_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    # Copia el código del escáner y la política: el análisis se ejecuta ahí.
    for item in ("vulnminer", "policy", "security-model"):
        subprocess.run(["cp", "-r", str(ROOT / item), str(repo)], check=True)
    (repo / "README.md").write_text("# repo de prueba\n", encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "base")
    return repo


def git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def analyze(repo: Path, env: dict | None = None, extra: list[str] | None = None,
            stage: str = "dev") -> tuple[int, dict]:
    output = repo / "report.json"
    if output.exists():
        output.unlink()
    command = [
        sys.executable, "-m", "vulnminer", "analyze", "--repo", str(repo),
        "--base", "HEAD", "--head", "HEAD", "--stage", stage,
        "--policy", str(repo / "policy" / "security-policy.yml"),
        "--services", str(repo / "policy" / "microservices.yml"),
        "--output", str(output),
    ] + (extra or [])
    process = subprocess.run(
        command, cwd=ROOT, capture_output=True, text=True,
        env={**os.environ, **(env or {})},
    )
    report = json.loads(output.read_text(encoding="utf-8")) if output.exists() else {}
    return process.returncode, report


def test_clean_repository_passes(tmp_path):
    repo = make_repo(tmp_path)
    code, report = analyze(repo)
    assert code == 0
    assert report["result"]["overall"] == "PASS"
    assert report["scope"] == "diff"


def test_scope_is_decided_by_policy(tmp_path):
    """`--stage main` debe usar el alcance completo sin pasarlo a mano."""
    repo = make_repo(tmp_path)
    code, report = analyze(repo, stage="main")
    assert code in (0, 1)
    assert report["scope"] == "full"


def test_vulnerable_change_fails_with_category(tmp_path):
    repo = make_repo(tmp_path)
    target = repo / "examples" / "demo-microservices" / "user-service" / "src" / "users.js"
    target.parent.mkdir(parents=True)
    target.write_text("// contrato\n", encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "svc")
    with target.open("a", encoding="utf-8") as handle:
        handle.write(VULNERABLE)
    git(repo, "add", "-A")
    git(repo, "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "vuln")

    # El diff completo es HEAD~1...HEAD
    process_code, report = analyze(
        repo, extra=["--base", "HEAD~1", "--head", "HEAD"]
    )
    assert process_code == 1, report
    assert report["result"]["overall"] == "FAIL"
    assert report["summary"]["blocking"] >= 1
    categories = {
        item["category"]["owasp_top10_2025"]["id"] for item in report["findings"]
    }
    assert "A01:2025" in categories
    assert all(item["microservice"] for item in report["findings"])


def test_simulated_model_error_is_exit_2_with_valid_report(tmp_path):
    repo = make_repo(tmp_path)
    code, report = analyze(repo, env={"SIMULATE_MODEL_ERROR": "true"})
    assert code == 2
    assert report["result"]["overall"] == "ERROR"
    assert report["result"]["exit_code"] == 2
    assert report["errors"]


def test_missing_policy_fails_closed(tmp_path):
    repo = make_repo(tmp_path)
    code, report = analyze(repo, extra=["--policy", str(repo / "no-existe.yml")])
    assert code == 2
    assert report["result"]["overall"] == "ERROR"


def test_invalid_policy_fails_closed(tmp_path):
    repo = make_repo(tmp_path)
    (repo / "policy" / "security-policy.yml").write_text(
        "block_min_severity: NADA\n", encoding="utf-8"
    )
    code, report = analyze(repo, extra=["--policy", str(repo / "policy" / "security-policy.yml")])
    assert code == 2
    assert report["result"]["overall"] == "ERROR"


def test_every_report_validates_against_schema(tmp_path):
    import jsonschema

    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    repo = make_repo(tmp_path)
    for env, stage in (({}, "dev"), ({"SIMULATE_MODEL_ERROR": "true"}, "dev")):
        _, report = analyze(repo, env=env, stage=stage)
        jsonschema.validate(report, schema)


def test_report_carries_repository_and_model_provenance(tmp_path):
    repo = make_repo(tmp_path)
    _, report = analyze(repo)
    assert report["tool"]["model_sha256"]
    assert report["tool"]["model_version"]
    assert len(report["tool"]["model_sha256"]) == 64
    assert report["policy"]["fail_closed"] is True

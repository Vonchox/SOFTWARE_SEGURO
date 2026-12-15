"""Pruebas de integración del validador de flujo de ramas (REQ-02).

`scripts/ci/validate_branches.sh` es la pieza que decide la etapa del gate y
rechaza combinaciones prohibidas (E03, E04, E05) y PRs desde forks. Aquí se
ejercitan todas las combinaciones del plan, no solo el caso feliz.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "ci" / "validate_branches.sh"
REPO = "Websityn/SOFTWARE_SEGURO"


def run_validation(base: str, head: str, head_repo: str = REPO, base_repo: str = REPO,
                   tmp_path: Path | None = None) -> tuple[int, str, str]:
    output = tmp_path / "github-output.txt" if tmp_path else None
    if output is not None:
        output.write_text("", encoding="utf-8")
    env = {
        "PATH": "/usr/bin:/bin:/usr/local/bin",
        "BASE_REF": base,
        "HEAD_REF": head,
        "HEAD_REPO": head_repo,
        "BASE_REPO": base_repo,
        "GITHUB_OUTPUT": str(output) if output else "/tmp/branch-output.txt",
    }
    process = subprocess.run(
        ["bash", str(SCRIPT)], cwd=ROOT, env=env, capture_output=True, text=True
    )
    content = output.read_text(encoding="utf-8") if output else ""
    return process.returncode, process.stdout + process.stderr, content


@pytest.mark.parametrize(
    ("base", "head", "stage"),
    [
        ("dev", "feature/nueva-funcionalidad", "dev"),
        ("dev", "feature/E02-vulnerabilidad", "dev"),
        ("test", "dev", "test"),
        ("main", "test", "main"),
    ],
)
def test_allowed_flows(tmp_path, base, head, stage):
    code, output, content = run_validation(base, head, tmp_path=tmp_path)
    assert code == 0, output
    assert f"stage={stage}" in content


@pytest.mark.parametrize(
    ("base", "head"),
    [
        ("dev", "main"),            # E04 equivalente hacia dev
        ("dev", "dev"),             # nada entra en dev sin feature/*
        ("test", "feature/x"),      # E03: feature/* -> test
        ("test", "main"),
        ("main", "dev"),            # E05: dev -> main
        ("main", "feature/x"),      # E04: feature/* -> main
        ("main", "test-fix"),       # ramas con guion no son `test`
        ("qa", "feature/x"),        # rama destino no gobernada
        ("dev", "feature/con espacios"),
    ],
)
def test_blocked_flows(tmp_path, base, head):
    code, output, _ = run_validation(base, head, tmp_path=tmp_path)
    assert code != 0, f"{head} -> {base} debería estar bloqueado"
    assert "::error" in output


def test_fork_is_rejected(tmp_path):
    code, output, _ = run_validation(
        "dev", "feature-desde-fork", head_repo="otro-usuario/SOFTWARE_SEGURO",
        tmp_path=tmp_path,
    )
    assert code != 0
    assert "forks" in output


def test_missing_variables_fail_closed(tmp_path):
    """Sin contexto no se puede decidir la etapa: se bloquea (R5)."""
    output_file = tmp_path / "github-output.txt"
    output_file.write_text("", encoding="utf-8")
    process = subprocess.run(
        ["bash", str(SCRIPT)],
        cwd=ROOT,
        env={"PATH": "/usr/bin:/bin", "GITHUB_OUTPUT": str(output_file)},
        capture_output=True,
        text=True,
    )
    assert process.returncode != 0


def test_stage_is_written_once(tmp_path):
    _, _, content = run_validation("test", "dev", tmp_path=tmp_path)
    assert content.count("stage=") == 1

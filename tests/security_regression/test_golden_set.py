"""Regresión de seguridad: el gate sigue detectando lo que debe (T-2.10, T-3.8).

Si alguien toca el modelo, la política o el extractor de diferencias, estas
pruebas fallan antes que el pipeline. Incluye el *golden set* completo de
escenarios con parche y el barrido de secretos.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "demo" / "patches" / "manifest.json"

SECRET_PATTERNS = {
    "token de GitHub": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
    "clave AWS": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "clave privada": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "token de Telegram": re.compile(r"\b\d{6,10}:[A-Za-z0-9_-]{35}\b"),
    "credencial en línea": re.compile(r"(?i)(password|passwd|secret|token)\s*=\s*[\"'][^\"'\s]{8,}[\"']"),
}


def test_manifest_covers_every_scenario():
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    ids = {name for name in manifest if not name.startswith("$")}
    assert ids == {f"E{index:02d}" for index in range(1, 13)}


def test_manifest_patches_exist_and_are_valid_diffs():
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    for name, spec in manifest.items():
        if name.startswith("$"):
            continue
        for key in ("patch", "fix_patch"):
            patch = spec.get(key)
            if not patch:
                continue
            path = ROOT / "demo" / "patches" / patch
            assert path.is_file(), f"{name}: falta {patch}"
            content = path.read_text(encoding="utf-8")
            assert content.startswith("diff --git "), f"{name}: {patch} no es un diff de git"
            assert "\n@@" in content, f"{name}: {patch} no tiene hunks"


def test_every_scenario_declares_an_expected_result():
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    for name, spec in manifest.items():
        if name.startswith("$"):
            continue
        has_result = any(
            key in spec
            for key in ("expected_exit", "expected_branch_block", "expected_push_rejected",
                        "expected_gate", "expected_tests")
        )
        assert has_result, f"{name} no declara resultado esperado"


def test_golden_set_passes():
    """Aplica los parches y comprueba exit 0/1/2 y la categoría OWASP esperada."""
    process = subprocess.run(
        [sys.executable, "scripts/demo/check_patches.py"],
        cwd=ROOT, capture_output=True, text=True, timeout=600,
    )
    assert process.returncode == 0, process.stdout + process.stderr


def test_policy_does_not_hide_the_service_corpus():
    """Excluir `examples/**` enmascararía las vulnerabilidades que hay que demostrar."""
    import yaml

    policy = yaml.safe_load((ROOT / "policy" / "security-policy.yml").read_text(encoding="utf-8"))
    for pattern in policy["exclude_paths"]:
        assert not pattern.startswith("examples"), f"la política excluye {pattern}"
    assert policy["fail_closed"] is True
    assert policy["scope_by_stage"]["main"] == "full"


def test_policy_excludes_test_fixtures_but_not_the_product():
    """Los tests contienen anti-patrones a propósito; el producto no se excluye."""
    import yaml

    policy = yaml.safe_load((ROOT / "policy" / "security-policy.yml").read_text(encoding="utf-8"))
    excluded = set(policy["exclude_paths"])
    assert "tests/**" in excluded and "security-model/tests/**" in excluded
    for product in ("vulnminer/**", "scripts/**", "policy/**"):
        assert product not in excluded, f"la política excluye código de producto: {product}"


def test_no_secret_is_tracked_by_git():
    import subprocess

    tracked = subprocess.run(
        ["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True
    ).stdout.splitlines()
    offenders = []
    for name in tracked:
        path = ROOT / name
        if not path.is_file() or path.suffix in {".png", ".jpg", ".pdf", ".zip"}:
            continue
        try:
            content = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        # Los ficheros de prueba contienen a propósito credenciales de mentira.
        # El corpus de entrenamiento también: enseña al modelo a reconocerlas.
        if path.name.startswith("test_") or "tests" in path.parts or name in {
            "data/dataset.jsonl", "lab/families.txt",
        }:
            continue
        for label, pattern in SECRET_PATTERNS.items():
            if pattern.search(content):
                offenders.append(f"{name}: {label}")
    assert not offenders, "secretos versionados:\n" + "\n".join(offenders)


def test_rulesets_and_permissions_are_committed():
    for branch in ("dev", "test", "main"):
        ruleset = json.loads((ROOT / ".github" / "rulesets" / f"{branch}.json").read_text(encoding="utf-8"))
        assert ruleset["enforcement"] == "active"
        assert ruleset["bypass_actors"] == []
        assert any(rule["type"] == "pull_request" for rule in ruleset["rules"])
        assert any(rule["type"] == "required_status_checks" for rule in ruleset["rules"])

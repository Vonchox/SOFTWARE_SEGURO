"""Paridad entre las anclas de evaluación y el escáner completo (T-2.10).

`examples/expectations.json` documenta dónde debería detectar el modelo. Cualquier
ancla que deje de detectarse es una regresión silenciosa; la única excepción es
el falso negativo documentado en `docs/informe.md` (método `load_unpaged`, ajeno
al conjunto de localizadores).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vulnminer.ci import analyze_files, verify_model
from vulnminer.policy import load_policy, load_services
from vulnminer.git_diff import full_files

ROOT = Path(__file__).resolve().parents[2]

# Falso negativo conocido y documentado (docs/informe.md): no se genera ventana
# de análisis porque el nombre del método no está en PATTERNS.
KNOWN_FALSE_NEGATIVES = {
    ("review-microservices", "catalog/app/catalog.py", "API4:2023"),
}


@pytest.fixture(scope="module")
def full_findings():
    model, _ = verify_model(ROOT)
    policy = load_policy(ROOT / "policy" / "security-policy.yml")
    services = load_services(ROOT / "policy" / "microservices.yml")
    findings, analyzed, _ = analyze_files(
        ROOT, full_files(ROOT), model, "main", "full", "HEAD", "HEAD", policy, services
    )
    assert analyzed > 20, "el alcance completo no está analizando el repositorio"
    return findings


def detected_labels(findings, project: str, file: str, line: int) -> set[str]:
    labels = set()
    prefix = f"examples/{project}/{file}"
    for item in findings:
        if item["file"] == prefix and item["line_start"] <= line <= item["line_end"]:
            labels |= {
                item["category"].get("owasp_top10_2025", {}).get("id"),
                item["category"].get("owasp_api_top10_2023", {}).get("id"),
            }
    labels.discard(None)
    return labels


def test_every_anchor_is_detected(full_findings):
    expectations = json.loads((ROOT / "examples" / "expectations.json").read_text(encoding="utf-8"))
    missing = []
    for project, expected in expectations.items():
        for anchor in expected["positive_anchors"]:
            key = (project, anchor["file"], anchor["labels"][0])
            if key in KNOWN_FALSE_NEGATIVES:
                continue
            found = detected_labels(full_findings, project, anchor["file"], anchor["line"])
            if not found:
                missing.append(f"{project}/{anchor['file']}:{anchor['line']}")
    assert not missing, f"anclas sin detectar: {missing}"


def test_detected_labels_match_the_expectations(full_findings):
    expectations = json.loads((ROOT / "examples" / "expectations.json").read_text(encoding="utf-8"))
    mismatched = []
    for project, expected in expectations.items():
        for anchor in expected["positive_anchors"]:
            key = (project, anchor["file"], anchor["labels"][0])
            if key in KNOWN_FALSE_NEGATIVES:
                continue
            found = detected_labels(full_findings, project, anchor["file"], anchor["line"])
            if not set(anchor["labels"]) <= found:
                mismatched.append(
                    f"{project}/{anchor['file']}:{anchor['line']} esperaba {anchor['labels']}, obtuvo {sorted(found)}"
                )
    assert not mismatched, "\n".join(mismatched)


def test_full_scope_uses_the_baseline_and_reports_it(full_findings):
    """El corpus de demostración se reporta pero no bloquea el control final."""
    assert full_findings, "el corpus vulnerable no genera hallazgos"
    assert any(item["known"] for item in full_findings)
    assert not any(
        item["blocking"] and item["file"].startswith("examples/")
        for item in full_findings
    ), "el corpus de demostración no debería bloquear el control final"


def test_findings_carry_the_required_contract(full_findings):
    for item in full_findings:
        assert item["id"].startswith("F-")
        assert item["microservice"]
        assert item["category"], "todo hallazgo lleva categoría OWASP"
        assert item["severity"] in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
        assert 0 <= item["confidence"] <= 1
        assert item["description"] and item["recommendation"]
        assert item["blocking"] in (True, False)

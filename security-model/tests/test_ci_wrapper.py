"""Contrato del gate: política, reporte JSON y códigos de salida 0/1/2.

Son las pruebas que sostienen la defensa: si alguien toca la política, el
mapeo OWASP o el generador de reportes, estas pruebas fallan antes que el
pipeline (T-2.10, T-3.8).
"""

import json
from pathlib import Path

import pytest

from vulnminer.ci_report import category, error_report, validate_report
from vulnminer.policy import (
    PolicyError,
    load_policy,
    load_services,
    microservice_for,
)

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = ROOT / "security-model" / "schemas" / "security-report.schema.json"


# ── OWASP: clasificación del hallazgo ────────────────────────────────────────

def test_owasp_category():
    result = category(["A01:2025", "API1:2023"])
    assert result["owasp_top10_2025"]["id"] == "A01:2025"
    assert result["owasp_api_top10_2023"]["id"] == "API1:2023"


def test_owasp_category_api_only_falls_back_to_design():
    """Una etiqueta puramente API completa el par con A06:2025 (diseño)."""
    result = category(["API8:2023"])
    assert result["owasp_top10_2025"]["id"] == "A06:2025"
    assert result["owasp_api_top10_2023"]["id"] == "API8:2023"


def test_owasp_category_never_returns_unknown_ids():
    for label in category(["A05:2025", "API7:2023"]).values():
        assert label["id"] in {"A05:2025", "A06:2025", "API7:2023"}


# ── Microservicios (REQ-05) ──────────────────────────────────────────────────

def test_microservice_mapping():
    services = load_services(ROOT / "policy" / "microservices.yml")
    assert microservice_for(
        "examples/demo-microservices/user-service/src/users.js", services
    ) == "user-service"
    assert microservice_for("README.md", services) == "shared"


def test_every_service_pattern_is_reachable():
    services = load_services(ROOT / "policy" / "microservices.yml")
    assert set(services) == {
        "api-gateway", "user-service", "product-service",
        "order-service", "review-catalog", "review-dashboard",
    }


# ── Política: la fuente única de verdad (D-04) ──────────────────────────────

def test_policy_is_loaded_from_yaml_not_hardcoded():
    policy = load_policy(ROOT / "policy" / "security-policy.yml")
    assert policy.name == "security-policy.yml"
    assert policy.block_min_severity == "MEDIUM"
    assert policy.min_confidence == pytest.approx(0.60)
    assert policy.fail_closed is True
    assert policy.scope_by_stage == {"dev": "diff", "test": "diff", "main": "full"}
    # El corpus de demostración se reporta pero no bloquea el control final.
    assert policy.known_findings


def test_policy_blocks_by_severity_and_confidence():
    policy = load_policy(ROOT / "policy" / "security-policy.yml")
    assert policy.blocks("HIGH", 0.9) is True
    assert policy.blocks("LOW", 0.9) is False
    assert policy.blocks("HIGH", 0.10) is False      # por debajo de min_confidence
    assert policy.blocks("CRITICAL", 0.01) is True   # always_block_severities


def test_policy_rejects_missing_file():
    with pytest.raises(PolicyError):
        load_policy(ROOT / "policy" / "no-existe.yml")


def test_policy_rejects_invalid_document(tmp_path):
    broken = tmp_path / "policy.yml"
    broken.write_text("block_min_severity: NADA\n", encoding="utf-8")
    with pytest.raises(PolicyError):
        load_policy(broken)


def test_policy_cannot_disable_fail_closed(tmp_path):
    """R5: no se puede apagar el bloqueo preventivo desde la política."""
    policy_file = tmp_path / "policy.yml"
    policy_file.write_text(
        "version: 1\nblock_min_severity: MEDIUM\nmin_confidence: 0.6\n"
        "always_block_severities: [CRITICAL]\nfail_closed: false\n"
        "scope_by_stage: {dev: diff, test: diff, main: full}\n",
        encoding="utf-8",
    )
    with pytest.raises(PolicyError, match="fail_closed"):
        load_policy(policy_file)


def test_known_finding_needs_a_reason(tmp_path):
    policy_file = tmp_path / "policy.yml"
    policy_file.write_text(
        "version: 1\nblock_min_severity: MEDIUM\nmin_confidence: 0.6\n"
        "always_block_severities: [CRITICAL]\nfail_closed: true\n"
        "scope_by_stage: {dev: diff, test: diff, main: full}\n"
        "known_findings:\n  - path: 'a.js'\n    category: 'A01:2025'\n"
        "    reason: ''\n",
        encoding="utf-8",
    )
    with pytest.raises(PolicyError, match="reason"):
        load_policy(policy_file)


def test_known_finding_only_applies_to_declared_scope():
    policy = load_policy(ROOT / "policy" / "security-policy.yml")
    # El fixture de demostración no bloquea en `full`…
    assert policy.is_known(
        "examples/demo-microservices/user-service/src/users.js", "A01:2025", "full"
    )
    # …pero un PR que lo introduzca en modo `diff` sí se bloquea (E02).
    assert not policy.is_known(
        "examples/demo-microservices/user-service/src/users.js", "A01:2025", "diff"
    )


# ── Reporte: siempre válido, también en error (REQ-05) ───────────────────────

@pytest.mark.parametrize("code", [0, 1, 2])
def test_error_report_always_validates_against_schema(code):
    report = error_report("prueba", code)
    assert report["result"]["exit_code"] == code
    validate_report(report, ROOT)


def test_error_report_result_matches_exit_code():
    assert error_report("x", 0)["result"]["overall"] == "PASS"
    assert error_report("x", 1)["result"]["overall"] == "FAIL"
    assert error_report("x", 2)["result"]["overall"] == "ERROR"
    assert error_report("x", 2)["errors"]


def test_committed_reports_still_validate():
    """Los reportes de las evidencias deben seguir cumpliendo el contrato."""
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    import jsonschema

    reports = sorted((ROOT / "docs" / "EVIDENCIAS").glob("**/security-report.json"))
    if not reports:
        pytest.skip("aún no hay reportes de evidencias commiteados")
    for report_path in reports:
        jsonschema.validate(
            json.loads(report_path.read_text(encoding="utf-8")), schema
        )

"""Superficie de API e inventario de servicios (REQ-04, REQ-05).

Comprueba que la descripción pública de cada microservicio existe, que es
consistente con el mapa de servicios que usa el gate (`policy/microservices.yml`)
y que los anclas de evaluación del modelo apuntan a ficheros reales.
"""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
DEMO = ROOT / "examples" / "demo-microservices"
REVIEW = ROOT / "examples" / "review-microservices"


def service_dirs() -> list[Path]:
    return sorted(
        path for base in (DEMO, REVIEW) for path in base.iterdir() if path.is_dir()
    )


def test_every_service_declares_its_surface():
    """Cada servicio tiene un descriptor: OpenAPI, pom.xml o package.json."""
    missing = []
    for service in service_dirs():
        descriptors = ["openapi.yml", "pom.xml", "package.json", "pyproject.toml"]
        if not any((service / name).is_file() for name in descriptors):
            missing.append(service.name)
    assert not missing, f"servicios sin descriptor: {missing}"


def test_order_service_openapi_is_well_formed():
    document = yaml.safe_load((DEMO / "order-service" / "openapi.yml").read_text(encoding="utf-8"))
    assert document["openapi"].startswith("3.")
    assert "/orders" in document["paths"]
    get = document["paths"]["/orders"]["get"]
    assert "200" in get["responses"]
    assert get["responses"]["200"]["description"]


def test_product_service_is_a_maven_module():
    tree = ET.parse(DEMO / "product-service" / "pom.xml")
    root = tree.getroot()
    namespace = {"m": "http://maven.apache.org/POM/4.0.0"}
    assert root.find("m:modelVersion", namespace).text.startswith("4.")
    assert root.find("m:artifactId", namespace).text
    assert root.find("m:groupId", namespace).text


def test_service_map_covers_every_service_directory():
    """Todo fichero de un microservicio debe resolverse a su nombre de servicio."""
    from vulnminer.policy import load_services, microservice_for

    services = load_services(ROOT / "policy" / "microservices.yml")
    uncovered = []
    for service in service_dirs():
        files = [path for path in service.rglob("*") if path.is_file()]
        assert files, f"{service.name} no contiene ficheros"
        for path in files[:3]:
            relative = path.relative_to(ROOT).as_posix()
            if microservice_for(relative, services) == "shared":
                uncovered.append(relative)
    assert not uncovered, f"servicios sin mapear en policy/microservices.yml: {uncovered}"


def test_service_map_patterns_resolve_to_a_service():
    from vulnminer.policy import load_services, microservice_for

    services = load_services(ROOT / "policy" / "microservices.yml")
    samples = {
        "examples/demo-microservices/user-service/src/users.js": "user-service",
        "examples/demo-microservices/api-gateway/src/application.ts": "api-gateway",
        "examples/demo-microservices/order-service/app/orders.py": "order-service",
        "examples/demo-microservices/product-service/pom.xml": "product-service",
        "examples/review-microservices/catalog/app/catalog.py": "review-catalog",
        "examples/review-microservices/dashboard/src/dashboard.ts": "review-dashboard",
        "vulnminer/ci.py": "shared",
    }
    for path, expected in samples.items():
        assert microservice_for(path, services) == expected, path


def test_evaluation_anchors_point_to_existing_files():
    expectations = json.loads((ROOT / "examples" / "expectations.json").read_text(encoding="utf-8"))
    missing = []
    for project, expected in expectations.items():
        for anchor in expected["positive_anchors"]:
            if not (ROOT / "examples" / project / anchor["file"]).is_file():
                missing.append(f"{project}/{anchor['file']}")
    assert not missing, f"anclas huérfanas: {missing}"


def test_fixture_languages_are_the_declared_ones():
    """Los cuatro lenguajes de programación del corpus son detectados por el escáner."""
    from vulnminer.project import identify

    expectations = json.loads((ROOT / "examples" / "expectations.json").read_text(encoding="utf-8"))
    programming = {
        "Python", "JavaScript", "TypeScript", "Java",
    }
    detected = set()
    for project in expectations:
        for path in (ROOT / "examples" / project).rglob("*"):
            if path.is_file():
                language = identify(path)
                if language in programming:
                    detected.add(language)
    expected = set(expectations["demo-microservices"]["languages"]) | set(
        expectations["review-microservices"]["languages"]
    )
    assert detected == expected, f"lenguajes detectados {detected} != esperados {expected}"


def test_configuration_fixtures_are_parseable():
    """Los ficheros de configuración que el modelo clasifica son YAML/XML reales."""
    dashboard = yaml.safe_load((REVIEW / "dashboard" / "application.yml").read_text(encoding="utf-8"))
    assert dashboard["service"]["tracebacks"] == "always"
    properties = (DEMO / "product-service" / "src" / "main" / "resources" / "application.properties").read_text(encoding="utf-8")
    assert "upstream.verifySSL=false" in properties

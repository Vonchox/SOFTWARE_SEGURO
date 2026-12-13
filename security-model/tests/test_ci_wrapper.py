from pathlib import Path

from vulnminer.ci_report import microservice_for, category


def test_microservice_mapping():
    assert microservice_for("examples/demo-microservices/user-service/src/users.js") == "user-service"
    assert microservice_for("README.md") == "shared"


def test_owasp_category():
    result = category(["A01:2025", "API1:2023"])
    assert result["owasp_top10_2025"]["id"] == "A01:2025"
    assert result["owasp_api_top10_2023"]["id"] == "API1:2023"


def test_error_report_is_valid_contract():
    from vulnminer.ci_report import error_report

    report = error_report("prueba", 2)
    assert report["result"] == {"overall": "ERROR", "exit_code": 2, "reason": "prueba"}
    assert report["errors"]

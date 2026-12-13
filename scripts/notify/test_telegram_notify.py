import json

from scripts.notify.telegram_notify import format_message


def report(overall="FAIL"):
    return {
        "context": {"pr_number": 12, "pr_author": "zurupe", "source_branch": "feature/test", "target_branch": "dev", "stage": "dev"},
        "result": {"overall": overall, "exit_code": 1 if overall == "FAIL" else 2},
        "microservices_affected": ["user-service"],
        "findings": [{"category": {"owasp_top10_2025": {"id": "A01:2025", "name": "Broken Access Control"}}, "severity": "HIGH", "file": "src/<script>.js", "line_start": 4}],
    }


def test_fail_message_fields():
    message = format_message(report(), "owner/repo", "https://github.com/owner/repo/actions/runs/1", "abcdef123")
    for field in ("Repositorio", "Desarrollador", "Pull Request", "Commit", "Integración", "Microservicios", "Vulnerabilidades detectadas", "Estado"):
        assert field in message


def test_html_escape():
    message = format_message(report(), "owner/repo", "https://example.com/?x=1&y=2", "abcdef123")
    assert "&lt;script&gt;" in message


def test_error_message():
    message = format_message(report("ERROR"), "owner/repo", "https://example.com", "abcdef123")
    assert "ERROR DE ANÁLISIS" in message


def test_workflow_dispatch_contract():
    report = {
        "context": {"pr_number": 0, "pr_author": "GitHub Actions", "source_branch": "main", "target_branch": "main", "stage": "main"},
        "result": {"overall": "FAIL", "exit_code": 1, "reason": "Mensaje de prueba"},
        "microservices_affected": ["telegram-test"],
        "findings": [],
    }
    message = format_message(report, "owner/repo", "https://github.com/owner/repo/actions", "abcdef123")
    assert "Repositorio" in message
    assert "ALERTA DE SEGURIDAD" in message

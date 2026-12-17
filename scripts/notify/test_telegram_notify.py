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


# ── contrato de ejecución del notificador (T-5.2) ────────────────────────────

import os
import sys
import urllib.error
from pathlib import Path

import pytest

from scripts.notify import telegram_notify


def write_report(tmp_path: Path, report: dict) -> Path:
    path = tmp_path / "security-report.json"
    path.write_text(json.dumps(report), encoding="utf-8")
    return path


def run_main(monkeypatch, tmp_path: Path, argv: list[str]):
    monkeypatch.setattr(sys, "argv", ["telegram_notify.py", *argv])
    return telegram_notify.main()


def test_report_flag_overrides_the_dispatch_message(capsys, monkeypatch, tmp_path):
    """`--report` debe mandar sobre el mensaje sintético de workflow_dispatch."""
    report = {
        "context": {"pr_number": 999, "pr_author": "zurupe", "source_branch": "feature/e02",
                    "target_branch": "dev", "stage": "dev"},
        "result": {"overall": "FAIL", "exit_code": 1},
        "microservices_affected": ["user-service"],
        "findings": [{"category": {"owasp_top10_2025": {"id": "A01:2025", "name": "Broken Access Control"}},
                      "severity": "HIGH", "file": "src/users.js", "line_start": 4}],
    }
    path = write_report(tmp_path, report)
    monkeypatch.setattr(sys, "argv", ["telegram_notify.py", "--report", str(path),
                                      "--dry-run", "--event", "workflow_dispatch"])
    assert telegram_notify.main() == 0
    out = capsys.readouterr().out
    assert "#999" in out
    assert "Mensaje de prueba" not in out
    assert "A01:2025" in out


def test_dry_run_prints_the_message(capsys, monkeypatch, tmp_path):
    report = {
        "context": {"pr_number": 42, "pr_author": "zurupe", "source_branch": "feature/x",
                    "target_branch": "dev", "stage": "dev"},
        "result": {"overall": "FAIL", "exit_code": 1},
        "microservices_affected": ["user-service"],
        "findings": [],
    }
    path = write_report(tmp_path, report)
    monkeypatch.setattr(sys, "argv", ["telegram_notify.py", "--report", str(path), "--dry-run"])
    assert telegram_notify.main() == 0
    out = capsys.readouterr().out
    assert "#42" in out
    assert "Mensaje de prueba" not in out


def test_invalid_report_fails_in_dry_run(capsys, monkeypatch, tmp_path):
    path = tmp_path / "security-report.json"
    path.write_text(json.dumps({"result": {"overall": "OK"}}), encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["telegram_notify.py", "--report", str(path), "--dry-run"])
    assert telegram_notify.main() == 1
    assert "ERROR" in capsys.readouterr().err


def test_missing_report_fails_in_dry_run(capsys, monkeypatch, tmp_path):
    monkeypatch.setattr(sys, "argv", ["telegram_notify.py", "--report-dir",
                                      str(tmp_path), "--dry-run", "--event", "pull_request"])
    assert telegram_notify.main() == 1


def test_send_failure_never_blocks_and_leaks_no_token(capsys, monkeypatch, tmp_path):
    """El notificador no cambia el resultado del gate y jamás imprime el token."""
    token = "7123456789:AAFakeTokenForTestingOnly_abcdefghijklmnop"
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", token)
    monkeypatch.setenv("TELEGRAM_CHAT_ID", "12345")

    def boom(*args, **kwargs):
        raise urllib.error.URLError("sin red")

    monkeypatch.setattr(telegram_notify.urllib.request, "urlopen", boom)
    report = {
        "context": {"pr_number": 7, "pr_author": "zurupe", "source_branch": "feature/x",
                    "target_branch": "dev", "stage": "dev"},
        "result": {"overall": "FAIL", "exit_code": 1},
        "microservices_affected": ["user-service"],
        "findings": [],
    }
    path = write_report(tmp_path, report)
    monkeypatch.setattr(sys, "argv", ["telegram_notify.py", "--report", str(path)])
    assert telegram_notify.main() == 0
    captured = capsys.readouterr()
    assert token not in captured.out
    assert token not in captured.err


def test_simulated_failure_returns_zero_without_sending(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("DEVSECOPS_SIMULATE_TELEGRAM_FAILURE", "true")
    report = {
        "context": {"pr_number": 7, "pr_author": "zurupe", "source_branch": "feature/x",
                    "target_branch": "dev", "stage": "dev"},
        "result": {"overall": "FAIL", "exit_code": 1},
        "microservices_affected": ["user-service"],
        "findings": [],
    }
    path = write_report(tmp_path, report)
    monkeypatch.setattr(sys, "argv", ["telegram_notify.py", "--report", str(path)])
    assert telegram_notify.main() == 0
    assert "simulado" in capsys.readouterr().err


def test_hostile_report_is_escaped_and_truncated():
    report = {
        "context": {"pr_number": "1<script>alert(1)</script>",
                    "pr_author": "<b>injection</b>" * 100,
                    "source_branch": "feature/<img src=x>",
                    "target_branch": "dev", "stage": "dev"},
        "result": {"overall": "FAIL", "exit_code": 1},
        "microservices_affected": ["<script>user</script>"],
        "findings": [{"category": {"owasp_top10_2025": {"id": "<script>A01</script>",
                                                        "name": "x" * 500}},
                      "severity": "HIGH", "file": "<script>f</script>", "line_start": "no-num"}],
    }
    message = telegram_notify.format_message(report, "owner/repo", "https://example.com", "abcdef123")
    assert "<script>" not in message
    assert "&lt;script&gt;" in message
    assert len(message) <= 4096


def test_validate_report_rejects_wrong_shapes():
    with pytest.raises(ValueError):
        telegram_notify.validate_report([])
    with pytest.raises(ValueError):
        telegram_notify.validate_report({"result": {"overall": "MAYBE"}})
    with pytest.raises(ValueError):
        telegram_notify.validate_report({"result": {"overall": "FAIL"}, "findings": {}})
    assert telegram_notify.validate_report({"result": {"overall": "PASS"}})


def test_recommendation_is_escaped():
    data = report()
    data["findings"][0]["recommendation"] = "Validar <id> & permisos"
    message = format_message(data, "owner/repo", "https://example.com", "abcdef")
    assert "Recomendación" in message
    assert "Validar &lt;id&gt; &amp; permisos" in message


def test_long_recommendations_keep_report_link():
    data = report()
    data["findings"][0]["recommendation"] = "Verificar permisos. " * 25
    data["findings"] *= 10
    message = format_message(data, "owner/repo", "https://example.com", "abcdef")
    assert len(message) <= 4096
    assert "Verificar permisos" in message
    assert message.endswith("Consultar reporte en GitHub Actions</a>")


def test_every_finding_is_sent_across_messages():
    """Con muchos hallazgos no se pierde ninguno y cada parte cabe en Telegram."""
    data = report()
    base = data["findings"][0] | {"recommendation": "Usar consultas parametrizadas y validar la entrada."}
    data["findings"] = [base | {"file": f"defensa/archivo_{number}.js"} for number in range(60)]
    messages = telegram_notify.format_messages(data, "owner/repo", "https://example.com", "abcdef")
    assert 1 < len(messages) <= telegram_notify.MAX_MESSAGES
    assert all(len(message) <= telegram_notify.MESSAGE_LIMIT for message in messages)
    assert all(message.endswith("Consultar reporte en GitHub Actions</a>") for message in messages)
    joined = "".join(messages)
    assert all(f"archivo_{number}.js" in joined for number in range(60))


def test_message_cap_reports_the_remaining_findings():
    data = report()
    base = data["findings"][0] | {"recommendation": "Verificar permisos. " * 25}
    data["findings"] = [base] * 400
    messages = telegram_notify.format_messages(data, "owner/repo", "https://example.com", "abcdef")
    assert len(messages) == telegram_notify.MAX_MESSAGES
    assert "más en el reporte" in messages[-1]


def test_all_parts_are_sent(monkeypatch, tmp_path):
    sent = []

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

        def read(self):
            return b"{}"

    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "token-de-prueba")
    monkeypatch.setenv("TELEGRAM_CHAT_ID", "1")
    monkeypatch.setattr(telegram_notify.time, "sleep", lambda _: None)
    monkeypatch.setattr(telegram_notify.urllib.request, "urlopen",
                        lambda request, timeout: sent.append(json.loads(request.data)["text"]) or Response())
    data = report()
    data["findings"] = [data["findings"][0] | {"recommendation": "Revisar el acceso. " * 8}] * 60
    path = write_report(tmp_path, data)
    assert run_main(monkeypatch, tmp_path, ["--report", str(path)]) == 0
    assert len(sent) > 1

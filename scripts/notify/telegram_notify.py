#!/usr/bin/env python3
import argparse
import html
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path


def find_report(report_dir: str):
    path = Path(report_dir)
    candidates = sorted(path.rglob("security-report*.json"))
    if candidates:
        return candidates[0]
    direct = Path(report_dir)
    if direct.is_file():
        return direct
    raise ValueError("No se encontró security-report*.json")


def safe_text(value, limit=200):
    if value is None:
        return ""
    text = str(value).replace("\n", " ").replace("\r", " ")
    return html.escape(text[:limit])


def format_message(report: dict, repo: str, run_url: str, sha: str) -> str:
    context = report.get("context") or {}
    result = report.get("result") or {}
    findings = report.get("findings") or []
    overall = result.get("overall")
    if overall == "ERROR":
        title = "⚠️ <b>ERROR DE ANÁLISIS: MERGE BLOQUEADO PREVENTIVAMENTE</b>"
        details = ""
    else:
        title = "🚨 <b>ALERTA DE SEGURIDAD: MERGE BLOQUEADO</b>"
        details = ""
        for item in findings[:10]:
            category = item.get("category") or {}
            web = category.get("owasp_top10_2025") or {}
            category_id = web.get("id") or "Sin categoría"
            category_name = web.get("name") or ""
            sev = item.get("severity") or "INFO"
            file_name = item.get("file") or "unknown"
            line = item.get("line_start") or 1
            details += f" • {safe_text(category_id)} {safe_text(category_name)} · {safe_text(sev)} · {safe_text(file_name)}:{int(line) if isinstance(line, int) else 1}\n"

    pr = context.get("pr_number")
    pr_text = str(pr) if isinstance(pr, int) else "desconocido"
    source = context.get("source_branch") or "desconocida"
    target = context.get("target_branch") or context.get("stage") or "desconocido"
    author = context.get("pr_author") or "desconocido"
    services = ", ".join(report.get("microservices_affected") or []) or "shared"
    message = (
        f"{title}\n\n"
        f"<b>Repositorio:</b> {safe_text(repo)}\n"
        f"<b>Desarrollador:</b> {safe_text(author)}\n"
        f"<b>Pull Request:</b> #{safe_text(pr_text)}\n"
        f"<b>Commit:</b> <code>{safe_text((sha or '')[:7])}</code>\n"
        f"<b>Integración:</b> {safe_text(source)} → {safe_text(target)}\n"
        f"<b>Microservicios:</b> {safe_text(services)}\n"
        f"<b>Vulnerabilidades detectadas:</b> {len(findings)}\n"
        f"{details}"
        f"<b>Estado:</b> {safe_text('Análisis no completado (bloqueo preventivo)' if overall == 'ERROR' else 'Integración rechazada')}\n"
        f"<a href=\"{safe_text(run_url, 500)}\">Consultar reporte en GitHub Actions</a>"
    )
    return message[:4096]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--report-dir", default="")
    parser.add_argument("--report")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--simulate-failure", action="store_true")
    parser.add_argument("--event", default="workflow_dispatch")
    args = parser.parse_args()

    try:
        if args.event == "workflow_dispatch":
            report = {
                "context": {
                    "pr_number": 0,
                    "pr_author": "GitHub Actions",
                    "source_branch": "main",
                    "target_branch": "main",
                    "stage": "main",
                },
                "result": {"overall": "FAIL", "exit_code": 1, "reason": "Mensaje de prueba"},
                "microservices_affected": ["telegram-test"],
                "findings": [],
            }
        else:
            report_path = Path(args.report) if args.report else find_report(args.report_dir)
            report = json.loads(report_path.read_text(encoding="utf-8"))
        if not isinstance(report, dict):
            raise ValueError("Reporte inválido")
        repo = os.getenv("REPO", "owner/repo")
        run_url = os.getenv("RUN_URL", "")
        sha = os.getenv("HEAD_SHA", "")
        message = format_message(report, repo, run_url, sha)
        if args.dry_run:
            print(message)
            return 0
        if args.simulate_failure or os.getenv("DEVSECOPS_SIMULATE_TELEGRAM_FAILURE") == "true":
            print("::warning::Telegram simulado como fallido", file=sys.stderr)
            return 0

        token = os.environ.get("TELEGRAM_BOT_TOKEN", "")
        chat_id = os.environ.get("TELEGRAM_CHAT_ID", "")
        if not token or not chat_id:
            print("::warning::Telegram no configurado; el gate no cambia", file=sys.stderr)
            return 0

        payload = json.dumps({"chat_id": chat_id, "text": message, "parse_mode": "HTML", "disable_web_page_preview": True}).encode()
        url = f"https://api.telegram.org/bot{token}/sendMessage"
        request = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                response.read()
        except urllib.error.HTTPError as exc:
            print(f"::warning::Telegram HTTP {exc.code}; el gate no cambia", file=sys.stderr)
            return 0
        except urllib.error.URLError as exc:
            print("::warning::Telegram no disponible; el gate no cambia", file=sys.stderr)
            return 0
        return 0
    except Exception as exc:
        print(f"::warning::No se pudo preparar Telegram: {type(exc).__name__}; el gate no cambia", file=sys.stderr)
        return 0


if __name__ == "__main__":
    raise SystemExit(main())

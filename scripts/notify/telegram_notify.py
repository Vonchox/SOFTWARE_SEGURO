#!/usr/bin/env python3
import argparse
import html
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

VALID_OVERALL = {"PASS", "FAIL", "ERROR"}
MESSAGE_LIMIT = 4096   # máximo de caracteres que admite Telegram
MAX_MESSAGES = 12      # evita inundar el grupo; el resto queda en el reporte


def validate_report(report) -> dict:
    """Comprobación mínima del contrato antes de formatear el mensaje.

    Un reporte malformado o de otro formato no debe traducirse en un mensaje
    engañoso: se rechaza y el notificador termina sin enviar nada.
    """
    if not isinstance(report, dict):
        raise ValueError("Reporte inválido: debe ser un objeto JSON")
    result = report.get("result")
    if not isinstance(result, dict) or result.get("overall") not in VALID_OVERALL:
        raise ValueError("Reporte inválido: result.overall debe ser PASS, FAIL o ERROR")
    if not isinstance(report.get("findings", []), list):
        raise ValueError("Reporte inválido: findings debe ser una lista")
    context = report.get("context")
    if context is not None and not isinstance(context, dict):
        raise ValueError("Reporte inválido: context debe ser un objeto")
    return report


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
    """Primer mensaje de la alerta."""
    return format_messages(report, repo, run_url, sha)[0]


def format_messages(report: dict, repo: str, run_url: str, sha: str) -> list[str]:
    """Reparte todos los hallazgos en los mensajes que hagan falta."""
    context = report.get("context") or {}
    result = report.get("result") or {}
    findings = report.get("findings") or []
    entries = []
    overall = result.get("overall")
    if overall == "ERROR":
        title = "⚠️ <b>ERROR DE ANÁLISIS: MERGE BLOQUEADO PREVENTIVAMENTE</b>"
    elif overall == "PASS":
        title = "✅ <b>ANÁLISIS DE SEGURIDAD APROBADO</b>"
    else:
        title = "🚨 <b>ALERTA DE SEGURIDAD: MERGE BLOQUEADO</b>"
        for number, item in enumerate(findings, 1):
            category = item.get("category") or {}
            web = category.get("owasp_top10_2025") or {}
            category_id = web.get("id") or "Sin categoría"
            category_name = web.get("name") or ""
            sev = item.get("severity") or "INFO"
            file_name = item.get("file") or "unknown"
            line = item.get("line_start") or 1
            entry = f"{number}. {safe_text(category_id)} {safe_text(category_name)} · {safe_text(sev)} · {safe_text(file_name)}:{int(line) if isinstance(line, int) else 1}\n"

            advice = item.get("recommendation")
            if isinstance(advice, str) and advice.strip():
                entry += f"   <b>Recomendación</b> · {safe_text(advice.strip(), 350)}\n"
            entries.append(entry)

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
    )
    footer = (
        f"<b>Estado:</b> {safe_text({'ERROR': 'Análisis no completado (bloqueo preventivo)', 'PASS': 'Controles en verde; el merge queda habilitado'}.get(overall, 'Integración rechazada'))}\n"
        f"<a href=\"{safe_text(run_url, 500)}\">Consultar reporte en GitHub Actions</a>"
    )
    # Mantener completos los hallazgos y el enlace al informe.
    if len(message) + len(footer) > MESSAGE_LIMIT:
        return [f"{title}\nConsulta el informe completo en GitHub Actions."]
    reserve = 120   # encabezado "parte x de y" y aviso de hallazgos restantes
    parts, shown = [message], [0]
    for entry in entries:
        if len(parts[-1]) + len(entry) + len(footer) + reserve > MESSAGE_LIMIT:
            if len(parts) == MAX_MESSAGES:
                break
            parts.append("")
            shown.append(0)
        parts[-1] += entry
        shown[-1] += 1
    pending = len(entries) - sum(shown)
    if pending:
        parts[-1] += f"… y {pending} más en el reporte.\n"
    if len(parts) == 1:
        return [parts[0] + footer]
    return [
        f"<b>Parte {index} de {len(parts)}</b> · PR #{safe_text(pr_text)}\n{part}{footer}"
        for index, part in enumerate(parts, 1)
    ]


def send(token: str, chat_id: str, message: str) -> bool:
    """Envía un mensaje con un reintento. Un fallo solo genera un aviso."""
    payload = json.dumps({"chat_id": chat_id, "text": message, "parse_mode": "HTML", "disable_web_page_preview": True}).encode()
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    request = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"})
    # Reintento corto: un fallo transitorio no debe perder la alerta.
    for attempt in (1, 2):
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                response.read()
            return True
        except urllib.error.HTTPError as exc:
            if attempt == 2:
                print(f"::warning::Telegram HTTP {exc.code}; el gate no cambia", file=sys.stderr)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            if attempt == 2:
                # Nunca se imprime la URL: ahí vive el token.
                print(f"::warning::Telegram no disponible ({type(exc).__name__}); el gate no cambia", file=sys.stderr)
        time.sleep(1)
    return False


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--report-dir", default="")
    parser.add_argument("--report")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--simulate-failure", action="store_true")
    parser.add_argument("--event", default="workflow_dispatch")
    args = parser.parse_args()

    try:
        if args.report or args.report_dir:
            # Fuente explícita: `--report` / `--report-dir` mandan sobre el
            # mensaje sintético de workflow_dispatch (T-5.2).
            report_path = Path(args.report) if args.report else find_report(args.report_dir)
            report = json.loads(report_path.read_text(encoding="utf-8"))
        elif args.event == "workflow_dispatch":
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
            report_path = find_report(args.report_dir)
            report = json.loads(report_path.read_text(encoding="utf-8"))
        report = validate_report(report)
        repo = os.getenv("REPO", "owner/repo")
        run_url = os.getenv("RUN_URL", "")
        sha = os.getenv("HEAD_SHA", "")
        messages = format_messages(report, repo, run_url, sha)
        if args.dry_run:
            print("\n\n".join(messages))
            return 0
        if args.simulate_failure or os.getenv("DEVSECOPS_SIMULATE_TELEGRAM_FAILURE") == "true":
            print("::warning::Telegram simulado como fallido", file=sys.stderr)
            return 0

        token = os.environ.get("TELEGRAM_BOT_TOKEN", "")
        chat_id = os.environ.get("TELEGRAM_CHAT_ID", "")
        if not token or not chat_id:
            print("::warning::Telegram no configurado; el gate no cambia", file=sys.stderr)
            return 0

        for index, message in enumerate(messages):
            if index:
                time.sleep(1)   # Telegram limita la frecuencia de envío por chat
            if not send(token, chat_id, message):
                break
        return 0
    except Exception as exc:
        # En `--dry-run` el error es un fallo de validación y sale en rojo;
        # en envío real el notificador jamás cambia el resultado del gate (R5).
        if args.dry_run:
            print(f"ERROR al preparar el mensaje: {type(exc).__name__}: {exc}", file=sys.stderr)
            return 1
        print(f"::warning::No se pudo preparar Telegram: {type(exc).__name__}; el gate no cambia", file=sys.stderr)
        return 0


if __name__ == "__main__":
    raise SystemExit(main())

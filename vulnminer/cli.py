"""Interfaz ejecutable del escáner (CLI) y del gate de seguridad.

Contrato de códigos de salida (REQ-06)::

    0  PASS     sin hallazgos bloqueantes
    1  FAIL     hay hallazgos bloqueantes (bloquea el merge)
    2  ERROR    cualquier fallo de ejecución (bloqueo preventivo)

La envoltura de nivel superior captura **cualquier** excepción ⇒ exit 2. Esto
es crítico: en Python una excepción no capturada sale con código 1 y el
pipeline la confundiría con "vulnerabilidades" (Anexo F, T4).
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import webbrowser
from pathlib import Path

from .catalog import STANDARDS
from .model import Model
from .report import save_reports
from .scan import scan


def csv_option(allowed):
    def parse(value):
        options = tuple(dict.fromkeys(token.strip().lower() for token in value.split(",")))
        if not options or not set(options) <= set(allowed):
            raise argparse.ArgumentTypeError(f"Valores permitidos: {', '.join(allowed)}")
        return options
    return parse


def detect_repository(repo: Path) -> str:
    """Nombre `owner/repo` para el campo `context.repository` del reporte."""
    from_env = os.environ.get("GITHUB_REPOSITORY")
    if from_env:
        return from_env
    try:
        import subprocess
        url = subprocess.run(["git", "-C", str(repo), "remote", "get-url", "origin"],
                             capture_output=True, text=True, timeout=10).stdout.strip()
    except Exception:
        url = ""
    match = re.search(r"github\.com[/:]([^/\s]+/[^/\s]+?)(?:\.git)?$", url)
    return match.group(1) if match else ""


def _run_analyze(args) -> int:
    from .ci import analyze_files, verify_model
    from .ci_report import build_report, error_report, write_report
    from .git_diff import changed_files, full_files
    from .policy import PolicyError, load_policy, load_services

    repo = Path(args.repo).resolve()
    try:
        policy = load_policy(args.policy)
        services = load_services(args.services)
        model, model_sha = verify_model(repo)
        # `--scope` sin valor ⇒ lo decide la política (scope_by_stage).
        scope = args.scope or policy.scope_for(args.stage)
        files = full_files(repo) if scope == "full" else changed_files(repo, args.base, args.head)
        findings, analyzed, skipped = analyze_files(
            repo, files, model, args.stage, scope, args.head, args.base, policy, services
        )
        report = build_report(
            detect_repository(repo), args.head, args.base, args.stage, scope,
            analyzed, skipped, findings, model_sha, policy,
            {"number": args.pr_number, "author": args.pr_author,
             "source": args.source_branch, "target": args.target_branch},
            args.run_url,
        )
        write_report(args.output, report, repo=repo)
    except BaseException as exc:  # noqa: BLE001 - fail-closed: todo ⇒ exit 2
        code = 2
        reason = f"{type(exc).__name__}: {exc}"
        report = error_report(reason, code, repo=detect_repository(repo), commit=args.head,
                              base=args.base, stage=args.stage,
                              scope=args.scope or ("full" if args.stage == "main" else "diff"),
                              run_url=args.run_url)
        try:
            write_report(args.output, report, repo=repo)
        except BaseException as write_error:  # noqa: BLE001
            # Aunque no podamos validar, el job debe salir con 2, nunca con 1.
            print(f"::warning::No se pudo escribir el reporte de error: {write_error}", file=sys.stderr)
        print(f"Error de ejecución del modelo: {reason[:400]}", file=sys.stderr)
        return code

    print(f"VulnMiner CI | scope={scope} archivos={analyzed} hallazgos={len(findings)} "
          f"bloqueantes={report['summary']['blocking']}")
    return report["result"]["exit_code"]


def _run_emit_error(args) -> int:
    from .ci_report import error_report, write_report

    code = args.code if args.code in (0, 1, 2) else 2
    report = error_report(args.reason, code, repo=detect_repository(Path(args.repo)))
    try:
        write_report(args.output, report, repo=args.repo)
    except BaseException as exc:  # noqa: BLE001
        print(f"::warning::Reporte de error sin validar: {exc}", file=sys.stderr)
    return code


def main(argv=None):
    parser = argparse.ArgumentParser(prog="vulnminer", description="Analiza código y configuración local de microservicios.")
    actions = parser.add_subparsers(dest="action", required=True)

    command = actions.add_parser("scan", help="Analizar el directorio raíz de un proyecto")
    command.add_argument("root", nargs="?", default=".", type=Path)
    command.add_argument("--standards", type=csv_option(STANDARDS), default=tuple(STANDARDS))
    command.add_argument("--format", type=csv_option(("json", "html")), default=("json", "html"))
    command.add_argument("--output", default=Path("reportes"), type=Path)
    command.add_argument("--no-open", dest="open", action="store_false",
                         help="No abrir el reporte HTML en el navegador al terminar")

    analyze = actions.add_parser("analyze", help="Análisis seguro para GitHub Actions")
    analyze.add_argument("--repo", default=".", type=Path)
    analyze.add_argument("--base", required=True)
    analyze.add_argument("--head", required=True)
    analyze.add_argument("--stage", choices=("dev", "test", "main"), required=True)
    analyze.add_argument("--scope", choices=("diff", "full"), default=None,
                         help="Por defecto lo decide policy/security-policy.yml (scope_by_stage)")
    analyze.add_argument("--policy", default=Path("policy/security-policy.yml"), type=Path)
    analyze.add_argument("--services", default=Path("policy/microservices.yml"), type=Path)
    analyze.add_argument("--output", default=Path("reports/security-report.json"), type=Path)
    analyze.add_argument("--pr-number", type=int)
    analyze.add_argument("--pr-author")
    analyze.add_argument("--source-branch")
    analyze.add_argument("--target-branch")
    analyze.add_argument("--run-url")

    error = actions.add_parser("emit-error-report", help="Emitir un reporte de error válido")
    error.add_argument("--code", type=int, required=True)
    error.add_argument("--reason", required=True)
    error.add_argument("--output", required=True, type=Path)
    error.add_argument("--repo", default=".", type=Path)

    args = parser.parse_args(argv)

    if args.action == "emit-error-report":
        return _run_emit_error(args)

    if args.action == "analyze":
        # Cualquier excepción (incluidas las de argparse ya gestionadas) ⇒ 2.
        try:
            return _run_analyze(args)
        except BaseException as exc:  # noqa: BLE001
            print(f"Error de ejecución del modelo: {type(exc).__name__}: {exc}", file=sys.stderr)
            return 2

    root = args.root.resolve()
    output = args.output.resolve()
    if not root.is_dir():
        parser.error(f"El directorio del proyecto no existe: {root}")
    try:
        report = scan(root, output, args.standards, Model.load())
        paths = save_reports(report, output, args.format)
    except (OSError, ValueError, KeyError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    summary = report["summary"]
    print(f"VulnMiner | {report['project']} | modelo: {report['model']['algorithm']}")
    print(f"Microservicios: {summary['services']} | Archivos: {summary['files_analyzed']} | "
          f"Hallazgos potenciales: {summary['potential_findings']} | Pendientes: {summary['pending_review']}")
    for item in report["findings"]:
        labels = ", ".join(item["labels"]) or "Pendiente de revisión"
        print(f"  {item['id']} {item['service']} {item['file']}:{item['line']} [{labels}] "
              f"confianza {item['confidence']:.2f} | severidad {item['severity']}")
    for path in paths:
        print(f"Reporte: {path}")
    html = next((path for path in paths if path.suffix == ".html"), None)
    if args.open and html is not None:
        print("Abriendo el reporte en el navegador...")
        webbrowser.open(html.as_uri())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Interfaz ejecutable sin dependencias de terceros durante el análisis."""

import argparse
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
    analyze.add_argument("--scope", choices=("diff", "full"), default="diff")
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

    args = parser.parse_args(argv)

    if args.action == "emit-error-report":
        from .ci_report import error_report, write_report
        code = args.code if args.code in (0, 1, 2) else 2
        write_report(args.output, error_report(args.reason, code))
        return code

    if args.action == "analyze":
        from .ci_report import build_report, error_report, write_report
        from .ci import analyze_files, verify_model
        from .git_diff import changed_files, full_files

        repo = args.repo.resolve()
        try:
            model, model_sha = verify_model(repo)
            files = full_files(repo) if args.scope == "full" else changed_files(repo, args.base, args.head)
            findings, analyzed, skipped = analyze_files(
                repo, files, model, args.stage, args.scope, args.head, args.base
            )
            pr = {"number": args.pr_number, "author": args.pr_author,
                  "source": args.source_branch, "target": args.target_branch}
            policy = {"name": str(args.policy), "block_min_severity": "MEDIUM", "min_confidence": 0.60}
            report = build_report("Vonchox/SOFTWARE_SEGURO", args.head, args.base,
                                  args.stage, args.scope, analyzed, skipped, findings,
                                  model_sha, policy, pr, args.run_url)
            write_report(args.output, report)
            print(f"VulnMiner CI | archivos={analyzed} hallazgos={len(findings)} bloqueantes={report['summary']['blocking']}")
            return report["result"]["exit_code"]
        except BaseException as exc:
            code = 2
            reason = f"{type(exc).__name__}: {exc}" if exc.__class__.__name__ == "ModelIntegrityError" else str(exc) or type(exc).__name__
            report = error_report(reason[:500], code, commit=args.head, base=args.base,
                                  stage=args.stage, scope=args.scope, run_url=args.run_url)
            write_report(args.output, report)
            print(f"Error de ejecución del modelo: {reason[:500]}", file=sys.stderr)
            return code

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

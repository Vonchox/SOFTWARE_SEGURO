# Trazabilidad

| Requisito | Implementación | Evidencia |
|---|---|---|
| REQ-01 Modelo SEMMA como CLI | `vulnminer/cli.py`, `vulnminer/ci.py` | PR #1 / Actions |
| REQ-02 Flujo de ramas | `scripts/ci/validate_branches.sh`, rulesets | PR, rulesets |
| REQ-03 Gate por PR | `.github/workflows/pr-gate.yml` | Actions run |
| REQ-04 OWASP | `vulnminer/catalog.py`, `docs/OWASP_MAPPING.md` | Reportes JSON |
| REQ-05 Reporte JSON | `vulnminer/ci_report.py`, schema | Artefacto security-report |
| REQ-06 Códigos 0/1/2 | `vulnminer/cli.py` | Pruebas locales y E08 |
| REQ-07 Controles por etapa | Workflows/Makefile | Checks por PR |
| REQ-08 Telegram | `scripts/notify/`, notifier workflow | E02/E12 |
| REQ-09 Reejecución | `pull_request synchronize` | E10 |
| REQ-10 Protección modelo/pipeline | `CODEOWNERS`, rulesets | PR/rulesets |
| REQ-11 E01-E12 | `scripts/demo/`, `demo/patches/`, `docs/EVIDENCIAS/` | Evidencias reales pendientes de ejecución y Admin |
| REQ-12 Entregables | README/docs | Repo/GitHub |
| REQ-13 Integrantes | Commits/PR propios | Pendiente: usuarios de los tres integrantes en E01-E12 |
| REQ-14 Trazabilidad | Este archivo/bitácora | Commits/PR |

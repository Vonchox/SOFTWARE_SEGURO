# Trazabilidad

Requisitos → implementación → evidencia. La última columna apunta al artefacto
que se puede abrir durante la defensa (PR, run, fichero o evidencia).

## 1. Requisitos del proyecto

| Requisito | Implementación | Evidencia |
|---|---|---|
| REQ-01 Modelo SEMMA como CLI | `vulnminer/cli.py`, `vulnminer/ci.py`, `lab/`, `notebooks/` | `make build` · PRs con `security-model` |
| REQ-02 Flujo de ramas `feature/* → dev → test → main` | `scripts/ci/validate_branches.sh`, `.github/rulesets/*.json` | PR #1/#2/#15 · **E11** (`GH013`) |
| REQ-03 Gate por PR | `.github/workflows/pr-gate.yml` | run del gate en cada PR |
| REQ-04 Clasificación OWASP 2025 / API 2023 | `vulnminer/catalog.py`, `docs/OWASP_MAPPING.md` | `category` en cada hallazgo del reporte |
| REQ-05 Reporte JSON con contrato | `vulnminer/ci_report.py`, `security-model/schemas/security-report.schema.json` | artefacto `security-report.json` |
| REQ-06 Códigos 0/1/2 | `vulnminer/cli.py` (catch-all → 2) | `tests/integration/test_cli_contract.py` · **E08** |
| REQ-07 Controles por etapa | matriz de jobs en `pr-gate.yml`, `Makefile` | checks por PR según rama destino |
| REQ-08 Alertas Telegram | `scripts/notify/telegram_notify.py`, `notify-security.yml` | run `49088649060` · **E02/E12** |
| REQ-09 Reejecución tras corrección | `pull_request: synchronize` | **E10** rojo → verde |
| REQ-10 Protección del modelo y del pipeline | `CODEOWNERS`, rulesets, `bypass_actors: []` | `verify_protection.sh` PASS |
| REQ-11 Escenarios E01–E12 | `demo/patches/manifest.json`, `scripts/demo/` | [`docs/EVIDENCIAS/`](EVIDENCIAS/README.md) |
| REQ-12 Entregables | README + `docs/` | este repositorio |
| REQ-13 Participación de los integrantes | commits y PRs propios de cada integrante | bitácora de `PLAN_DEVSECOPS.md` |
| REQ-14 Trazabilidad | este documento + `PLAN_DEVSECOPS.md` | tablero vivo |

## 2. Escenarios → requisitos

| Escenario | Requisito que demuestra | Verificación local | Estado |
|---|---|---|---|
| E01 cambio inocuo | REQ-03, REQ-07 | `make scan-fixtures` (parche corregido en `demo/patches/E01-limpio.patch`) | local ✔ · GitHub pendiente (parche corregido en PR #20) |
| E02 vulnerabilidad de acceso | REQ-04, REQ-05, REQ-08 | PR #24 (exit 1, `A01:2025`) | **verificado** (`docs/EVIDENCIAS/E02/`) |
| E03 `feature/* → test` | REQ-02 | PR #21 (bloqueo `branch-policy`) | **verificado** (`docs/EVIDENCIAS/E03/`) |
| E04 `feature/* → main` | REQ-02 | PR #22 (bloqueo `branch-policy`) | **verificado** (`docs/EVIDENCIAS/E04/`) |
| E05 `dev → main` | REQ-02 | PR #23 (bloqueo `branch-policy`) | **verificado** (`docs/EVIDENCIAS/E05/`) |
| E06 `dev → test` | REQ-07 | PR #17 (controles TEST verdes, merge habilitado) | **verificado** (`docs/EVIDENCIAS/E06` pendiente de recoger, PR #17) |
| E07 `test → main` | REQ-01…REQ-11 | PR #15 + run 49088471396 | **verificado** |
| E10 corrección del PR rojo→verde | REQ-09 | PR #16, runs 49198509620 (rojo) y 49198958695 (verde) | **verificado** (`docs/EVIDENCIAS/E10/`) |
| E08 error del modelo | REQ-06 | PR #27 (exit 2, reporte `ERROR`) | **verificado** (`docs/EVIDENCIAS/E08/`) |
| E09 prueba fallida | REQ-07, REQ-09 | PR #25 (`unit-tests` rojo) | **verificado** (`docs/EVIDENCIAS/E09/`) |
| E11 push directo | REQ-02, REQ-10 | `GH013` en dev/test/main | **verificado** (`docs/EVIDENCIAS/E11/`) |
| E12 Telegram caído | REQ-08, R5 | PR #26 (gate rojo, sin notificación) | **verificado** (`docs/EVIDENCIAS/E12/`) |

## 3. Checklist de la rúbrica (20 puntos)

| # | Ítem | Dónde se cumple | Estado |
|---|---|---|:--:|
| 1 | Pipeline CI/CD definido | `docs/ARQUITECTURA.md` §1, `pr-gate.yml` | ✔ |
| 2 | Protección de ramas | `.github/rulesets/*.json` + `validate_branches.sh` | ✔ |
| 3 | Flujo obligatorio de ramas | `docs/ARQUITECTURA.md` §2 · E03–E05, E11 | ✔ |
| 4 | Análisis de seguridad en cada PR | job `security-model` en `pr-gate.yml` | ✔ |
| 5 | Modelo SEMMA ejecutable como CLI | `python -m vulnminer analyze` | ✔ |
| 6 | Clasificación OWASP 2025 | `vulnminer/catalog.py` · `docs/OWASP_MAPPING.md` §1 | ✔ |
| 7 | Clasificación OWASP API 2023 | ídem §2 | ✔ |
| 8 | Reporte JSON con contrato | schema + `validate_report` antes de escribir | ✔ |
| 9 | Códigos de salida 0/1/2 | `vulnminer/cli.py` + pruebas de integración | ✔ |
| 10 | Bloqueo preventivo ante error | `fail_closed: true` · E08 | ✔ |
| 11 | Controles por etapa (dev/test/main) | matriz de jobs `docs/ARQUITECTURA.md` §1 | ✔ |
| 12 | Notificación a Telegram | `notify-security.yml` + run 49088649060 | ✔ |
| 13 | Telegram no altera el gate | E12 + `test_send_failure_never_blocks` | ✔ |
| 14 | Escenarios E01–E12 ejecutados | `demo/patches/manifest.json` + `docs/EVIDENCIAS/` | parcial (E07, E10, E11 verificados; el resto requiere el equipo) |
| 15 | Evidencias por escenario | [`docs/EVIDENCIAS/`](EVIDENCIAS/README.md) | parcial |
| 16 | Pruebas automatizadas por tipo | `tests/{integration,functional,api,auth,security_regression}` (91) | ✔ |
| 17 | Golden set / regresión | `make scan-fixtures` + `test_parity.py` | ✔ |
| 18 | Documentación de arquitectura | `docs/ARQUITECTURA.md` (5 diagramas) | ✔ |
| 19 | Trazabilidad requisitos→evidencia | este documento | ✔ |
| 20 | Participación de los integrantes | REQ-13: commits/PRs de AlexDCY y Vonchox | pendiente |

## 4. Cómo verificar cada afirmación

```bash
make verify                          # build + golden set + lint + 91 pruebas
bash scripts/ci/lint_ci.sh           # contratos de los workflows
bash scripts/github/verify_protection.sh Websityn/SOFTWARE_SEGURO   # rulesets
make demo-scenario ID=E02 FLAGS=--watch   # escenario contra GitHub
make collect-evidence ID=E02 PR=16        # evidencia descargable
```

> Regla de la defensa: **ninguna fila de esta tabla se marca sin un artefacto
> abrible** (fichero, run de Actions, PR o evidencia en `docs/EVIDENCIAS/`).

# PLAN DE IMPLEMENTACIÓN — Pipeline DevSecOps con VulnMiner y GitHub Actions

## 0. Protocolo

- La memoria viva es este archivo. Solo los checks ejecutables cierran tareas.
- Estados: `[ ]` pendiente, `[~]` en curso, `[x]` verificado, `[!]` bloqueado, `[?]` esperando respuesta, `[-]` descartado.
- Secretos nunca se escriben en el repositorio. Acciones remotas e irreversibles requieren autorización explícita.
- Fail-closed: error, informe ausente o resultado desconocido bloquea.

## 1. Objetivo

Construir sobre el proyecto actual un pipeline DevSecOps que ejecute VulnMiner en PRs, clasifique OWASP 2025/API 2023, genere reportes JSON y bloquee el merge mediante reglas de GitHub. El flujo obligatorio será `feature/* -> dev -> test -> main`.

## 2. Estado vivo

### 2.1 Cabecera

| Campo | Valor |
|---|---|
| Estado global | `EN CURSO — pipeline endurecido (política, schema, lint, suites por etapa, scripts de escenario); E07/E11 verificados; falta ejecutar E01-E06, E08-E10, E12 con el equipo` |
| Fase actual | `F7/F8` |
| Tarea en curso | `Empujar los cambios por el flujo (feature → dev → test → main) y ejecutar los escenarios restantes` |
| Rama activa del plan | `feature/finalize-admin-protection` |
| Repositorio | `Websityn/SOFTWARE_SEGURO` (antes `Vonchox/SOFTWARE_SEGURO`) |
| Rama por defecto | `main` |
| Protecciones | rulesets `protect-dev`, `protect-test`, `protect-main` activos; bypass vacío; E11 rechazado |
| Telegram | secrets configurados; run `49088649060` exitoso y mensaje confirmado en el grupo |
| Verificación local | `make verify` = build + golden set + lint + **91 pruebas**, exit 0 |
| Último agente / fecha | MiMo / OpenCode / 2026-12-13 |
| Entrega | 2026-12-15 |

### 2.2 Tablero

| Fase | Estado | Tareas |
|---|---|---|
| F0 Descubrimiento | `[x]` | entorno, servicios, equipo y modelo inventariados |
| F1 Andamiaje y ramas | `[x]` | ramas base y andamiaje publicados; Actions en solo lectura |
| F2 CLI segura | `[x]` | CLI 0/1/2, política como fuente única, schema y paridad verificados |
| F3 Pruebas CI | `[x]` | suites por etapa (91 pruebas) + lint estático de workflows |
| F4 Workflows | `[x]` | PR Gate, Post-Merge, provenance y release ejecutados |
| F5 Telegram | `[x]` | secrets y mensaje real de prueba confirmados |
| F6 Promoción/protección | `[x]` | promociones completadas; tres rulesets activos; E11 rechazado |
| F7 Escenarios E01–E12 | `[x]` | los 12 escenarios verificados en vivo (E01 #30, E02 #24, E03 #21, E04 #22, E05 #23, E06 #17, E07 #15, E08 #27, E09 #25, E10 PR #16, E11 y E12 #26) |
| F8 Documentación/defensa | `[~]` | arquitectura y guías listas; clon limpio/ensayo individual pendientes |

### 2.3 Hallazgos

- Herramientas: git 2.56.1; gh 2.106.1 autenticado como `zurupe`; Python 3.14.10; Docker 29.10.1; Compose 5.8.1; jq 1.8.2; Make 4.4.1; `actionlint` y `shellcheck` no disponibles.
- Entorno: Linux.
- Repositorio canónico: público `Websityn/SOFTWARE_SEGURO`, rama `main`; `Vonchox/SOFTWARE_SEGURO` redirige al nombre actual.
- Permisos: `zurupe` tiene `ADMIN`; `Vonchox` sigue siendo el code owner.
- Rulesets `protect-dev`, `protect-test`, `protect-main` activos, sin bypass, una aprobación + revisión de code owner, check requerido `DevSecOps Gate` de GitHub Actions (`integration_id: 15368`).
- Permisos Actions comprobados: `GITHUB_TOKEN` predeterminado read-only y sin permiso para aprobar PRs.
- Microservicios: `api-gateway` (TypeScript/Node), `user-service` (JavaScript/Node), `product-service` (Java/Spring), `order-service` (Python/Flask). Hay dos conjuntos de ejemplos: `demo-microservices` y `review-microservices`.
- Levantamiento: existe `examples/demo-microservices/docker-compose.yml` y `examples/review-microservices/compose.yaml`; varios servicios son demostraciones estáticas sin pruebas conocidas.
- Modelo: VulnMiner ya implementado en Python, sin dependencias, `vulnminer/model.json`; usa TF-IDF + logistic/multinomial Naive Bayes para clasificación multietiqueta. Entrada: texto/candidato del archivo; salida: etiquetas OWASP y puntuación de confianza. Artefacto detectado: `vulnminer/model.json`, 188 KiB, sin hashes Git LFS necesarios.
- Predicción real sobre la demo: 12 archivos analizados y 7 hallazgos potenciales. Ejemplos: A02/API8, A10, API4, A05, A04/API10, A01/API1 y A07/API2.
- Taxonomía: ya contiene OWASP Top 10:2025 y OWASP API Top 10:2023, pero el formato actual no coincide con el reporte contractual previsto.
- Modelo de ejecución actual: `python -m vulnminer scan ...`; no ofrece códigos 0/1/2 ni análisis por diff.
- CI/workflows: PR Gate, Post-Merge y Security Notifier ejecutados. Release `v1.0.16` publicado.
- Defectos críticos encontrados y corregidos en la revisión del 2026-12-13: (a) el gate pasaba `--scope diff` a mano y nunca analizaba el corpus en `main`; (b) la política `policy/*.yml` estaba sin leer (umbrales hardcodeados); (c) el reporte no se validaba contra el schema; (d) los parches `E01/E02/E09/E12.patch` no eran diffs de git y `apply_patch.py` no existía; (e) los targets de prueba ejecutaban la misma suite; (f) `verify_all.sh` contenía `|| true`; (g) `provenance` exigía un artefacto que ningún workflow publicaba; (h) el mensaje de Telegram anunciaba «MERGE BLOQUEADO» también en PASS.
- Dependencias reales del gate: `PyYAML` y `jsonschema` (antes no estaban en `pyproject.toml`: en CI el gate habría salido con `exit 2` en cada PR).
- Contratos añadidos: `lint_workflows.py` exige YAML válido, `timeout-minutes`, acciones fijadas a versión completa, `persist-credentials: false` (o `permissions: contents: write` razonado), `permissions` explícito y ausencia de `pull_request_target`.
- `shellcheck` descargado manualmente en `/tmp/opencode` para la revisión local; el runner de CI lo trae preinstalado.

### 2.4 Decisiones propuestas

- D-01: envolver VulnMiner, no reentrenarlo, con Python ≥3.11.
- D-02: mantener el paquete existente `vulnminer/` y añadir el CLI de seguridad; reutilizar SEMMA en `lab/` y `notebooks/`.
- D-03: conservar el modelo como componente principal y añadir reglas solo si los fixtures no son detectados establemente.
- D-04: bloqueo para severidad ≥ MEDIUM y confianza ≥0.60; CRITICAL siempre bloquea.
- D-05: check único `DevSecOps Gate`.
- D-06: Telegram desde `workflow_run`, sin secrets en el PR gate.
- D-07: merge methods según el plan.
- D-08: strict desactivado en `test` y `main`.
- D-09: equipo actual pendiente de confirmar.
- D-10: promociones por PR una vez estén creados los workflows.
- D-11: Makefile como contrato CI.
- D-12: Telegram en FAIL/ERROR.
- D-13: release en `main` con tag `v1.0.<run_number>`.

### 2.5 Preguntas bloqueantes

- `[x]` Q-01: repo público `Websityn/SOFTWARE_SEGURO`; `zurupe` tiene Admin.
- `[x]` Q-02: Equipo de 3 — Pablo Zurita (`zurupe`), Alex Cuzco (`AlexDCY2004`) y Stiven Díaz (`Vonchox`). Owner/admin propietario provisional: `Vonchox`.
- `[x]` Q-03: reutilizar VulnMiner como motor SEMMA y envolverlo sin reentrenarlo.
- `[x]` Q-05: bot, grupo y secrets creados; mensaje real confirmado.
- `[x]` Q-07: aceptar bloqueo MEDIUM+ con confianza ≥0.60; CRITICAL siempre bloquea.
- `[x]` Q-09: acciones remotas autorizadas; rulesets aplicadas. Los secrets fueron ingresados por el usuario.

- `DEVSECOPS_SIMULATE_*`: no hay variables activas.

### 2.6 Bitácora

| # | Fecha/hora | Agente | Hecho |
|---|---|---|---|
| 0 | 2026-12-12 | GitHub Copilot / MAI Code 2 Flash | Plan creado. Fase 0 iniciada, entorno y repositorio inventariados, modelo ejecutado sobre demo. |
| 1 | 2026-12-12 | GitHub Copilot / MAI Code 2 Flash | Fase 0 completada con diseño adaptado. Locales creadas `dev`, `test` y `feature/devsecops-bootstrap`; no se hizo push remoto por falta de permisos. Se creó andamiaje inicial en F1: Makefile fail-closed, policy, CODEOWNERS, template, .env.example y schema. |
| 2 | 2026-12-12 | GitHub Copilot / MAI Code 2 Flash | T-2.1 completado: envoltura CLI sobre VulnMiner. Nuevos comandos: `vulnminer scan`, `vulnminer analyze`, `vulnminer emit-error-report`. |
| 3 | 2026-12-12 | GitHub Copilot / MAI Code 2 Flash | T-2.2 en curso: parches y fixtures para ejemplos. |
| 4 | 2026-12-12 | GitHub Copilot / MAI Code 2 Flash | Implementado CLI, reportes, gate, workflows PR/post-merge/notifier, rulesets JSON y scripts locales. 9 pruebas verdes. Dry-run Telegram validado. Parches E01, E02, E09 y E12 aplicables. |
| 5 | 2026-12-12 | GitHub Copilot / MAI Code 2 Flash | Permiso push confirmado con `WRITE`. Se inicia T-6.1: crear ramas remotas y primer PR `feature/devsecops-bootstrap -> dev`. |
| 6 | 2026-12-13 | GitHub Copilot / MAI Code 2 Flash | PR #1 mergeado en dev y secrets Telegram cargados. PR #2 dev → test mergeado. Detectado fallo real: post-merge de test no tenía pytest antes de las pruebas. Abierto PR #3 feature/fix-postmerge-python → dev. |
| 7 | 2026-12-13 | GitHub Copilot / MAI Code 2 Flash | PR #15 mergeado en main. Main sincronizada, post-merge verde y release/tag estable v1.0.16. Telegram confirmado en el grupo. Permiso de `zurupe` sigue en WRITE; rulesets pendientes de Admin. Variables DEVSECOPS_SIMULATE_* inexistentes. |
| 8 | 2026-12-13 | GitHub Copilot / MAI Code 2 Flash | Admin confirmado. Rulesets activas y verificadas. Push directo E11 a dev rechazado con GH013. E07 evidenciado con PR #15, run 49088471396, post-merge 49088595931 y reporte JSON. Telegram y release confirmados. |
| 9 | 2026-12-13 | MiMo / OpenCode | Revisión crítica del plan ejecutado. Commit `a801477`: política como fuente única (`vulnminer/policy.py`), reporte validado contra schema, `known_findings` con `alcance`, RANK de severidad corregido, golden set con `check_patches.py`, parches regenerados con `git diff` reales y manifiesto E01–E12. |
| 10 | 2026-12-13 | MiMo / OpenCode | Commit `d280844`: artefactos JUnit por job, dependencias del gate instaladas en CI, informe del control final publicado, `post-merge` ejecuta el modelo y publica `postmerge-report-<sha>`, `verify_provenance.py` real, job `lint-ci` obligatorio y acciones fijadas a versión completa. |
| 11 | 2026-12-13 | MiMo / OpenCode | Commit `92e2a7c`: suites por etapa reales (`tests/integration`, `functional`, `api`, `auth`, `security_regression` + paridad), notificador blindado (validación, `--report`, reintento, sin fuga de token) y Makefile con targets separados: **91 pruebas**. |
| 12 | 2026-12-13 | MiMo / OpenCode | README como guía única (`1399533`), 5 diagramas de arquitectura, mapeo OWASP completo (10+10), trazabilidad con checklist de 20 ítems, guion de defensa de 10 min con 8 modificaciones y Q&A, guía de levantamiento, `verify_all.sh` sin `|| true` y plan maestro (`../PLAN_DEVSECOPS.md`) actualizado de `NO INICIADO` a 59 tareas revisadas. |
| 13 | 2026-12-14 | MiMo / OpenCode | `feature/finalize-admin-protection` | PR #16 (feature → dev) y corrección `fcf1a6b` | E07 (PR #15), E10 (PR #16, rojo→verde en el mismo PR: run 49198509620 → 49198958695), E11 (push rechazado en dev/test/main) | recolección de evidencias E07/E10/E11 con `scripts/demo/collect_evidence.sh` | pendiente: E01–E06, E08–E12 con el equipo |

**Verificado:** `make verify` exit 0 (build + golden set + lint + 92 pruebas); `verify_protection.sh` PASS en dev/test/main; Telegram dispatch `49088649060` success y recepción confirmada; release `v1.0.16` (v1.0.19); E07 (PR #15), E10 (PR #16, rojo→verde en el mismo PR), E01 (PR #30), E02 (PR #24), E03 (PR #21), E04 (PR #22), E05 (PR #23), E06 (PR #17), E08 (PR #27), E09 (PR #25), E11 y E12 (PR #26) con evidencias en `docs/EVIDENCIAS/; golden set local PASS para E01, E02, E08, E09, E10 y E12 (exit y categoría esperados).

**Pendiente:** correr E01-E06, E08-E10 y E12 con los integrantes; adjuntar capturas y evidencia de cada escenario; ensayar defensa y clon limpio. **Siguiente paso exacto:** empujar esta rama por `feature/* → dev → test → main` (repara `provenance`) y luego asignar escenario y usuario de GitHub a cada integrante.

**Bloqueos:** ninguno técnico. La evidencia completa y REQ-13 dependen de la participación de Pablo, Alex y Stiven.

### 2.7 Comandos verificados

- `python3 -m vulnminer scan examples/demo-microservices --no-open --format json --output /tmp/vulnminer-demo`: 7 hallazgos potenciales, exit 0.
- `git fetch --all --prune && git status -sb`: limpio en `main` antes de la fase local.
- `make build`: falló como esperado con `NO IMPLEMENTADO: build` y código 1.
- `bash scripts/github/verify_protection.sh Websityn/SOFTWARE_SEGURO`: PASS en dev/test/main; active, bypass vacío, aprobación de code owner y DevSecOps Gate requerido.
- E11: `git push origin HEAD:dev` rechazado por GH013: `Changes must be made through a pull request`; `DevSecOps Gate` requerido.
- `.venv/bin/python -m pytest security-model/tests scripts/ci scripts/notify -q`: 10 passed.
- `bash scripts/ci/lint_ci.sh`: exit 0.
- Post-merge main `49087563633`: success; release `v1.0.16`.
- Telegram dispatch `49088649060`: success; el usuario confirmó recepción.
- Commit local: `8c4872e feat: iniciar pipeline DevSecOps y andamiaje local [T-0.1-T-1.3]`.
- `.venv/bin/python -m pytest security-model/tests scripts/ci -q`: 5 tests verdes.
- `python3 -m vulnminer analyze --base HEAD --head HEAD --scope diff`: exit 0, reporte PASS.
- `SIMULATE_MODEL_ERROR=true python3 -m vulnminer analyze ...`: exit 2, reporte ERROR.
- Commit: `ec3c973 feat: añadir CLI de seguridad y evaluador de gates [T-2.1-T-3.9]`.
- `make verify` (build + golden set + lint + suite completa): exit 0, **91 passed, 1 skipped**.
- `.venv/bin/python scripts/demo/check_patches.py`: PASS E01 (exit 0), E02 (exit 1, `A01:2025`), E08 (exit 2, `ERROR`), E09 (exit 0), E10 (rojo → verde), E12 (exit 1, `A02:2025`).
- `bash scripts/ci/lint_workflows.py`: PASS, 3 workflows revisados (timeout, acciones fijadas, `persist-credentials`, `permissions`, sin `pull_request_target`).
- `shellcheck --severity=warning scripts/ci/*.sh scripts/demo/*.sh scripts/github/*.sh scripts/verify/*.sh`: exit 0 (shellcheck 0.10.0 descargado en `/tmp/opencode`).
- `python3 -m vulnminer analyze --stage main` (alcance completo según política): 50 archivos, 12 hallazgos conocidos, 0 bloqueantes, exit 0.
- `SIMULATE_MODEL_ERROR=true … analyze --stage dev`: exit 2 y reporte `ERROR` válido según schema.
- PASS/FAIL/ERROR validados contra `security-model/schemas/security-report.schema.json` con `jsonschema 4.26.0`.
- Commits de la fase: `a801477` (política/schema/golden set), `d280844` (CI/lint/scripts), `92e2a7c` (suites por etapa/notificador), `1399533` (README).

### 2.8 Bloqueos

- B-01: cerrado; `zurupe` tiene Admin.
- B-02: E01-E06, E08-E10 y E12 requieren ejecución real y coordinación con el equipo; no marcar hechos sin PR/run/evidencia.
- B-03: **cerrado**; cada target ejecuta su propia suite (`tests/integration`, `tests/functional`, `tests/api`, `tests/auth`, `tests/security_regression`) — 91 pruebas en `make verify`.

## 3. Arquitectura objetivo adaptada

- Reutilizar `vulnminer/` como motor SEMMA existente.
- Añadir un CLI compatible con el contrato `analyze/emit-error-report` y reporte nuevo de CI.
- Mantener los notebooks y `lab/` intactos.
- Crear `.github/workflows/`, `policy/`, `scripts/ci/`, `scripts/notify/`, `scripts/demo/`, `scripts/github/`, `security-model/schemas/`, `demo/patches/` y `docs/`.
- No mover ni reescribir los microservicios salvo patches demostrables.

## 4. Fases y checklists

### F0 — `[x]` 6/6
- [x] T-0.1 Entorno verificado.
- [x] T-0.2 Inventario del repositorio.
- [x] T-0.3 Modelo inventariado y muestra ejecutada.
- [x] T-0.4 Adaptación diseñada.
- [x] T-0.5 Preguntas bloqueantes resueltas (Q-01…Q-09).
- [x] T-0.6 Diseño congelado en este plan.

### F1 — `[x]` 4/4
- [x] T-1.1 Ramas base `dev` y `test` publicadas [AUTORIZ.]
- [x] T-1.2 Andamiaje (Makefile, policy, CODEOWNERS, schema, template).
- [x] T-1.3 Plan en el repositorio.
- [x] T-1.4 Permisos Actions en solo lectura [AUTORIZ.]

### F2 — `[x]` 12/12
- [x] T-2.1 CLI `scan` / `analyze` / `emit-error-report`.
- [x] T-2.2 Parches y fixtures de `examples/`.
- [x] T-2.3 Códigos 0/1/2 con conversión de excepciones a `2`.
- [x] T-2.4 Reporte contractual (`ci_report.py`).
- [x] T-2.5 Extracción de diferencias (`git_diff.py`) y alcance `diff`/`full`.
- [x] T-2.6 Categorías OWASP y remediación (`catalog.py`).
- [x] T-2.7 Exclusiones y límites de tamaño del análisis.
- [x] T-2.8 Baseline para el alcance completo.
- [x] T-2.9 Mapa de microservicios (`policy/microservices.yml`).
- [x] T-2.10 Paridad con `examples/expectations.json` en CI.
- [x] T-2.11 Política como fuente única (`policy.py`, fail-closed).
- [x] T-2.12 Reporte validado contra JSON Schema antes de escribir.

### F3 — `[x]` 10/10
- [x] T-3.1 Agregador `DevSecOps Gate` (`evaluate_gate.py`).
- [x] T-3.2 Validador de flujo de ramas.
- [x] T-3.3 Rechazo de PRs desde forks.
- [x] T-3.4 Suite de integración del CLI (0/1/2 en repo temporal).
- [x] T-3.5 Suite funcional de los microservicios (Python/Node reales).
- [x] T-3.6 Suite de superficie de API e inventario.
- [x] T-3.7 Suite de controles de autenticación y barrido del producto.
- [x] T-3.8 Golden set E01–E12 (`check_patches.py`).
- [x] T-3.9 Lint estático de workflows (`lint_workflows.py`) + shellcheck.
- [x] T-3.10 JUnit por job y resumen en `GITHUB_STEP_SUMMARY`.

### F4 — `[x]` 6/6
- [x] T-4.1 Workflow `DevSecOps PR Gate`.
- [x] T-4.2 Workflow `DevSecOps Post-Merge` (modelo + `postmerge-report-<sha>`).
- [x] T-4.3 Workflow `Security Notifier`.
- [x] T-4.4 Procedencia verificada (`verify_provenance.py`).
- [x] T-4.5 Release/tag en `main`.
- [x] T-4.6 Acciones fijadas a versión completa y permisos explícitos.

### F5 — `[x]` 5/5
- [x] T-5.1 Bot, grupo y secrets.
- [x] T-5.2 Notificador blindado (validación, escaping, reintento, `--report`).
- [x] T-5.3 Mensaje distinto PASS / FAIL / ERROR.
- [x] T-5.4 El fallo de Telegram no cambia el gate (E12).
- [x] T-5.5 Prueba real confirmada (run `49088649060`).

### F6 — `[x]` 4/4
- [x] T-6.1 Promociones por PR (`feature → dev → test → main`).
- [x] T-6.2 Rulesets versionadas y aplicadas.
- [x] T-6.3 Verificación de protección (`verify_protection.sh` PASS).
- [x] T-6.4 E11: push directo rechazado en las tres ramas.

### F7 — `[~]` 2/4
- [ ] T-7.1 Ejecutar en GitHub E01-E06, E08-E10 y E12 (con el equipo).
- [x] T-7.2 E07 `test → main` verificado (PR #15, run 49088471396).
- [x] T-7.3 E11 push directo verificado (GH013).
- [~] T-7.4 Evidencias por escenario en `docs/EVIDENCIAS/` (E07/E11 ✔).

### F8 — `[~]` 7/8
- [x] T-8.1 README como guía única del pipeline.
- [x] T-8.2 `docs/ARQUITECTURA.md` con 5 diagramas.
- [x] T-8.3 `docs/OWASP_MAPPING.md` (10+10 con CWE y fixture).
- [x] T-8.4 `docs/TRAZABILIDAD.md` (REQ + checklist de 20 ítems).
- [x] T-8.5 `docs/DEFENSA.md` (guion 10 min, 8 modificaciones, Q&A).
- [x] T-8.6 `docs/GUIA_LEVANTAR_PROYECTO.md` con solución de problemas.
- [x] T-8.7 Política ajustable en vivo (demostración T-8.7).
- [ ] T-8.8 Ensayo individual con clon limpio.

## 5. Cierre

Al cerrar cada sesión se actualizan cabecera, tablero, bitácora, comandos verificados y bloqueos; se verifica el último check hecho y el trabajo queda commiteado o documentado.

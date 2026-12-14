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
| Estado global | `EN CURSO — pipeline y protección activos; E07/E11 verificados; escenarios restantes con el equipo` |
| Fase actual | `F7/F8` |
| Tarea en curso | `Coordinar E01-E06, E08-E10 y E12 con los integrantes` |
| Rama activa del plan | `feature/finalize-admin-protection` |
| Repositorio | `Websityn/SOFTWARE_SEGURO` (antes `Vonchox/SOFTWARE_SEGURO`) |
| Rama por defecto | `main` |
| Protecciones | rulesets `protect-dev`, `protect-test`, `protect-main` activos; bypass vacío; E11 rechazado |
| Telegram | secrets configurados; run `49088649060` exitoso y mensaje confirmado en el grupo |
| Último agente / fecha | GitHub Copilot / MAI Code 2 Flash / 2026-12-13 |
| Entrega | 2026-12-15 |

### 2.2 Tablero

| Fase | Estado | Tareas |
|---|---|---|
| F0 Descubrimiento | `[x]` | entorno, servicios, equipo y modelo inventariados |
| F1 Andamiaje y ramas | `[x]` | ramas base y andamiaje publicados; Actions en solo lectura |
| F2 CLI segura | `[~]` | CLI 0/1/2 y reportes operativos; reforzar schema/paridad del modelo |
| F3 Pruebas CI | `[~]` | gate operativo; tipos de prueba aún comparten suite mínima |
| F4 Workflows | `[x]` | PR Gate, Post-Merge, provenance y release ejecutados |
| F5 Telegram | `[x]` | secrets y mensaje real de prueba confirmados |
| F6 Promoción/protección | `[x]` | promociones completadas; tres rulesets activos; E11 rechazado |
| F7 Escenarios E01–E12 | `[~]` | E07 y E11 verificados; los otros escenarios requieren al equipo |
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

**Verificado:** 10 tests verdes; lint CI exit 0; `verify_protection.sh` PASS en dev/test/main; Telegram dispatch `49088649060` success y recepción confirmada; release `v1.0.16`; E07/E11 con evidencias iniciales.

**Pendiente:** correr E01-E06, E08-E10 y E12 con los integrantes; adjuntar capturas y evidencia de cada escenario; ensayar defensa y clon limpio. **Siguiente paso exacto:** asignar escenario y usuario de GitHub a cada integrante.

**Bloqueos:** ninguno técnico para ramas. La evidencia completa y REQ-13 dependen de la participación de Pablo, Alex y Stiven.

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

### 2.8 Bloqueos

- B-01: cerrado; `zurupe` tiene Admin.
- B-02: E01-E06, E08-E10 y E12 requieren ejecución real y coordinación con el equipo; no marcar hechos sin PR/run/evidencia.
- B-03: los targets unit/integration/functional/API/auth/security-regression ejecutan actualmente una suite mínima común; faltan pruebas específicas y significativas por servicio/tipo.

## 3. Arquitectura objetivo adaptada

- Reutilizar `vulnminer/` como motor SEMMA existente.
- Añadir un CLI compatible con el contrato `analyze/emit-error-report` y reporte nuevo de CI.
- Mantener los notebooks y `lab/` intactos.
- Crear `.github/workflows/`, `policy/`, `scripts/ci/`, `scripts/notify/`, `scripts/demo/`, `scripts/github/`, `security-model/schemas/`, `demo/patches/` y `docs/`.
- No mover ni reescribir los microservicios salvo patches demostrables.

## 4. Fases y checklists

### F0 — `[~]`
- [x] T-0.1 Entorno verificado.
- [x] T-0.2 Inventario del repositorio.
- [x] T-0.3 Modelo inventoried and sample executed.
- [~] T-0.4 Adaptación diseñada.
- [!] T-0.5 Preguntas bloqueantes.
- [ ] T-0.6 Congelar diseño.

### F1 — `[ ]`
- [ ] T-1.1 Ramas base [AUTORIZ.]
- [ ] T-1.2 Andamiaje.
- [ ] T-1.3 Plan en el repositorio.
- [ ] T-1.4 Permisos Actions [AUTORIZ.]

### F2 — `[ ]` 0/12
### F3 — `[ ]` 0/10
### F4 — `[ ]` 0/6
### F5 — `[ ]` 0/5
### F6 — `[ ]` 0/4
### F7 — `[ ]` 0/4
### F8 — `[ ]` 0/8

## 5. Cierre

Al cerrar cada sesión se actualizan cabecera, tablero, bitácora, comandos verificados y bloqueos; se verifica el último check hecho y el trabajo queda commiteado o documentado.

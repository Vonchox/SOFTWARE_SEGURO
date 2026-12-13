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
| Estado global | `EN CURSO — promoción completa hasta main; protección Admin pendiente` |
| Fase actual | `F7/F8` |
| Tarea en curso | `Esperar Admin; preparar E01-E12 y evidencias` |
| Rama activa del plan | `main` |
| Repositorio | `Vonchox/SOFTWARE_SEGURO` |
| Rama por defecto | `main` |
| Protecciones | no activadas; usuario `zurupe` tiene permiso WRITE, no ADMIN |
| Telegram | operativo; mensaje de prueba confirmado en el grupo |
| Último agente / fecha | GitHub Copilot / MAI Code 2 Flash / 2026-12-12 |
| Entrega | 2026-12-15 |

### 2.2 Tablero

| Fase | Estado | Tareas |
|---|---|---|
| F0 Descubrimiento | `[x]` | 6/6 |
| F1 Andamiaje y ramas | `[~]` | trabajo local completo; push/rulesets bloqueados |
| F2 CLI segura | `[~]` | CLI 0/1/2 y reportes implementados; fixtures validados |
| F3 Pruebas CI | `[~]` | gate/Makefile implementados; Docker y targets remotos pendientes |
| F4 Workflows | `[~]` | PR, post-merge y notifier creados; actionlint pendiente |
| F5 Telegram | `[~]` | script, template y workflow preparados; secrets pendientes |
| F6 Promoción/protección | `[ ]` | 0/4 |
| F7 Escenarios E01–E12 | `[ ]` | 0/4 |
| F8 Documentación/defensa | `[ ]` | 0/8 |

### 2.3 Hallazgos

- Herramientas: git 2.56.1; gh 2.106.1 autenticado como `zurupe`; Python 3.14.10; Docker 29.10.1; Compose 5.8.1; jq 1.8.2; Make 4.4.1; `actionlint` y `shellcheck` no disponibles.
- Entorno: Linux.
- Repositorio: público `Vonchox/SOFTWARE_SEGURO`, rama `main`, sin PRs ni ramas remotas adicionales.
- Permisos: `zurupe` tiene permiso `WRITE`; se confirmó push al repositorio público. Admin/rulesets aún por verificar.
- Bloqueo previo B-01: cerrado para push básico. Ramas remotas y PR aún pueden requerir permisos adicionales para rulesets.
- Microservicios: `api-gateway` (TypeScript/Node), `user-service` (JavaScript/Node), `product-service` (Java/Spring), `order-service` (Python/Flask). Hay dos conjuntos de ejemplos: `demo-microservices` y `review-microservices`.
- Levantamiento: existe `examples/demo-microservices/docker-compose.yml` y `examples/review-microservices/compose.yaml`; varios servicios son demostraciones estáticas sin pruebas conocidas.
- Modelo: VulnMiner ya implementado en Python, sin dependencias, `vulnminer/model.json`; usa TF-IDF + logistic/multinomial Naive Bayes para clasificación multietiqueta. Entrada: texto/candidato del archivo; salida: etiquetas OWASP y puntuación de confianza. Artefacto detectado: `vulnminer/model.json`, 188 KiB, sin hashes Git LFS necesarios.
- Predicción real sobre la demo: 12 archivos analizados y 7 hallazgos potenciales. Ejemplos: A02/API8, A10, API4, A05, A04/API10, A01/API1 y A07/API2.
- Taxonomía: ya contiene OWASP Top 10:2025 y OWASP API Top 10:2023, pero el formato actual no coincide con el reporte contractual previsto.
- Modelo de ejecución actual: `python -m vulnminer scan ...`; no ofrece códigos 0/1/2 ni análisis por diff.
- CI/workflows/rulesets existentes: ninguno encontrado.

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

- `[ ]` Q-01: Trabajo local decidido por el usuario. El repositorio público es `Vonchox/SOFTWARE_SEGURO`, pero `zurupe` no tiene push/admin. Respuesta: continuar solo localmente hasta que se conceda acceso. `Vonchox` puede ser owner y autorizador remoto.
- `[x]` Q-02: Equipo de 3 — Pablo Zurita (`zurupe`), Alex Cuzco (`AlexDCY2004`) y Stiven Díaz (`Vonchox`). Owner/admin propietario provisional: `Vonchox`.
- `[x]` Q-03: reutilizar VulnMiner como motor SEMMA y envolverlo sin reentrenarlo.
- `[ ]` Q-05: Telegram todavía no creado/configurado.
- `[x]` Q-07: aceptar bloqueo MEDIUM+ con confianza ≥0.60; CRITICAL siempre bloquea.
- `[x]` Q-09: acciones remotas autorizadas, pero el usuario decidió trabajar solo localmente. Los secrets serán cargados por el usuario mediante `gh secret set`.

- En la ejecución actual no se hizo `git push`, creación de reglasets, variables, secretos ni apertura de PRs.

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

**Verificado:** 9 tests verdes; `git apply --check` pasó para E01-limpio, E02-vulnerable, E09-test-fallido y E12-telegram; dry-run Telegram mostró los campos principales.

**Pendiente:** acceso push/admin; creación remota de ramas/rulesets/secrets; validación real con PR. **Siguiente paso exacto:** implementar documentación, trazabilidad y verificar el flujo local completo.

**Bloqueos:** cuenta `zurupe` sin push/admin en `Vonchox/SOFTWARE_SEGURO`; Telegram aún no creado.

### 2.7 Comandos verificados

- `python3 -m vulnminer scan examples/demo-microservices --no-open --format json --output /tmp/vulnminer-demo`: 7 hallazgos potenciales, exit 0.
- `git fetch --all --prune && git status -sb`: limpio en `main` antes de la fase local.
- `make build`: falló como esperado con `NO IMPLEMENTADO: build` y código 1.
- Commit local: `8c4872e feat: iniciar pipeline DevSecOps y andamiaje local [T-0.1-T-1.3]`.
- `.venv/bin/python -m pytest security-model/tests scripts/ci -q`: 5 tests verdes.
- `python3 -m vulnminer analyze --base HEAD --head HEAD --scope diff`: exit 0, reporte PASS.
- `SIMULATE_MODEL_ERROR=true python3 -m vulnminer analyze ...`: exit 2, reporte ERROR.
- Commit: `ec3c973 feat: añadir CLI de seguridad y evaluador de gates [T-2.1-T-3.9]`.

### 2.8 Bloqueos

- B-01: cuenta `zurupe` sin push/admin en el repositorio público. Impacto: no puede crear dev/test, workflows remotos, rulesets, secrets ni PRs.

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

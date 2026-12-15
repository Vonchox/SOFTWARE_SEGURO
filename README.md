# VulnMiner — Pipeline DevSecOps

VulnMiner analiza repositorios locales de microservicios en **Java, Python, JavaScript y TypeScript**, aplica un clasificador supervisado multietiqueta y entrega hallazgos clasificados con **OWASP Top 10:2025** y **OWASP API Security Top 10:2023**.

Sobre esa CLI se construye el pipeline DevSecOps de este repositorio: cada Pull Request ejecuta el modelo, las pruebas de su etapa y un agregador único llamado **`DevSecOps Gate`**, cuyo resultado decide si el merge puede ocurrir. Si el análisis falla, el merge se bloquea de forma preventiva (*fail-closed*).

- Repositorio: [`Websityn/SOFTWARE_SEGURO`](https://github.com/Websityn/SOFTWARE_SEGURO)
- Entrega del proyecto: **15/12/2026** · Release estable verificado: `v1.0.16`
- Estado de los escenarios E01–E12: [`docs/EVIDENCIAS/README.md`](docs/EVIDENCIAS/README.md)

---

## 1. Instalación y configuración

Requisitos: Git, Python **3.10+** (3.11 en CI), `make`, `gh` (GitHub CLI) autenticado y, opcional, Docker Compose.

```bash
git clone https://github.com/Websityn/SOFTWARE_SEGURO.git
cd SOFTWARE_SEGURO
python3 -m venv .venv
.venv/bin/pip install -e .            # instala PyYAML y jsonschema
.venv/bin/pip install pytest          # solo para desarrollo
make build                            # compila y valida los compose
make verify                           # compila + golden set + lint + 91 pruebas
```

Si no existe `.venv`, los objetivos de `Makefile` usan el `python3` del sistema (así funciona en CI).

### 1.1 Configurar Telegram (opcional, para alertas)

1. Habla con [@BotFather](https://t.me/BotFather) y crea un bot; copia el token.
2. Escribe un mensaje al bot y obtén el `chat_id` con `https://api.telegram.org/bot<TOKEN>/getUpdates`.
3. Carga los secretos **del repositorio** (nunca del fork ni del código):

```bash
gh secret set TELEGRAM_BOT_TOKEN
gh secret set TELEGRAM_CHAT_ID
```

4. Dispara una prueba y comprueba el mensaje:

```bash
gh workflow run "Security Notifier"
gh run watch
```

Mensaje real enviado (run `49088649060`):

```text
🚨 ALERTA DE SEGURIDAD: MERGE BLOQUEADO

Repositorio: Websityn/SOFTWARE_SEGURO
Desarrollador: zurupe
Pull Request: #15
Commit: 3f35e14
Integración: test → main
Microservicios: shared
Vulnerabilidades detectadas: 0
Estado: Integridad comprobada
```

### 1.2 Variables de simulación (solo para los escenarios)

Son **variables** (`gh variable set`), no secretos, y se borran al terminar:

| Variable | Efecto | Escenario |
|---|---|---|
| `DEVSECOPS_SIMULATE_MODEL_ERROR=true` | el modelo sale con `exit 2` ⇒ gate rojo | E08 |
| `DEVSECOPS_SIMULATE_TELEGRAM_FAILURE=true` | el notificador no envía; el bloqueo no cambia | E12 |

---

## 2. Uso de la CLI

### 2.1 Análisis de un proyecto (modo laboratorio)

```bash
python3 -m vulnminer scan . --standards owasp2025,api2023 --format json,html --output ./reportes --no-open
```

En Windows, empaqueta con `py -m lab.package` y ejecuta `dist/vulnminer.pyz`. Los lockfiles (`package-lock.json`, `yarn.lock`, `poetry.lock`…) no se analizan: son listas generadas de terceros y producían falsos positivos; se auditan con `npm audit` o `pip-audit`.

### 2.2 Análisis para CI (modo gate)

```bash
python3 -m vulnminer analyze \
  --repo . --base "$BASE_SHA" --head "$HEAD_SHA" \
  --stage dev \
  --policy policy/security-policy.yml \
  --services policy/microservices.yml \
  --output reports/security-report.json
```

| Código | Significado | Efecto en el merge |
|---|---|---|
| **0** | `PASS`: sin hallazgos bloqueantes | se permite |
| **1** | `FAIL`: hay hallazgos bloqueantes | **bloqueado** |
| **2** | `ERROR`: fallo de ejecución (política ilegible, modelo corrupto, timeout) | **bloqueado preventivamente** |

Cualquier excepción no capturada se convierte en `2` (en Python una excepción sin capturar sale con código `1` y el pipeline la confundiría con «vulnerabilidades»). El reporte se valida contra [`security-model/schemas/security-report.schema.json`](security-model/schemas/security-report.schema.json) **antes** de escribirse: un JSON a medias no puede llegar a los artefactos.

```bash
# Simular el bloqueo preventivo en local
SIMULATE_MODEL_ERROR=true python3 -m vulnminer analyze --repo . --base HEAD --head HEAD --stage dev
echo $?   # 2
```

### 2.3 Política: la fuente única de verdad

[`policy/security-policy.yml`](policy/security-policy.yml) gobierna el gate; el código no lleva umbrales:

```yaml
block_min_severity: MEDIUM      # severidad mínima que bloquea
min_confidence: 0.60             # por debajo se informa pero no bloquea
always_block_severities: [CRITICAL]
fail_closed: true                # R5: no se puede apagar desde la política
scope_by_stage: {dev: diff, test: diff, main: full}
known_findings: [...]            # corpus de demostración y falsos positivos conocidos
```

`known_findings` distingue `applies_to`:

- `[full]` → el corpus de demostración **se analiza y se reporta** en el control final de `main`, pero no bloquea (es un fixture). En modo `diff` **sí bloquea**: así E02 demuestra el bloqueo.
- `[diff, full]` → falsos positivos conocidos sobre el propio escáner; sin ellos, cualquier PR que tocara `vulnminer/report.py` quedaría bloqueado sin solución posible.

Cambiar un umbral en la defensa cambia el comportamiento del gate: esa es la demostración del T-8.7.

---

## 3. Pipeline y controles por etapa

| Workflow | Disparador | Qué hace |
|---|---|---|
| `DevSecOps PR Gate` | `pull_request` → `dev`, `test`, `main` | valida el flujo de ramas, compila, lint, ejecuta el modelo, las pruebas de la etapa, el control final (`main`) y la procedencia; agrega todo en **`DevSecOps Gate`** |
| `DevSecOps Post-Merge` | `push` a `dev`, `test`, `main` | vuelve a ejecutar modelo + pruebas, publica `postmerge-report-<sha>` y, en `main`, crea tag y release |
| `Security Notifier` | `workflow_run` del gate (solo fallos) y `workflow_dispatch` | descarga el reporte desde el artefacto y envía la alerta a Telegram |

### 3.1 Matriz de controles

| Job | `dev` | `test` | `main` |
|---|:--:|:--:|:--:|
| `branch-policy` | ✔ | ✔ | ✔ |
| `build` | ✔ | ✔ | ✔ |
| `lint-ci` | ✔ | ✔ | ✔ |
| `security-model` (alcance según política: `diff`, `diff`, `full`) | ✔ | ✔ | ✔ |
| `unit-tests`, `integration-tests` | ✔ | ✔ | ✔ |
| `functional-tests`, `api-tests`, `auth-tests`, `security-regression` | — | ✔ | ✔ |
| `final-security` (alcance completo) | — | — | ✔ |
| `provenance` | — | — | ✔ |
| `reports` + **`DevSecOps Gate`** | ✔ | ✔ | ✔ |

El job agregador se llama literalmente **`DevSecOps Gate`**: es el nombre que exigen los rulesets como *required status check*.

### 3.2 Flujo obligatorio de ramas

```text
feature/* ──▶ dev ──▶ test ──▶ main
   │           │        │        │
   └─ E03/E04 ─┘        │        │  E05 (dev → main bloqueado)
                        │        │  E07 (test → main, controles MAIN + release)
                        └────────┘
```

`scripts/ci/validate_branches.sh` rechaza cualquier otra combinación y rechaza los PRs provenientes de *forks*.

---

## 4. Protección de ramas (rulesets)

Los rulesets viven versionados en [`.github/rulesets/`](.github/rulesets/) y se aplican con:

```bash
bash scripts/github/apply_rulesets.sh Websityn/SOFTWARE_SEGURO   # aplica/actualiza
bash scripts/github/verify_protection.sh Websityn/SOFTWARE_SEGURO # verifica: PASS dev/test/main
```

Cada ruleset (`protect-dev`, `protect-test`, `protect-main`) exige:

- `pull_request`: **1 aprobación** + revisión del *code owner* (`@Vonchox`, ver [`.github/CODEOWNERS`](.github/CODEOWNERS)) + *dismiss stale reviews*.
- `required_status_checks`: **`DevSecOps Gate`** con `strict_required_status_checks_policy: true`.
- `bypass_actors: []` (nadie puede saltarse las reglas) y bloqueo de borrado y *fast-forward* inválido.

Complementos:

- Las ramas por defecto de GitHub Actions están en **solo lectura** (`default_workflow_permissions: read`) y el `GITHUB_TOKEN` **no puede aprobar PRs**.
- Todo fichero bajo `.github/`, `security-model/`, `policy/`, `scripts/` o `Makefile` exige revisión del code owner.

---

## 5. Escenarios E01–E12

El registro único está en [`demo/patches/manifest.json`](demo/patches/manifest.json): qué parche aplica cada escenario, hacia qué rama va y qué resultado se espera.

```bash
# Verificación local (golden set): aplica los parches y comprueba exit y categoría
make scan-fixtures

# Ejecución contra GitHub (requiere árbol limpio y gh autenticado)
make demo-scenario ID=E02 FLAGS=--watch     # PR con vulnerabilidad → gate rojo
make demo-scenario ID=E10 FLAGS=--watch     # rojo → verde con el commit de corrección
make demo-scenario ID=E03 FLAGS=--close     # feature/* → test bloqueado
make demo-scenario ID=E11                   # push directo rechazado en dev/test/main
make collect-evidence ID=E02 PR=16          # descarga PR, checks, runs y artefactos
```

| ID | Escenario | Resultado esperado |
|---|---|---|
| E01 | cambio inocuo | gate verde, merge habilitado |
| E02 | vulnerabilidad de acceso a objeto | `exit 1` (A01:2025/API1:2023), gate rojo, Telegram, merge bloqueado |
| E03 | `feature/* → test` | bloqueado por `branch-policy` |
| E04 | `feature/* → main` | bloqueado por `branch-policy` |
| E05 | `dev → main` | bloqueado por `branch-policy` |
| E06 | `dev → test` | controles TEST verdes (merge: requiere aprobación) |
| E07 | `test → main` | controles MAIN verdes, `postmerge-report`, tag y release |
| E08 | error del modelo | `exit 2`, reporte `ERROR`, bloqueo preventivo |
| E09 | prueba unitaria fallida | `unit-tests` rojo ⇒ gate rojo con JUnit como artefacto |
| E10 | commit de corrección | rojo → verde en el mismo PR |
| E11 | push directo | rechazado en `dev`, `test` y `main` (GH013) |
| E12 | Telegram caído | gate rojo sin notificación; el bloqueo no cambia |

---

## 6. Estructura del repositorio

```text
SOFTWARE_SEGURO/
├── vulnminer/            CLI, modelo, política y reporte del gate
│   ├── cli.py            analyze / scan / emit-error-report (exit 0/1/2)
│   ├── ci.py             motor de análisis (diff/full, umbrales, baseline)
│   ├── policy.py         carga y valida policy/*.yml (fail-closed)
│   ├── ci_report.py      adaptador al reporte contractual + JSON Schema
│   ├── git_diff.py       extracción de archivos y rangos cambiados
│   └── model.json        modelo serializado + MODEL.sha256 (integridad)
├── policy/
│   ├── security-policy.yml   umbrales, alcance por etapa, exclusiones, baseline
│   └── microservices.yml     prefijo de ruta → microservicio
├── security-model/
│   ├── schemas/security-report.schema.json   contrato del reporte
│   └── tests/            pruebas unitarias del gate, paridad y OWASP
├── tests/                integración · funcionales · API · auth · regresión
├── scripts/
│   ├── ci/               validate_branches, evaluate_gate, verify_provenance, lint
│   ├── notify/           notificador de Telegram
│   ├── demo/             run_scenario, collect_evidence, check_patches (golden set)
│   ├── github/           apply_rulesets, verify_protection
│   └── verify/           verify_all (verificación total)
├── .github/workflows/    pr-gate · post-merge · notify-security
├── .github/rulesets/     dev · test · main
├── examples/             corpus de demostración (2 microservicios, 6 servicios)
├── demo/patches/         parches E01–E12 + manifest.json
├── docs/                 arquitectura, OWASP, trazabilidad, defensa, evidencias
├── lab/ · notebooks/     fases SEMMA del laboratorio original
└── Makefile              build · scan-fixtures · test-* · verify · demo-scenario
```

---

## 7. Verificación total

```bash
make verify          # build + golden set + lint + todas las pruebas
bash scripts/verify/verify_all.sh    # verificación completa, incluye lo remoto
```

`verify_all.sh` no contiene `|| true`: si algo falla, sale con código distinto de cero. Comprueba árbol limpio, coincidencia con `origin/main`, rulesets activos, permisos de Actions, secretos, workflows en la rama por defecto, reporte `PASS`/`FAIL`/`ERROR` válidos, orígenes de los PR y presencia de las evidencias.

---

## 8. Límites del modelo

- Es un clasificador **estático**: no ejecuta el código ni garantiza la ausencia de vulnerabilidades.
- La confianza es el puntaje del clasificador **sin calibrar**; la severidad estima el impacto por tipo de hallazgo.
- Las etiquetas CWE y las categorías «no evaluadas» son hipótesis para revisión humana.
- Existen falsos positivos conocidos (documentados en `policy/security-policy.yml` → `known_findings`) y un falso negativo documentado en [`docs/informe.md`](docs/informe.md) (método `load_unpaged`, ajeno al conjunto de localizadores).
- El corpus de `examples/` es **intencionalmente vulnerable**: no es código productivo.

---

## 9. Documentación

| Documento | Contenido |
|---|---|
| [`docs/ARQUITECTURA.md`](docs/ARQUITECTURA.md) | diagramas: pipeline, ramas, modelo SEMMA, privilegios y notificación |
| [`docs/OWASP_MAPPING.md`](docs/OWASP_MAPPING.md) | mapeo completo Top 10:2025 y API Top 10:2023 con justificación |
| [`docs/TRAZABILIDAD.md`](docs/TRAZABILIDAD.md) | requisitos → implementación → evidencia + checklist de la rúbrica |
| [`docs/DEFENSA.md`](docs/DEFENSA.md) | guion de 10 minutos, tabla de modificaciones y preguntas |
| [`docs/ESCENARIOS.md`](docs/ESCENARIOS.md) | ejecución y asignación de E01–E12 |
| [`docs/GUIA_LEVANTAR_PROYECTO.md`](docs/GUIA_LEVANTAR_PROYECTO.md) | levantamiento desde un clon limpio, con `curl` y solución de problemas |
| [`docs/EVIDENCIAS/`](docs/EVIDENCIAS/README.md) | evidencias por escenario |
| [`PLAN_DEVSECOPS.md`](PLAN_DEVSECOPS.md) | plan vivo, tableros y hallazgos |

## 10. Créditos

- Laboratorio 1 — Desarrollo de Software Seguro (ESPE): dataset, fases SEMMA, notebooks y modelo en [`lab/`](lab/), [`notebooks/`](notebooks/) y [`data/`](data/).
- Taxonomías: [OWASP Top 10:2025](https://owasp.org/Top10/2025/), [OWASP API Security Top 10:2023](https://owasp.org/API-Security/editions/2023/en/0x11-t10/).
- Integrantes: Pablo Zurita (`zurupe`), Stiven Díaz, AlexDCY.

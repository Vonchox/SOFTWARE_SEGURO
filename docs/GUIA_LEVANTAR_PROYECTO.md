# Guía de levantamiento del proyecto

Levantamiento desde un clon limpio, sin acceso al entorno original. Requisitos:
Git, Python **3.10+**, `make` y `gh` (GitHub CLI) autenticado. Docker Compose es
opcional (solo para levantar los microservicios de ejemplo).

## 1. Clonar e instalar

```bash
git clone https://github.com/Websityn/SOFTWARE_SEGURO.git
cd SOFTWARE_SEGURO
python3 -m venv .venv
.venv/bin/pip install -e .          # PyYAML + jsonschema (dependencias reales)
.venv/bin/pip install pytest         # solo para desarrollo
```

Sin `make` (por ejemplo, Windows):

```bash
python3 -m pip install -e . pytest
python3 -m vulnminer analyze \
  --repo . --base HEAD --head HEAD --stage dev \
  --policy policy/security-policy.yml --services policy/microservices.yml \
  --output reports/security-report.json
echo $?                              # 0 PASS · 1 FAIL · 2 ERROR
```

## 2. Verificar

```bash
make verify          # build + golden set + lint + 91 pruebas
```

`make verify` **no** contiene `|| true`: cualquier fallo sale con código
distinto de cero. Salidas esperadas al final:

```text
PASS E02: exit=1 reporte=FAIL hallazgos=1 categoría=A01:2025
PASS lint-ci
91 passed, 1 skipped
```

Por partes:

```bash
make build              # compila los módulos y valida los compose
make scan-fixtures      # golden set E01–E12 + pruebas del modelo
make lint-ci            # sintaxis bash, py_compile, contratos de workflows
make test-integration   # CLI 0/1/2 y combinaciones de ramas
```

## 3. Comprobaciones remotas (opcional)

```bash
gh auth status
bash scripts/github/verify_protection.sh Websityn/SOFTWARE_SEGURO   # PASS dev/test/main
make demo-scenario ID=E01 FLAGS=--watch
```

## 4. Telegram (opcional)

```bash
gh secret set TELEGRAM_BOT_TOKEN     # valor desde BotFather
gh secret set TELEGRAM_CHAT_ID       # id del grupo
gh workflow run "Security Notifier"
gh run watch
```

Los secretos viven **solo** en el repositorio (`gh secret`), nunca en el
código, en el fork ni en los logs.

## 5. Solución de problemas

| Síntoma | Causa | Solución |
|---|---|---|
| `PyYAML no está instalado` / `jsonschema no está instalado` | dependencias ausentes | `.venv/bin/pip install -e .` (en CI: `pip install pyyaml jsonschema`) |
| `exit 2` con reporte `ERROR` y `PolicyError` | política ausente o ilegible | comprobar `--policy policy/security-policy.yml` |
| `make: python3: No such file` sin venv | no hay `.venv` | instalar Python 3.10+ o crear el venv |
| El gate analiza demasiado / de menos | alcance mal forzado | no pasar `--scope`: lo decide `scope_by_stage` en la política |
| `DevSecOps Gate` pendiente para siempre | faltan jobs en `needs` de `reports` | `bash scripts/ci/lint_ci.sh` y revisar `scripts/ci/evaluate_gate.py` |
| `provenance` en rojo «el artefacto no contiene security-report.json» | no existe post-merge del SHA de `test` | mergear en `test` con el workflow nuevo; el artefacto se publica en cada push |
| `shellcheck`/`actionlint` ausentes | no instalados localmente | el runner de CI sí los trae; localmente `lint_workflows.py` cubre los contratos |
| PR rechazado «Required status check … is expected» | ruleset exige `DevSecOps Gate` | esperar al job agregador (o revisar si `reports` corrió) |

## 6. Limpieza

```bash
docker compose -f examples/demo-microservices/docker-compose.yml down -v
docker compose -f examples/review-microservices/compose.yaml down -v
gh variable delete DEVSECOPS_SIMULATE_MODEL_ERROR 2>/dev/null || true
gh variable delete DEVSECOPS_SIMULATE_TELEGRAM_FAILURE 2>/dev/null || true
```

## 7. Estructura mínima para entender el repo

```text
vulnminer/        CLI y motor del gate (0/1/2, diff/full, política)
policy/           security-policy.yml (umbrales) + microservices.yml (mapa)
security-model/   schema del reporte + pruebas del gate
tests/            integración · funcionales · API · auth · regresión
scripts/          ci · notify · demo · github · verify
.github/          workflows + rulesets
examples/         corpus vulnerable de demostración
docs/             arquitectura, OWASP, trazabilidad, defensa, evidencias
```

Empezar por [`README.md`](../README.md) → [`docs/ARQUITECTURA.md`](ARQUITECTURA.md)
→ [`docs/ESCENARIOS.md`](ESCENARIOS.md).

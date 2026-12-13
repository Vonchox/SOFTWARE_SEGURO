# Guía de levantamiento

## Requisitos

- Git, Python 3.11+, Docker Compose y GitHub CLI.

## Instalación local

```bash
git clone https://github.com/Vonchox/SOFTWARE_SEGURO.git
cd SOFTWARE_SEGURO
python3 -m venv .venv
.venv/bin/pip install pytest jsonschema
make build
.venv/bin/python -m pytest security-model/tests scripts/ci scripts/notify -q
```

## Modelo

```bash
python3 -m vulnminer analyze --repo . --base HEAD --head HEAD --stage dev --scope diff --output reports/security-report.json
python3 -m vulnminer analyze --repo . --base HEAD --head HEAD --stage dev --scope full --output reports/security-report-full.json
```

Códigos: `0` PASS, `1` hallazgos bloqueantes, `2` error.

## Telegram

Crear bot en BotFather, obtener `chat_id`, cargar secrets:

```bash
gh secret set TELEGRAM_BOT_TOKEN
gh secret set TELEGRAM_CHAT_ID
```

## Limpieza

```bash
docker compose -f examples/demo-microservices/docker-compose.yml down -v
docker compose -f examples/review-microservices/compose.yaml down -v
```

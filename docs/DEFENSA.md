# Guía de defensa individual

## Demostración sugerida

1. Mostrar el bloqueo de un hallazgo y el reporte JSON.
2. Corrección mediante nuevo commit y reejecución del PR.
3. Mostrar rechazo de `feature -> main`.
4. Mostrar rechazo de push directo.
5. Provocar error del modelo y explicar el fail-closed.
6. Simular Telegram caído y mostrar que el gate sigue bloqueado.

## Preguntas conceptuales

- **DevSecOps** integra controles de seguridad desde el diseño hasta operaciones.
- **Shift Left** mueve validaciones antes y durante el desarrollo.
- **Fail-closed** bloquea ante errores o resultados desconocidos.
- El notifier usa `workflow_run` para separar secretos del código de PR.
- `strict=false` evita bloqueos sin salida en promociones con merge commits.
- El modelo reduce riesgo, pero no garantiza ausencia de vulnerabilidades.

## Modificaciones posibles

- Umbral: `policy/security-policy.yml`.
- Reglas OWASP: `vulnminer/catalog.py` y `docs/OWASP_MAPPING.md`.
- Mensaje Telegram: `scripts/notify/telegram_notify.py`.
- Flujo de ramas: `scripts/ci/validate_branches.sh`.
- Gate: `scripts/ci/evaluate_gate.py`.

# Evidencias E01–E12

Estado actual: reglas activas. E07 (PR #15) y E11 (push directo rechazado) verificados; los demás escenarios esperan ejecución coordinada del equipo.

| ID | Responsable | PR | Run | Resultado esperado | Estado |
|---|---|---|---|---|---|
| E01 | pendiente | — | — | Cambio inocuo: gate verde y merge habilitado | `[ ]` |
| E02 | pendiente | — | — | Vulnerabilidad: exit 1, gate rojo, Telegram y merge bloqueado | `[ ]` |
| E03 | pendiente | — | — | `feature/* -> test` bloqueado por branch-policy | `[ ]` |
| E04 | pendiente | — | — | `feature/* -> main` bloqueado por branch-policy | `[ ]` |
| E05 | pendiente | — | — | `dev -> main` bloqueado por branch-policy | `[ ]` |
| E06 | pendiente | — | — | `dev -> test`: controles TEST verdes | `[ ]` |
| E07 | `zurupe` | #15 | `49088471396`, `49088595931` | `test -> main`: controles MAIN verdes y release/tag `v1.0.16` | `[x]` |
| E08 | pendiente | — | — | Simular error: exit 2 y bloqueo preventivo | `[ ]` |
| E09 | pendiente | — | — | Prueba fallida bloquea el merge con JUnit | `[ ]` |
| E10 | pendiente | — | — | Nuevo commit corrige PR: rojo → verde | `[ ]` |
| E11 | `zurupe` | — | — | Push directo rechazado en dev/test/main | `[~]` (dev verificado; test/main pendientes) |
| E12 | pendiente | — | — | Telegram caído no altera el bloqueo | `[ ]` |

Cada carpeta `docs/EVIDENCIAS/E01/`…`E12/` debe contener `pr.json`, `checks.txt`, `runs.json`, `security-report*.json` y capturas relevantes.

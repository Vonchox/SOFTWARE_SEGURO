# Evidencias E01–E12

Estado actual: E07 (PR #15), E10 (PR #16, rojo → verde en el mismo PR) y E11
(dev/test/main) verificados. Los demás escenarios esperan ejecución coordinada
del equipo (cada uno requiere un PR desde la cuenta del integrante responsable,
por REQ-13).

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
| E10 | `zurupe` | #16 | `49198509620` (rojo), `49198958695` (verde) | Nuevo commit corrige PR: rojo → verde | `[x]` |
| E11 | `zurupe` | — | — | Push directo rechazado en dev/test/main | `[x]` |
| E12 | pendiente | — | — | Telegram caído no altera el bloqueo | `[ ]` |

Notas:

- **E10**: el primer run (`49198509620`) quedó rojo porque el modelo clasificó
  los fixtures de `tests/` como producto; el commit de corrección añadió
  `tests/**` a `exclude_paths` (los tests contienen a propósito los
  anti-patrones que verifican) y el mismo PR pasó a verde.
- **E11**: push directo a `dev` rechazado; `test` y `main` también rechazados
  (guardados en `E11/direct_push_test_main.txt`).

Cada carpeta `docs/EVIDENCIAS/E01/`…`E12/` debe contener `pr.json`,
`checks.txt`, `runs.json`, `security-report*.json` y capturas relevantes.
El registro local del golden set (parches y resultados) está en
`demo/patches/manifest.json` y `make scan-fixtures`.

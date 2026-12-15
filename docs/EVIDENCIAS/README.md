# Evidencias E01–E12

Los 12 escenarios están verificados. E06 pasó tras integrar el PR #35.

| ID | Responsable | PR | Run | Resultado esperado | Estado |
|---|---|---|---|---|---|
| E01 | zurupe / Vonchox | #30 | 49457399615 | Cambio inocuo aprobado y fusionado | [x] |
| E02 | `zurupe` | #24 | runs del PR #24 | Vulnerabilidad: exit 1, gate rojo, Telegram y merge bloqueado | `[x]` |
| E03 | `Vonchox` | #34 | runs del PR #34 | `feature/* -> test` bloqueado por branch-policy | `[x]` |
| E04 | `Vonchox` | #33 | runs del PR #33 | `feature/* -> main` bloqueado por branch-policy | `[x]` |
| E05 | `Vonchox` | #32 | runs del PR #32 | `dev -> main` bloqueado por branch-policy | `[x]` |
| E06 | zurupe / Vonchox | #31 | [49466371014](E06/PR31-aprobado/README.md) | dev → test fusionado y verificado | [x] |
| E07 | `zurupe` | #15 | `49088471396`, `49088595931` | `test -> main`: controles MAIN verdes y release/tag `v1.0.16` | `[x]` |
| E08 | `zurupe` | #27 | runs del PR #27 | Simular error: exit 2 y bloqueo preventivo | `[x]` |
| E09 | `zurupe` | #25 | runs del PR #25 | Prueba fallida bloquea el merge con JUnit | `[x]` |
| E10 | `zurupe` | #16 | `49198509620` (rojo), `49198958695` (verde) | Nuevo commit corrige PR: rojo → verde | `[x]` |
| E11 | Vonchox | — | [Registro](E11/repeticion-vonchox.txt) | GH013 en las tres ramas | [x] |
| E12 | `zurupe` | #26 | runs del PR #26 | Telegram caído no altera el bloqueo | `[x]` |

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

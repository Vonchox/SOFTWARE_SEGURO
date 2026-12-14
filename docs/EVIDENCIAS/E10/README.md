# E10 — feat(gate): política como fuente única, reporte con schema, suites por etapa y docs de defensa

- Repositorio: Websityn/SOFTWARE_SEGURO
- PR: https://github.com/Websityn/SOFTWARE_SEGURO/pull/16 (OPEN, feature/finalize-admin-protection → dev)
- Reporte del modelo: PASS (exit 0, alcance diff, 0 hallazgos, 0 bloqueantes)
- Recolección: `scripts/demo/collect_evidence.sh E10 16`

## Comprobaciones

| Check | Estado |
|---|---|
| DevSecOps Gate | pass |
| branch-policy | pass |
| build | pass |
| integration-tests | pass |
| lint-ci | pass |
| reports | pass |
| security-model | pass |
| unit-tests | pass |
| api-tests | skipping |
| auth-tests | skipping |
| final-security | skipping |
| functional-tests | skipping |
| provenance | skipping |
| security-regression | skipping |


Archivos de esta carpeta: `pr.json`, `checks.txt`, `runs.json`, artefactos descargados de Actions (`artifacts/`) y el reporte JSON del modelo.

## Ciclo rojo → verde (E10)

Este mismo PR muestra el reejecución por *synchronize*:

- Run `49198509620` (SHA `da9e403`, primer commit de la rama): **fallido** —
  `security-model` salió 1 porque el modelo clasificó los fixtures de
  `tests/` como producto (4 hallazgos bloqueantes: 3× A01 y 1× A04).
- Commit de corrección `fcf1a6b` (excluir `tests/**` en the policy): **verde**
  (run `49198958695`).
- Resultado: el mismo PR pasa de rojo a verde; el merge queda habilitado.

Corrección: `exclude_paths` añade `tests/**` (los tests contienen a propósito
los anti-patrones que verifican; su contenido se comprueba con el golden set y
`tests/auth`, no con el modelo).

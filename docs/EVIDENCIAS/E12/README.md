# E12 — [E12] Telegram caído no altera el bloqueo

- Repositorio: Websityn/SOFTWARE_SEGURO
- PR: https://github.com/Websityn/SOFTWARE_SEGURO/pull/26 (OPEN, feature/e12-scenario → dev)
- Reporte del modelo: FAIL (exit 1, alcance diff, 1 hallazgos, 1 bloqueantes)
- Recolección: `scripts/demo/collect_evidence.sh E12 26`

## Comprobaciones

| Check | Estado |
|---|---|
| DevSecOps Gate | fail |
| security-model | fail |
| branch-policy | pass |
| build | pass |
| integration-tests | pass |
| lint-ci | pass |
| unit-tests | pass |
| api-tests | skipping |
| auth-tests | skipping |
| final-security | skipping |
| functional-tests | skipping |
| provenance | skipping |
| security-regression | skipping |
| reports | pass |


Archivos de esta carpeta: `pr.json`, `checks.txt`, `runs.json`, artefactos descargados de Actions (`artifacts/`) y el reporte JSON del modelo.

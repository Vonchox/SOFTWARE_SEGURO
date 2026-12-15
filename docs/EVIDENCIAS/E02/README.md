# E02 — [E02] Vulnerabilidad de acceso a objeto (BOLA)

- Repositorio: Websityn/SOFTWARE_SEGURO
- PR: https://github.com/Websityn/SOFTWARE_SEGURO/pull/24 (OPEN, feature/e02-scenario → dev)
- Reporte del modelo: FAIL (exit 1, alcance diff, 1 hallazgos, 1 bloqueantes)
- Recolección: `scripts/demo/collect_evidence.sh E02 24`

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

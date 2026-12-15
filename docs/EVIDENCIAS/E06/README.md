# E06 — ci: promover dev → test (E06)

Esta promoción es histórica. [Repetición tras E01 en el PR #31](PR31/README.md).

- Repositorio: Websityn/SOFTWARE_SEGURO
- PR: https://github.com/Websityn/SOFTWARE_SEGURO/pull/17 (MERGED, dev → test)
- Reporte del modelo: PASS (exit 0, alcance diff, 0 hallazgos, 0 bloqueantes)
- Recolección: `scripts/demo/collect_evidence.sh E06 17`

## Comprobaciones

| Check | Estado |
|---|---|
| DevSecOps Gate | pass |
| api-tests | pass |
| auth-tests | pass |
| branch-policy | pass |
| build | pass |
| functional-tests | pass |
| integration-tests | pass |
| lint-ci | pass |
| security-model | pass |
| security-regression | pass |
| unit-tests | pass |
| final-security | skipping |
| provenance | skipping |
| reports | pass |
| release | skipping |
| validate | pass |


Archivos de esta carpeta: `pr.json`, `checks.txt`, `runs.json`, artefactos descargados de Actions (`artifacts/`) y el reporte JSON del modelo.

# E06 · Promoción de dev a test

El [PR #31](https://github.com/Websityn/SOFTWARE_SEGURO/pull/31) se fusionó en test después de integrar la corrección del PR #35. El análisis de seguridad terminó con código 0 y cero hallazgos bloqueantes. La regresión de seguridad pasó.

- [Controles de la promoción](https://github.com/Websityn/SOFTWARE_SEGURO/actions/runs/49466371014)
- [Verificación posterior a la fusión](https://github.com/Websityn/SOFTWARE_SEGURO/actions/runs/49466534568)
- [Informe de seguridad](security-report.json)
- [Resultados JUnit](artifacts/)

El PR #32 compartía el mismo commit. Se recogieron los metadatos con collect_evidence.sh y se seleccionaron los controles y artefactos de E06 por el identificador de ejecución 49466371014 con gh run view y gh run download.

| Control | Resultado |
|---|---|
| branch-policy | pass |
| integration-tests | pass |
| functional-tests | pass |
| api-tests | pass |
| lint-ci | pass |
| build | pass |
| security-regression | pass |
| auth-tests | pass |
| unit-tests | pass |
| security-model | pass |
| final-security | skipping |
| provenance | skipping |
| reports | pass |
| DevSecOps Gate | pass |

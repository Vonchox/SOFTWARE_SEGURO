# E06 · PR #31 · dev → test

Falló security-regression porque los parches dejaron de aplicar tras #30. El paso Send Telegram terminó con éxito. El PR #17 corresponde a una promoción anterior.

[Resultados de Actions](https://github.com/Websityn/SOFTWARE_SEGURO/actions/runs/49462346117). Ambos PR comparten el SHA de dev. Las comprobaciones se extrajeron por ejecución con gh run view y los artefactos con gh run download.

| Check | Estado |
|---|---|
| branch-policy | pass |
| lint-ci | pass |
| integration-tests | pass |
| security-model | pass |
| build | pass |
| functional-tests | pass |
| security-regression | fail |
| auth-tests | pass |
| api-tests | pass |
| unit-tests | pass |
| provenance | skipping |
| final-security | skipping |
| reports | pass |
| DevSecOps Gate | fail |

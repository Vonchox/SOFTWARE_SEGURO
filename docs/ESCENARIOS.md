# Escenarios reales E01–E12

REQ-13 exige que los integrantes participen con commits y PRs propios. Para que una defensa individual sea válida:

- Asignar al menos un escenario a cada integrante.
- Cada integrante debe crear su propia rama `feature/eXX-*` desde su cuenta GitHub.
- Cada integrante debe abrir su PR y recopilar su propio run/capturas.
- El responsable debe aparecer en `git shortlog -sn`, en el PR y en la fila de evidencias.

## Matriz breve

- E01/E02/E08/E09/E10/E12: PR hacia `dev`.
- E03/E06: promoción desde `dev` hacia `test` o rama prohibida según el caso.
- E04/E05: orígenes inválidos hacia `main` o `dev` hacia `main`.
- E07: `test` hacia `main` con controles MAIN.
- E11: push directo rechazado tras activar rulesets.

Comandos base:

```bash
bash scripts/demo/run_scenario.sh E01
bash scripts/demo/run_scenario.sh E02
bash scripts/demo/run_scenario.sh E09
bash scripts/demo/collect_evidence.sh E01 123
```

Los PR reales no deben usarse con el `GITHUB_TOKEN`; deben crearse con `gh auth` del integrante responsable.

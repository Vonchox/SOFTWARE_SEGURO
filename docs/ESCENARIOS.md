# Escenarios reales E01–E12

REQ-13 exige que los integrantes participen con commits y PRs propios. La
defensa la presenta **una sola persona** del equipo (elegida entre Vonchox,
Zurupe o Alex), pero los tres deben estar listos para explicarla:

- Asignar al menos un escenario a cada integrante.
- Cada integrante crea su propia rama `feature/eXX-*` desde **su** cuenta GitHub.
- Cada integrante abre su PR y recopila su propio run/capturas.
- El responsable aparece en `git shortlog -sn`, en el PR y en la fila de evidencias.
- El representante elegido defiende el funcionamiento del pipeline y del bot de
  Telegram, incluido el PR que el docente abrirá como desarrollador del repo.

## 1. Registro único

El manifiesto [`demo/patches/manifest.json`](../demo/patches/manifest.json) es la
fuente de verdad de cada escenario: qué parche aplica, hacia qué rama va y qué
resultado se espera. `scripts/demo/run_scenario.sh` lo lee; no hay nada
hardcodeado en el script.

```bash
# Verificación local (sin tocar GitHub): aplica parches y comprueba exit/categoría
make scan-fixtures

# Ejecución contra GitHub (árbol limpio y `gh` autenticado)
make demo-scenario ID=E02 FLAGS=--watch     # PR con vulnerabilidad → gate rojo
make demo-scenario ID=E10 FLAGS=--watch     # rojo → verde con el commit de corrección
make demo-scenario ID=E03 FLAGS=--close     # feature/* → test bloqueado
make demo-scenario ID=E11                   # push directo rechazado en dev/test/main
make collect-evidence ID=E02 PR=16          # descarga PR, checks, runs y artefactos
```

Equivalente sin `make`:

```bash
bash scripts/demo/run_scenario.sh E01
bash scripts/demo/run_scenario.sh E02
bash scripts/demo/collect_evidence.sh E02 16
```

## 2. Matriz de ejecución

| ID | Escenario | Rama destino | Resultado esperado | Evidencia |
|---|---|---|---|---|
| E01 | cambio inocuo | `dev` | gate verde, merge habilitado | `docs/EVIDENCIAS/E01/` |
| E02 | vulnerabilidad de acceso a objeto | `dev` | `exit 1`, `A01:2025/API1:2023`, Telegram, merge bloqueado | `E02/` |
| E03 | `feature/* → test` | `test` | bloqueado por `branch-policy` | `E03/` |
| E04 | `feature/* → main` | `main` | bloqueado por `branch-policy` | `E04/` |
| E05 | `dev → main` | `main` | bloqueado por `branch-policy` | `E05/` |
| E06 | `dev → test` | `test` | controles TEST verdes (merge requiere aprobación) | `E06/` |
| E07 | `test → main` | `main` | controles MAIN, `postmerge-report`, tag y release | `E07/` ✔ |
| E08 | error del modelo | `dev` | `exit 2`, reporte `ERROR`, bloqueo preventivo | `E08/` |
| E09 | prueba unitaria fallida | `dev` | `unit-tests` rojo ⇒ gate rojo + JUnit | `E09/` |
| E10 | commit de corrección | `dev` | rojo → verde en el mismo PR | `E10/` |
| E11 | push directo | `dev/test/main` | rechazado (`GH013`) | `E11/` ✔ |
| E12 | Telegram caído | `dev` | gate rojo sin notificación; el bloqueo no cambia | `E12/` |

## 3. Simulación (solo variables de repo, se borran al terminar)

| Variable | Escenario |
|---|---|
| `DEVSECOPS_SIMULATE_MODEL_ERROR=true` | E08 |
| `DEVSECOPS_SIMULATE_TELEGRAM_FAILURE=true` | E12 |

```bash
gh variable set DEVSECOPS_SIMULATE_MODEL_ERROR --body true   # se pone ANTES del push
# ... push / PR ...
gh variable delete DEVSECOPS_SIMULATE_MODEL_ERROR            # siempre al terminar
```

`run_scenario.sh` las define y las limpia con `trap`: no queda ventana verde.

## 4. Asignación del equipo (REQ-13)

| Integrante | GitHub | Escenarios | Commits / PRs |
|---|---|---|---|
| Pablo Zurita | `zurupe` | orquestación, E01, E02, E08, E09, E10, E12 | bitácora del plan |
| Alex Cuzco | `AlexDCY2004` | E03, E04, E05 | pendiente |
| Stiven Díaz | `Vonchox` | E06, E11 | pendiente |

> En la defensa solo presenta un integrante, pero cualquiera de los tres puede
> ser elegido: el representante debe poder explicar las 12 filas de la matriz.

> Los PR reales **no** deben crearse con el `GITHUB_TOKEN` de Actions: se crean
> con `gh auth login` del integrante responsable, para que el autor y el
> aprobador sean personas distintas (los rulesets prohíben la autoaprobación).

## 5. Evidencia

```bash
make collect-evidence ID=E02 PR=16
```

Descarga `pr.json`, `checks.txt`, `runs.json`, los artefactos del gate y genera
un `README.md` dentro de `docs/EVIDENCIAS/<ID>/`. El índice de estado está en
[`docs/EVIDENCIAS/README.md`](EVIDENCIAS/README.md).

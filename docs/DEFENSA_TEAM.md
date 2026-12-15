# Instrucciones para Alex (AlexDCY2004) y Vonchox (code owner)

Este documento explica qué debe hacer cada integrante desde su propia computadora,
clonando el repositorio actual, para cumplir REQ-13 (participación individual:
cada integrante revisa/aprueba los PR que le corresponden y ejecuta su
escenario asignado).

## 1. Clonar el repositorio (paso obligatorio para ambos)

```bash
git clone https://github.com/Websityn/SOFTWARE_SEGURO.git
cd SOFTWARE_SEGURO
```

## 2. Autenticarse con la cuenta propia

```bash
gh auth login
# Elige la cuenta: AlexDCY2004 (Alex) o Vonchox (code owner)
```

Sin esto no puedes aprobar PRs ni crear los tuyos (los PRs creados con el
`GITHUB_TOKEN` de Actions no disparan workflows; ver Anexo F, T9).

## 3. Sincronizar

```bash
git fetch origin --prune
git status -sb
```

## 4. Revisar los PR abiertos

Los PR que necesitan tu aprobación (los que quedan `BLOCKED` por el ruleset:
1 aprobación + code owner review) son:

- **PR #30** — `[E01] Cambio inocuo en código de servicio` (`feature/e01-scenario → dev`).
  Los checks ya están verdes (gate PASS, reporte PASS, 0 hallazgos).
- **Los escenarios rojos** (E02 #24, E09 #25, E12 #26) y los de bloqueo
  (E03 #21, E04 #22, E05 #23) están abiertos a propósito: su resultado
  esperado es `red`/bloqueo. Para su evidencia, abre la evidencia descargada
  en `docs/EVIDENCIAS/<ID>/` (ya recogida via `collect_evidence.sh`).

Para aprobar PR #30:

```bash
gh pr view 30 --repo Websityn/SOFTWARE_SEGURO
# en GitHub: "Review" → "Approve"
```

(Vonchox, al ser code owner, también debe revisar; Alex solo necesita la
aprobación 1).

## 5. Ejecutar el escenario asignado

Asignación (ver `docs/ESCENARIOS.md`):

- **Alex (AlexDCY2004)**: E03 (`feature/* → test`), E04 (`feature/* → main`),
  E05 (`dev → main`).
- **Vonchox**: E06 (promoción `dev → test`), E11 (push directo rechazado).

Ambos deben ejecutar vía el script (requiere árbol limpio y `gh` autenticado):

```bash
# Vonchox, por ejemplo para E06:
make demo-scenario ID=E06
# Alex, por ejemplo para E03:
make demo-scenario ID=E03
```

El script crea la rama, aplica el parche/manifiesto, abre el PR, espera el gate
y recoge la evidencia en `docs/EVIDENCIAS/<ID>/`. Al terminar, borra las
variables de simulación (`gh variable delete DEVSECOPS_SIMULATE_MODEL_ERROR`,
`…DEVSECOPS_SIMULATE_TELEGRAM_FAILURE`) si las creaste.

## 6. Recoger la evidencia de los escenarios ya ejecutados

```bash
bash scripts/demo/collect_evidence.sh E02 24
bash scripts/demo/collect_evidence.sh E03 21
bash scripts/demo/collect_evidence.sh E04 22
bash scripts/demo/collect_evidence.sh E05 23
bash scripts/demo/collect_evidence.sh E08 27
bash scripts/demo/collect_evidence.sh E09 25
bash scripts/demo/collect_evidence.sh E12 26
bash scripts/demo/collect_evidence.sh E01 30
```

## 7. Verificación final

```bash
make verify          # build + golden set + lint + 92 pruebas
bash scripts/verify/verify_all.sh   # verificación total (local; remoto con gh)
```

## 8. Qué NO debe hacer cada uno

- No fusionar PRs con gate en rojo (E02, E03, E04, E05, E08, E09, E12 deben
  quedar abiertos/blockeados: su resultado esperado es red).
- No ejecutar `git push` directo a `dev`, `test` o `main`: los rulesets lo
  rechazan (E11).
- No versionar secretos ni credenciales de Telegram; solo GitHub Secrets.

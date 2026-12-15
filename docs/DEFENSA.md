# Guion de defensa (10 minutos)

Público: jurado de *Desarrollo de Software Seguro* (ESPE). Equipo: Pablo Zurita,
Alex Cuzco, Stiven Díaz. Entrega: **15/12/2026**.

> **Formato de la defensa (actualizado):** la defensa la presenta **una sola
> persona del equipo**, elegida entre **Vonchox, Zurupe o Alex**. El docente
> participa ahora como **desarrollador del repositorio**: abrirá un PR y hará
> merge en el proyecto, por lo que deben **saltar las alarmas** (gate rojo y
> notificación de Telegram). El integrante elegido explica y defiende el
> funcionamiento del pipeline y del bot de Telegram. Para que cualquiera pueda
> ser elegido, los tres integrantes deben conocer todo el guion.

---

## 1. Guion minuto a minuto

### 0:00–1:00 — Qué construimos

> «Partimos de VulnMiner, el clasificador multietiqueta del laboratorio 1, y lo
> convertimos en el motor de un pipeline DevSecOps. Cada Pull Request ejecuta el
> modelo sobre **solo los archivos cambiados**, sus pruebas de etapa y un
> agregador único —`DevSecOps Gate`— que es el *required status check* de las
> tres ramas protegidas. Si el análisis falla, el merge se bloquea de forma
> preventiva: **fail-closed**.»

### 1:00–2:30 — Flujo de ramas (diagrama 2 de `docs/ARQUITECTURA.md`)

```text
feature/* ──▶ dev ──▶ test ──▶ main
```

> «Dos capas lo hacen obligatorio: `validate_branches.sh` dentro del gate y los
> rulesets de GitHub con `bypass_actors: []`. Un PR `feature/* → main` ni siquiera
> se abre; un push directo sale rechazado con GH013 — eso es **E11**, verificado
> en las tres ramas.»

### 2:30–4:00 — El modelo en el gate (SEMMA)

> «Sample/Modify/Explore/Model/Assess siguen en `data/`, `lab/` y `notebooks/`.
> El gate **usa** el modelo entrenado (`vulnminer/model.json` + `MODEL.sha256`
> verificado en cada ejecución) y lo aplica en modo inferencia: la paridad entre
> lo que el modelo debería detectar y lo que detecta se comprueba en CI con
> `examples/expectations.json`.»

### 4:00–5:30 — Contrato del reporte y códigos 0/1/2

```bash
python3 -m vulnminer analyze --repo . --base HEAD --head HEAD --stage dev \
  --policy policy/security-policy.yml --services policy/microservices.yml \
  --output reports/security-report.json
echo $?    # 0 PASS · 1 FAIL · 2 ERROR
```

> «El reporte se valida contra el JSON Schema **antes** de escribirse; una
> excepción sin capturar en Python sale con código 1 y el pipeline la
> confundiría con “vulnerabilidades”, por eso todo error interno se convierte
> en **2** y en un reporte `ERROR` válido. La política
> `policy/security-policy.yml` es la fuente única de verdad: umbrales, alcance
> por etapa y hallazgos conocidos están allí, no en el código.»

### 5:30–7:00 — Escenarios en vivo

Comando maestro:

```bash
make demo-scenario ID=E02 FLAGS=--watch   # PR con vulnerabilidad → gate rojo
make collect-evidence ID=E02 PR=16        # evidencia descargable
```

| Mostrar | Resultado |
|---|---|
| **E02** | `exit 1`, hallazgo `A01:2025 / API1:2023` en `user-service`, gate rojo, Telegram |
| **E10** | commit de corrección en el mismo PR: rojo → verde |
| **E08** | `DEVSECOPS_SIMULATE_MODEL_ERROR=true` ⇒ `exit 2`, reporte `ERROR`, bloqueo preventivo |
| **E12** | Telegram caído ⇒ el gate sigue rojo; la alerta no cambia la decisión |

### 7:00–8:30 — Protección y privilegios (diagrama 4)

> «El PR gate corre con `contents: read` y `persist-credentials: false`: no
> recibe secretos. Telegram corre en `workflow_run` desde la rama por defecto,
> así que el token nunca vive en un PR de rama arbitraria. Todo cambio en
> `.github/`, `security-model/`, `policy/`, `scripts/` o `Makefile` exige
> revisión del code owner, y el `GITHUB_TOKEN` no puede aprobar PRs.»

### 8:30–9:30 — Verificación en un clon limpio

```bash
git clone https://github.com/Websityn/SOFTWARE_SEGURO.git && cd SOFTWARE_SEGURO
python3 -m venv .venv && .venv/bin/pip install -e . pytest
make verify        # build + golden set + lint + 94 pruebas
```

> «`make verify` no tiene `|| true`: si algo falla, sale en rojo.»

### 9:30–10:00 — Cierre

> «Tres entregas verificables: el pipeline con sus doce escenarios, la
> documentación con trazabilidad requisito→evidencia, y las evidencias por
> escenario en `docs/EVIDENCIAS/`.»

---

## 2. Tabla de modificaciones (8 filas)

| # | Qué se modificó | Dónde | Por qué | Cómo se verifica |
|---|---|---|---|---|
| 1 | CLI `analyze` con 0/1/2 y `emit-error-report` | `vulnminer/cli.py` | el `scan` original no tenía códigos de salida ni modo diff | `tests/integration/test_cli_contract.py` |
| 2 | Motor de análisis por diff/full con baseline | `vulnminer/ci.py`, `vulnminer/git_diff.py` | el gate debe mirar solo lo cambiado en dev/test y todo en `main` | `security-model/tests/test_parity.py` |
| 3 | Política como fuente única | `vulnminer/policy.py`, `policy/*.yml` | umbrales y alcance hardcodeados no eran auditable ni ajustable | cambiar `block_min_severity` en vivo cambia el gate |
| 4 | Reporte validado contra schema | `vulnminer/ci_report.py`, `security-model/schemas/…` | un JSON a medias rompía el notificador y los artefactos | `validate_report` + `write_report` |
| 5 | Agregador `DevSecOps Gate` | `scripts/ci/evaluate_gate.py` | los rulesets exigen un único *status check* estable | `scripts/ci/test_gate.py` |
| 6 | Validador de flujo de ramas | `scripts/ci/lint_ci.sh`, `scripts/ci/lint_workflows.py` | el gate debe rechazar combinaciones prohibidas y workflows inseguros | `tests/integration/test_validate_branches.py` (13 combinaciones) |
| 7 | Notificador de Telegram a prueba de fallos | `scripts/notify/telegram_notify.py` | escaping, truncado, reintento, sin fuga de token y sin alterar el gate | `scripts/notify/test_telegram_notify.py` (12 pruebas) |
| 8 | Golden set E01–E12 | `demo/patches/manifest.json`, `scripts/demo/` | los escenarios tenían parches inválidos y no se podían repetir | `make scan-fixtures` |

---

## 3. Preguntas esperadas y respuestas

**¿Por qué no reentrenaron el modelo?**
No era el objetivo: el requisito es usar el modelo SEMMA existente en CI. Se
verifica su integridad (`MODEL.sha256`) y su paridad con las anclas de
`examples/expectations.json` en cada ejecución.

**¿Qué pasa si el modelo falla?**
`fail-closed`: cualquier error interno produce `exit 2`, un reporte `ERROR`
válido (schema) y bloqueo preventivo del merge. Es **E08**.

**¿Y si hay falsos positivos?**
Están declarados en `policy/security-policy.yml → `known_findings`` con su
`applies_to`: en `full` se reportan pero no bloquean (el corpus de demostración
es un fixture), en `diff` sí bloquean. El modelo puede verse ajustado en vivo
cambiando un umbral — demostración del T-8.7.

**¿Por qué el corpus tiene código vulnerable dentro?**
`examples/` es el material de demostración: sin él no habría nada que detectar.
Por eso la política lo analiza y lo reporta, pero en `main` no lo bloquea.

**¿Puede alguien saltarse el gate?**
No: `bypass_actors: []` en los tres rulesets, `default_workflow_permissions:
read`, `GITHUB_TOKEN` sin permiso para aprobar PRs y revisión obligatoria del
code owner. Los rulesets están versionados en `.github/rulesets/` y se
verifican con `scripts/github/verify_protection.sh`.

**¿Qué pasa si Telegram está caído?**
El notificador reintenta una vez, emite un aviso y **no cambia el resultado del
gate** (E12). La decisión de merge depende solo de los jobs.

**¿Cómo sabemos que los escenarios son reproducibles?**
El manifiesto `demo/patches/manifest.json` + `make scan-fixtures` aplican los
parches reales y comprueban `exit` y categoría esperada en local, sin tocar
GitHub. Cada ejecución remota deja PR, checks, runs y artefactos en
`docs/EVIDENCIAS/<ID>/`.

**¿Qué pasa si el docente abre un PR como desarrollador del repo?**
Se comporta como cualquier otro desarrollador: si el cambio es inocuo, el gate
está en verde y el merge se habilita tras la aprobación del code owner; si el
cambio dispara el modelo (o falla una prueba), el `DevSecOps Gate` queda en rojo,
Telegram envía la alerta y el merge se bloquea. El defensor muestra el PR, sus
checks y el artefacto `security-report.json`, y explica la decisión (§4.4).

**¿Qué falta?**
Las doce evidencias ya están recogidas en `docs/EVIDENCIAS/` y el flujo
`feature/* → dev → test → main` está completo (`main` en `v1.0.27`). Queda la
asignación de integrantes (REQ-13) y el ensayo del representante elegido para
la defensa, además de las tareas T-8.4 y T-8.8.

---

## 4. Preparación para la defensa (15/12/2026)

### 4.1 Defensa (10 pts) — la presenta un único integrante

El representante elegido (Vonchox, Zurupe o Alex) debe poder:

1. Explicar las **8 modificaciones** de la tabla §2 (qué, dónde, por qué y cómo
   se verifica), especialmente el contrato 0/1/2, el reporte validado contra
   schema antes de escribirse y el `fail-closed` (cualquier error interno ⇒ exit 2).
2. Ejecutar en vivo `make verify`, `make scan-fixtures` y el comando
   `python3 -m vulnminer analyze …` mostrando `echo $?`.
3. Mostrar la evidencia de **cualquier** escenario en `docs/EVIDENCIAS/<ID>/`
   (PR, checks, runs, artefactos) y responder las preguntas del jurado.
4. Defender el **funcionamiento del bot de Telegram**: mensajes PASS/FAIL/ERROR,
   reintento, truncado, sin fuga de token y que nunca cambia la decisión del gate (E12).
5. Responder las preguntas de §3: modelo sin reentrenar (integridad `MODEL.sha256`
   + paridad), `known_findings`, `bypass_actors: []`, Telegram no altera el gate.
6. Demostrar el **clon limpio** (§4.3) y reaccionar al **PR del docente** (§4.4).

### 4.2 Material del equipo que presenta el representante

- Guion minuto a minuto de §1 (10 min) y diagramas 2 y 4 de `docs/ARQUITECTURA.md`.
- Flujo obligatorio `feature/* → dev → test → main` con rulesets sin bypass.
- Los 12 escenarios con evidencia; las PRs rojas quedan abiertas a propósito.
- Telegram real: E02 (alerta), E08 (error de análisis) y E12 (caída no cambia la decisión).
- Cierre: `main` al día con tag `v1.0.27` y `bash scripts/verify/verify_all.sh` en PASS.

### 4.3 Parte del usuario: clonar el repo aparte

Desde una carpeta distinta al checkout de trabajo:

```bash
git clone https://github.com/Websityn/SOFTWARE_SEGURO.git
cd SOFTWARE_SEGURO
python3 -m venv .venv
.venv/bin/pip install -e . pytest
make verify          # build + golden set + lint + 94 pruebas (exit 0)
```

Opcional (comprobaciones remotas):

```bash
gh auth login
gh auth status
bash scripts/github/verify_protection.sh Websityn/SOFTWARE_SEGURO
```

No hace falta clonar con otra cuenta: esta parte es solo la verificación del
proyecto desde cero; las aprobaciones de PRs sí requieren la cuenta de cada
integrante. El docente hará precisamente esto desde su copia: clonar, crear una
rama `feature/*` y abrir un PR (§4.4).

### 4.4 PR del docente y salto de alarmas

El docente, como desarrollador del repositorio, clonará el proyecto, creará una
rama `feature/*` y abrirá un PR contra `dev`. El representante debe mostrar en
vivo:

1. El **PR del docente**: el `DevSecOps Gate` analiza solo el diff y ejecuta las
   pruebas de la etapa DEV.
2. La **alarma**: si el cambio contiene un hallazgo (o falla una prueba), el gate
   queda en rojo, Telegram envía el mensaje con el resumen del reporte y el
   artefacto `security-report.json` queda disponible.
3. El **bloqueo**: el ruleset de `dev` exige 1 aprobación + code owner y el check
   `DevSecOps Gate` con `bypass_actors: []`; con el gate rojo el merge se bloquea
   (`fail-closed`). Si el PR es inocuo, el gate está en verde y el merge se
   habilita solo tras la aprobación.
4. La **explicación**: por qué el modelo clasifica el cambio, qué categoría
   OWASP reporta y cómo el bot construye el mensaje (PASS / FAIL / ERROR).

Comandos para la demo:

```bash
gh pr view <PR> --json state,reviewDecision,mergeStateStatus
gh pr checks <PR>
gh run view <run-id> --log-failed
```

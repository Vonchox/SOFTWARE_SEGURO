# Arquitectura DevSecOps

Pipeline sobre la CLI de VulnMiner: cada Pull Request ejecuta el modelo, las
pruebas de su etapa y un agregador único —**`DevSecOps Gate`**— cuyo resultado
decide si el merge puede ocurrir. Si el análisis falla, el merge se bloquea de
forma preventiva (*fail-closed*, R5).

## 1. Diagrama del pipeline

```mermaid
flowchart TB
  D[Desarrollador] -->|"feature/* + PR"| W[DevSecOps PR Gate]
  subgraph W [pull_request → dev · test · main]
    direction TB
    BP[branch-policy<br/>validate_branches.sh] --> B[build]
    B --> L[lint-ci<br/>lint_workflows + shellcheck]
    L --> M[security-model<br/>vulnminer analyze<br/>alcance según política]
    M --> T[unit · integration · functional<br/>api · auth · security-regression]
    T --> F[final-security<br/>alcance completo · solo main]
    F --> P[provenance<br/>postmerge-report del SHA · solo main]
    P --> R[reports<br/>GITHUB_STEP_SUMMARY + artefactos]
  end
  R --> G{{DevSecOps Gate<br/>evaluate_gate.py}}
  G -->|"exit 0 PASS"| OK[Merge habilitado]
  G -->|"exit 1 FAIL"| N[Security Notifier]
  G -->|"exit 2 ERROR"| N
  N --> TG[Telegram]
  OK --> PM[DevSecOps Post-Merge<br/>push a dev · test · main]
  PM --> AR[postmerge-report-&lt;sha&gt;]
  AR -->|main| REL[tag + release]
```

- El job agregador se llama literalmente **`DevSecOps Gate`**: es el nombre que
  exigen los rulesets como *required status check* (check id 15368).
- `evaluate_gate.py` solo devuelve `0` si **todos** los jobs de la etapa
  terminaron en `success`; `skipped` o `failure` ⇒ exit 1.
- El modelo corre con `--stage` derivado de la rama destino y con el alcance que
  decide `policy/security-policy.yml` (`dev/test: diff`, `main: full`).

## 2. Flujo obligatorio de ramas

```mermaid
flowchart LR
  F[feature/*] -->|solo| DEV[dev]
  DEV -->|solo| TEST[test]
  TEST -->|solo| MAIN[main]
  DEV -.->|E03 · E04| X[rechazado]
  MAIN -.->|E05 dev → main| X
  X -.->|ruleset + validate_branches.sh| R[PR cerrado / push GH013]
```

| Combinación | Permitida | Escenario |
|---|:--:|---|
| `feature/* → dev` | ✔ | E01, E02, E08–E10, E12 |
| `dev → test` | ✔ | E06 |
| `test → main` | ✔ | E07 |
| `feature/* → test` / `feature/* → main` | ✖ | E03 / E04 |
| `dev → main` | ✖ | E05 |
| push directo a `dev/test/main` | ✖ | E11 |

Dos capas lo hacen efectivo: `scripts/ci/validate_branches.sh` dentro del gate
(falla el check) y los **rulesets** de GitHub (rechazan la apertura del PR o el
push). Los PRs desde *forks* también se rechazan.

## 3. Modelo y ciclo SEMMA

```mermaid
flowchart LR
  subgraph S [SEMMA]
    direction LR
    SM1[Sample<br/>data/] --> SM2[Modify<br/>lab/prepare]
    SM2 --> SM3[Explore<br/>notebooks/]
    SM3 --> SM4[Model<br/>lab/train → vulnminer/model.json]
    SM4 --> SM5[Assess<br/>lab/assess → results/]
  end
  SM5 --> CLI[CLI: scan / analyze]
  CLI --> GATE[Gate de CI]
  GATE -->|etiqueta| REP[Reporte OWASP JSON]
  REP -->|realimentación| SM3
```

- **Sample/Modify/Explore**: dataset de microservicios en
  [`data/`](../data/) y preparación en [`lab/`](../lab/).
- **Model**: clasificador supervisado multietiqueta serializado en
  `vulnminer/model.json` con huella `MODEL.sha256` (integridad verificada en
  cada ejecución del gate).
- **Assess**: [`lab/assess_projects.py`](../lab/assess_projects.py) contra
  [`examples/expectations.json`](../examples/expectations.json); la paridad se
  verifica también en CI (`security-model/tests/test_parity.py`).
- El gate **usa** el modelo entrenado, no lo reentrena: la inferencia es
  determinista y reproducible.

## 4. Privilegios y superficie de ataque

```mermaid
flowchart TB
  subgraph PRK [GITHUB_TOKEN del PR gate · solo lectura]
    R1[contents: read] --- R2[pull-requests: read] --- R3[checks: write]
  end
  subgraph NM [Security Notifier · workflow_run desde main]
    N1[descarga artefacto] --> N2[format_message con HTML escape]
    N2 --> N3[Telegram API<br/>token solo en secrets]
  end
  subgraph PROT [Protección del repositorio]
    P1[rulesets activas · bypass_actors: []]
    P2[default_workflow_permissions: read]
    P3[CODEOWNERS · 1 aprobación + code owner]
    P4[GITHUB_TOKEN no aprueba PRs]
  end
  R3 -.->|nunca| N3
  P1 & P2 & P3 & P4 -.->|impiden| EV[Evasión del gate]
```

- El gate **no recibe secretos**: `permissions: contents: read` y
  `persist-credentials: false` en cada checkout.
- Telegram corre en `workflow_run` desde la rama por defecto: el token nunca
  expone en un PR de rama arbitraria.
- Todo fichero bajo `.github/`, `security-model/`, `policy/`, `scripts/` o
  `Makefile` exige revisión del code owner.
- El notificador escapa HTML, trunca el mensaje a 4096 caracteres y jamás
  imprime la URL (ahí vive el token).

## 5. Notificación y evidencia

```mermaid
flowchart LR
  G[DevSecOps Gate<br/>solo FAIL/ERROR] -->|workflow_run| W[Security Notifier]
  W -->|download-artifact| A[security-report.json]
  A --> V{¿válido según<br/>schema?}
  V -->|sí| T[Telegram]
  V -->|no| E[::error:: y exit 0<br/>el gate no cambia]
  T -->|fallo| S[reintento + aviso<br/>el gate no cambia]
  G --> AR[gate-result-&lt;sha&gt; + artefactos]
  AR --> COL[scripts/demo/collect_evidence.sh]
  COL --> DOC[docs/EVIDENCIAS/&lt;ID&gt;/]
```

- El notificador **nunca** modifica el resultado del gate (R5): un Telegram
  caído (E12) deja el bloqueo intacto.
- Cada escenario deja evidencia en [`docs/EVIDENCIAS/`](EVIDENCIAS/README.md):
  PR, checks, runs, artefactos y reporte.

## 6. Decisiones estructurales

| Decisión | Motivo |
|---|---|
| Política YAML como fuente única | cambiar un umbral en la defensa cambia el gate sin tocar código |
| Reporte validado antes de escribirse | un JSON a medias no llega a los artefactos |
| `exit 2` para todo error interno | una excepción Python sin capturar sale con `1` y el pipeline la confundiría con «vulnerabilidades» |
| Un solo check agregador | los rulesets exigen un nombre estable, no 12 jobs |
| Golden set con parches reales | los escenarios se verifican en local antes de tocar GitHub |

# Arquitectura DevSecOps

## Componentes

```mermaid
flowchart LR
  D[Desarrollador] --> F[feature/*]
  F -->|PR| P[DevSecOps PR Gate]
  P --> B[branch-policy]
  P --> S[VulnMiner/SEMMA]
  P --> T[Pruebas por etapa]
  P --> G[DevSecOps Gate]
  G -->|FAIL/ERROR| N[Security Notifier]
  N --> TG[Telegram]
  G -->|PASS| M[Merge permitido]
```

## Flujo de ramas

```mermaid
flowchart LR
  F[feature/*] -->|solo| DEV[dev]
  DEV -->|solo| TEST[test]
  TEST -->|solo| MAIN[main]
```

## Seguridad

- El PR gate no recibe secretos.
- Telegram corre en `workflow_run` desde la rama por defecto.
- Los errores generan reporte válido y bloquean preventivamente.
- El nombre obligatorio del check es `DevSecOps Gate`.

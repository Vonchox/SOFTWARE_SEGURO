# Mapeo OWASP — Top 10:2025 y API Security Top 10:2023

VulnMiner entrega dos taxonomías por hallazgo: **OWASP Top 10:2025** (web) y
**OWASP API Security Top 10:2023** (API). El catálogo completo vive en
[`vulnminer/catalog.py`](../vulnminer/catalog.py); las etiquetas que el modelo
puede predecir están en [`vulnminer/model.json`](../vulnminer/model.json)
(`labels`) y son **11**: A01, A02, A04, A05, A07, A10, API1, API2, API4, API8,
API10. Las categorías restantes se listan como *no evaluadas* para que la
ausencia de un hallazgo no se confunda con ausencia de riesgo.

## 1. OWASP Top 10:2025

| # | Categoría | Evaluada | Patrón que la dispara | CWE | Fixture / escenario |
|---|---|:--:|---|---|---|
| A01:2025 | Broken Access Control | ✔ | acceso a objeto por identificador sin control de propiedad (`findById`, `get_object`, `lookup`) | CWE-639 | `user-service/src/users.js:4` · **E02** |
| A02:2025 | Security Misconfiguration | ✔ | `debug: true`, `tracebacks: always`, `verifySSL=false` | CWE-489 | `api-gateway/src/application.ts:4` · **E12** |
| A03:2025 | Software Supply Chain Failures | ✖ | dependencias y lockfiles (auditar con `npm audit` / `pip-audit`) | CWE-1104 | — |
| A04:2025 | Cryptographic Failures | ✔ | `rejectUnauthorized: false`, `verify = False`, TLS desactivado | CWE-295 | `application.properties` · **E02** |
| A05:2025 | Injection | ✔ | concatenación de entrada en una consulta SQL | CWE-89 | `ProductExample.java:6` |
| A06:2025 | Insecure Design | ✖ | límites de negocio ausentes (se aproxima con API4) | CWE-657 | — |
| A07:2025 | Authentication Failures | ✔ | `jwt.decode(...)` sin `jwt.verify(...)` | CWE-347 | `user-service/src/users.js:11` · **E02** |
| A08:2025 | Software or Data Integrity Failures | ✖ | actualizaciones y CI sin verificación de integridad | CWE-494 | — |
| A09:2025 | Security Logging and Alerting Failures | ✖ | ausencia de eventos de seguridad (no observable estáticamente) | CWE-778 | — |
| A10:2025 | Mishandling of Exceptional Conditions | ✔ | `catch` vacío o `throw` registrado sin manejo | CWE-390 | `api-gateway/src/application.ts:15` |

## 2. OWASP API Security Top 10:2023

| # | Categoría | Evaluada | Patrón que la dispara | CWE | Fixture / escenario |
|---|---|:--:|---|---|---|
| API1:2023 | Broken Object Level Authorization | ✔ | identificador de objeto entrante sin verificación de propiedad | CWE-639 | `users.js` · **E02** |
| API2:2023 | Broken Authentication | ✔ | token decodificado sin validar firma | CWE-347 | `users.js` · **E02** |
| API3:2023 | Broken Object Property Level Authorization | ✖ | masassignación de campos (`mass assignment`) | CWE-915 | — |
| API4:2023 | Unrestricted Resource Consumption | ✔ | tamaño de página/lote tomado del cliente sin acotar | CWE-770 | `order-service/app/orders.py:2` |
| API5:2023 | Broken Function Level Authorization | ✖ | endpoints accesibles sin rol | CWE-285 | — |
| API6:2023 | Unrestricted Access to Sensitive Business Flows | ✖ | flujos de negocio sin límite de velocidad | CWE-770 | — |
| API7:2023 | Server Side Request Forgery | ✖ | URL construida con entrada del cliente | CWE-918 | — |
| API8:2023 | Security Misconfiguration | ✔ | `debug: true` y CORS/cache mal configurados | CWE-489 | `application.ts` · **E12** |
| API9:2023 | Improper Inventory Management | ✖ | versiones de API sin inventario | CWE-1059 | — |
| API10:2023 | Unsafe Consumption of APIs | ✔ | validación TLS desactivada en una llamada saliente | CWE-295 | `application.properties` |

## 3. Cómo llega la categoría al reporte

1. El clasificador multietiqueta devuelve etiquetas (`A01:2025`, `API1:2023`, …).
2. [`vulnminer/catalog.py`](../vulnminer/catalog.py) añade CWE, severidad,
   impacto y recomendación por combinación de etiquetas (`REMEDIATION`).
3. [`vulnminer/ci_report.py`](../vulnminer/ci_report.py) construye el objeto
   `category` del hallazgo:

```json
"category": {
  "owasp_top10_2025":  { "id": "A01:2025", "name": "Broken Access Control" },
  "owasp_api_top10_2023": { "id": "API1:2023", "name": "Broken Object Level Authorization" },
  "cwe": "CWE-639"
}
```

4. El contrato lo exige el schema
   [`security-model/schemas/security-report.schema.json`](../security-model/schemas/security-report.schema.json):
   **todo hallazgo lleva categoría** (`additionalProperties: false` + enums), y
   [`security-model/tests`](../security-model/tests) comprueba la paridad entre
   las anclas de [`examples/expectations.json`](../examples/expectations.json)
   y lo que el escáner completo detecta.

## 4. Límites

- Las categorías marcadas ✖ **no se evalúan**: un `PASS` no afirma que estén
  ausentes.
- La severidad del hallazgo (`CRITICAL…INFO`) la deriva el gate a partir de las
  etiquetas y `policy/security-policy.yml`; la severidad `Alta/Media` de la
  tabla es la del catálogo de remediación.
- El corpus de `examples/` está **intencionalmente vulnerable**: sirve para
  demostrar la detección, no es código productivo.

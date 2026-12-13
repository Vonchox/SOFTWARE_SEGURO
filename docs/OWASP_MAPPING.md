# Mapeo OWASP

VulnMiner ya entrega etiquetas OWASP Top 10:2025 y OWASP API Security Top 10:2023 desde `vulnminer/catalog.py`.

| Patrón | OWASP 2025 | OWASP API 2023 |
|---|---|---|
| Acceso a objeto ajeno / IDOR | A01:2025 | API1:2023 |
| Configuración/debug/CORS | A02:2025 | API8:2023 |
| Certificado/TLS débil | A04:2025 | API10:2023 |
| SQL dinámico | A05:2025 | — |
| Token sin verificación | A07:2025 | API2:2023 |
| Límites y consumo | A06:2025 | API4:2023 |
| Captura/excepción insegura | A10:2025 | — |

Referencias: https://owasp.org/Top10/2025/ y https://owasp.org/API-Security/editions/2023/en/0x11-t10/

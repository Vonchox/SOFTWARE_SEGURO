"""Política de bloqueo y mapa de microservicios: la fuente única de verdad.

Antes de este módulo los umbrales (D-04) y el mapa de microservicios estaban
"hardcodeados" en ``ci.py``/``ci_report.py``: los ficheros ``policy/*.yml``
solo se declaraban en el workflow pero nunca se leían, así que cambiar el
umbral en la defensa no tenía ningún efecto.

Todo lo que no pueda cargarse o validarse provoca :class:`PolicyError` y el
CLI devuelve exit 2 (fail-closed, R5): una política ilegible jamás puede
traducirse en "sin hallazgos bloqueantes".
"""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass
from pathlib import Path

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
# RANK crece con la gravedad: INFO=0 … CRITICAL=4 (mayor ⇒ más bloqueante).
RANK = {name: index for index, name in enumerate(reversed(SEVERITIES))}
STAGES = ("dev", "test", "main")
SCOPES = ("diff", "full")
APPLIES_TO = ("diff", "full")
KNOWN_DEFAULT_SCOPE = ("full",)


class PolicyError(RuntimeError):
    """La política es ilegible, incompleta o inválida: se bloquea."""


def _require(mapping: dict, key: str, kind, where: str):
    if key not in mapping:
        raise PolicyError(f"{where}: falta la clave obligatoria '{key}'")
    value = mapping[key]
    if not isinstance(value, kind):
        raise PolicyError(f"{where}: '{key}' debe ser {getattr(kind, '__name__', kind)}")
    return value


def _string_list(value, where: str) -> tuple:
    if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
        raise PolicyError(f"{where}: se esperaba una lista de cadenas no vacías")
    return tuple(value)


@dataclass(frozen=True)
class KnownFinding:
    """Hallazgo preexistente ya revisado que no debe bloquear por sí solo.

    ``applies_to`` permite distinguir dos casos muy distintos:

    * ``["full"]`` — corpus de demostración intencionalmente vulnerable. Se
      **analiza y se reporta** en el control final de ``main``, pero no bloquea
      porque el código es un fixture. En modo ``diff`` (lo que introduce un PR)
      **sí** bloquea: así E02 sigue demostrando el bloqueo.
    * ``["diff", "full"]`` — falsos positivos conocidos del modelo sobre el
      propio código del escáner (plantillas HTML/JS dentro de f-strings). Sin
      esto, cualquier PR que toque ``vulnminer/report.py`` quedaría bloqueado
      sin que el autor pueda hacer nada.
    """

    path: str
    category: str
    reason: str
    applies_to: tuple

    def matches(self, path: str, category_id: str | None, scope: str) -> bool:
        if scope not in self.applies_to or not category_id:
            return False
        return fnmatch.fnmatch(path, self.path) and category_id == self.category


@dataclass(frozen=True)
class Policy:
    name: str
    block_min_severity: str
    min_confidence: float
    always_block_severities: tuple
    fail_closed: bool
    scope_by_stage: dict
    exclude_paths: tuple
    known_findings: tuple
    timeouts: dict

    def blocks(self, severity: str, confidence: float) -> bool:
        """¿Este hallazgo impide el merge? (D-04)"""
        if severity in self.always_block_severities:
            return True
        if confidence is None or confidence < self.min_confidence:
            return False
        return RANK.get(severity, 0) >= RANK[self.block_min_severity]

    def is_known(self, path: str, category_id: str | None, scope: str) -> bool:
        return any(entry.matches(path, category_id, scope) for entry in self.known_findings)

    def scope_for(self, stage: str) -> str:
        return self.scope_by_stage[stage]

    def as_report(self) -> dict:
        return {
            "name": self.name,
            "block_min_severity": self.block_min_severity,
            "min_confidence": self.min_confidence,
            "always_block_severities": list(self.always_block_severities),
            "fail_closed": self.fail_closed,
        }


def _parse_known(items, where: str) -> tuple:
    if not isinstance(items, list):
        raise PolicyError(f"{where}: 'known_findings' debe ser una lista")
    entries = []
    for index, raw in enumerate(items):
        where_item = f"{where}.known_findings[{index}]"
        if not isinstance(raw, dict):
            raise PolicyError(f"{where_item}: cada entrada debe ser un mapa")
        path = _require(raw, "path", str, where_item)
        category = _require(raw, "category", str, where_item)
        reason = _require(raw, "reason", str, where_item)
        if not reason.strip():
            raise PolicyError(f"{where_item}: 'reason' no puede estar vacío (hay que justificarlo)")
        from .catalog import CATALOG
        if category not in CATALOG:
            raise PolicyError(f"{where_item}: categoría OWASP desconocida '{category}'")
        applies = _string_list(raw.get("applies_to", list(KNOWN_DEFAULT_SCOPE)), where_item)
        invalid = set(applies) - set(APPLIES_TO)
        if invalid:
            raise PolicyError(f"{where_item}: 'applies_to' inválido: {sorted(invalid)}")
        entries.append(KnownFinding(path=path, category=category, reason=reason, applies_to=applies))
    return tuple(entries)


def load_policy(path: str | Path) -> Policy:
    """Carga y valida ``policy/security-policy.yml``. Cualquier duda ⇒ bloqueo."""
    path = Path(path)
    try:
        import yaml
    except ImportError as error:  # pragma: no cover - entorno sin dependencias
        raise PolicyError("PyYAML no está instalado; instala las dependencias del proyecto") from error

    if not path.is_file():
        raise PolicyError(f"no existe el fichero de política: {path}")
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as error:
        raise PolicyError(f"política inválida en {path}: {error}") from error
    if not isinstance(raw, dict):
        raise PolicyError(f"{path}: el documento debe ser un mapa")

    where = str(path)
    version = _require(raw, "version", (int,), where)
    if version != 1:
        raise PolicyError(f"{where}: versión de política no soportada: {version}")

    severity = _require(raw, "block_min_severity", str, where)
    if severity not in SEVERITIES:
        raise PolicyError(f"{where}: severidad desconocida '{severity}'")

    confidence = _require(raw, "min_confidence", (int, float), where)
    if not 0 <= float(confidence) <= 1:
        raise PolicyError(f"{where}: min_confidence debe estar entre 0 y 1")

    always = _string_list(_require(raw, "always_block_severities", list, where), where)
    unknown = set(always) - set(SEVERITIES)
    if unknown:
        raise PolicyError(f"{where}: severidades desconocidas en always_block_severities: {sorted(unknown)}")

    fail_closed = _require(raw, "fail_closed", bool, where)
    if not fail_closed:
        # R5: el proyecto es fail-closed por diseño; no se permite apagarlo.
        raise PolicyError(f"{where}: fail_closed debe ser true (regla R5)")

    scopes = _require(raw, "scope_by_stage", dict, where)
    if set(scopes) != set(STAGES):
        raise PolicyError(f"{where}: scope_by_stage debe definir exactamente {list(STAGES)}")
    for stage, value in scopes.items():
        if value not in SCOPES:
            raise PolicyError(f"{where}: scope '{value}' inválido para la etapa '{stage}'")

    exclude = _string_list(raw.get("exclude_paths", []), where)
    timeouts = raw.get("timeouts", {})
    if not isinstance(timeouts, dict):
        raise PolicyError(f"{where}: 'timeouts' debe ser un mapa")
    for key, value in timeouts.items():
        if not isinstance(value, int) or value <= 0:
            raise PolicyError(f"{where}: timeouts.{key} debe ser un entero positivo")

    known = _parse_known(raw.get("known_findings", []), where)

    return Policy(
        name=path.name,
        block_min_severity=severity,
        min_confidence=float(confidence),
        always_block_severities=always,
        fail_closed=fail_closed,
        scope_by_stage={stage: scopes[stage] for stage in STAGES},
        exclude_paths=exclude,
        known_findings=known,
        timeouts=dict(timeouts),
    )


def load_services(path: str | Path) -> dict:
    """Carga ``policy/microservices.yml``: mapa de prefijo de ruta → servicio."""
    path = Path(path)
    try:
        import yaml
    except ImportError as error:  # pragma: no cover
        raise PolicyError("PyYAML no está instalado; instala las dependencias del proyecto") from error
    if not path.is_file():
        raise PolicyError(f"no existe el mapa de microservicios: {path}")
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as error:
        raise PolicyError(f"mapa de microservicios inválido en {path}: {error}") from error
    if not isinstance(raw, dict) or not isinstance(raw.get("services"), dict):
        raise PolicyError(f"{path}: se espera un mapa 'services'")
    services = raw["services"]
    if not services:
        raise PolicyError(f"{path}: 'services' no puede estar vacío")
    compiled = {}
    for name, patterns in services.items():
        if not isinstance(name, str) or not name.strip():
            raise PolicyError(f"{path}: nombre de servicio inválido")
        compiled[name] = _string_list(patterns, f"{path}.services.{name}")
    return compiled


def microservice_for(path: str, services: dict) -> str:
    """Archivo → microservicio. Todo hallazgo lleva ``microservice`` (REQ-05)."""
    for name, patterns in services.items():
        if any(fnmatch.fnmatch(path, pattern) for pattern in patterns):
            return name
    return "shared"

"""Motor de análisis para CI basado en el modelo VulnMiner existente.

Contrato (REQ-06): el CLI devuelve **0** sin hallazgos bloqueantes, **1** con
hallazgos bloqueantes y **2** ante cualquier error (bloqueo preventivo).
"""

from __future__ import annotations

import fnmatch
import hashlib
import os
import time
from pathlib import Path

from .catalog import BY_LABEL
from .ci_report import API_NAMES, WEB_NAMES, category
from .features import candidates
from .model import Model
from .policy import Policy, microservice_for
from .project import identify, read_source


class ModelIntegrityError(RuntimeError):
    """El artefacto del modelo no coincide con el checksum declarado (T-13)."""


class AnalysisError(RuntimeError):
    """Error de ejecución del análisis: ⇒ exit 2."""


def verify_model(repo: Path) -> tuple[Model, str]:
    """Verifica el SHA-256 del artefacto ANTES de cargarlo (§3.5.7).

    Un fichero ``.json``/``.pkl`` manipulado no debe llegar a cargarse: si el
    checksum no coincide, se lanza :class:`ModelIntegrityError` ⇒ exit 2.
    """
    artifact = repo / "vulnminer" / "model.json"
    manifest = repo / "vulnminer" / "MODEL.sha256"
    if not artifact.is_file():
        raise ModelIntegrityError(f"no existe el artefacto del modelo: {artifact}")
    if not manifest.is_file():
        raise ModelIntegrityError(f"no existe el checksum del modelo: {manifest}")
    sha = hashlib.sha256(artifact.read_bytes()).hexdigest()
    expected = manifest.read_text(encoding="utf-8").strip().split()[0]
    if sha != expected:
        raise ModelIntegrityError("el SHA-256 del modelo no coincide con MODEL.sha256")
    return Model.load(), sha


def analyze_files(repo: Path, files, model: Model, stage: str, scope: str,
                  commit: str, base: str, policy: Policy, services: dict) -> tuple[list[dict], int, list[dict]]:
    """Analiza los archivos elegidos y devuelve (hallazgos, analizados, omitidos)."""
    if os.environ.get("SIMULATE_MODEL_ERROR") == "true":
        # E08: permite provocar el exit 2 de forma controlada y reproducible.
        raise AnalysisError("SIMULATE_MODEL_ERROR=true")

    started = time.monotonic()
    total_budget = policy.timeouts.get("total_seconds")
    findings: list[dict] = []
    skipped: list[dict] = []
    analyzed = 0

    for changed in files:
        # Las exclusiones de la política se aplican en ambos alcances: lo que
        # está aquí declarado (docs, notebooks, resultados, tests…) no es
        # producto y no debe poder bloquear ni ocultar código de servicio.
        if any(fnmatch.fnmatch(changed.path, pattern) for pattern in policy.exclude_paths):
            skipped.append({"path": changed.path, "reason": "excluded_by_policy"})
            continue
        if total_budget and time.monotonic() - started > total_budget:
            raise AnalysisError(f"se superó el tiempo total de análisis ({total_budget}s)")

        path = repo / changed.path
        if not path.is_file():
            continue
        language = identify(path)
        if language is None:
            skipped.append({"path": changed.path, "reason": "unsupported_extension"})
            continue
        try:
            text = read_source(path)
        except (OSError, ValueError) as error:
            skipped.append({"path": changed.path, "reason": str(error)[:120]})
            continue
        analyzed += 1

        # `diff` analiza lo que el PR **introduce** (las líneas añadidas); el
        # control sobre el código completo se hace con `--scope full` en main.
        # Ampliar la ventana con contexto haría fallar un cambio inocuo que
        # toca un fichero con vulnerabilidades preexistentes (E01 vs E02).
        lines = text.splitlines()
        if scope == "full":
            base_line, window = 0, text
        else:
            base_line = max(0, changed.line_start - 1)
            end = min(len(lines), max(base_line + 1, changed.line_end))
            window = "\n".join(lines[base_line:end])

        for candidate in candidates(window):
            confidence, labels, _ = model.predict(candidate.text, language)
            if not labels or confidence < policy.min_confidence:
                continue

            label = sorted(labels)[0]
            metadata = BY_LABEL.get(label)
            severity = metadata[1] if metadata else "Media"
            severity = {"Alta": "HIGH", "Media": "MEDIUM"}.get(severity, "MEDIUM")

            categories = category(sorted(labels))
            top_id = categories.get("owasp_top10_2025", {}).get("id")
            line = base_line + candidate.line
            known = scope == "full" and policy.is_known(changed.path, top_id, scope)
            findings.append({
                "id": f"F-{len(findings) + 1:03d}",
                "commit_id": commit,
                "microservice": microservice_for(changed.path, services),
                "file": changed.path,
                "line_start": line,
                "line_end": max(line, line + candidate.end_line - candidate.line),
                "category": categories,
                "severity": severity,
                "confidence": round(confidence, 5),
                "description": describe(labels),
                "recommendation": metadata[3] if metadata else
                                  "Revisar el control de seguridad y añadir una prueba de regresión.",
                "detection_source": "model",
                "cwe": metadata[0] if metadata else None,
                "known": known,
                # Un hallazgo conocido se informa pero no bloquea.
                "blocking": (not known) and policy.blocks(severity, confidence),
            })
    return findings, analyzed, skipped


def describe(labels: list[str]) -> str:
    from .ci_report import WEB_NAMES, API_NAMES
    names = []
    for label in labels:
        name = WEB_NAMES.get(label) or API_NAMES.get(label)
        if name and name not in names:
            names.append(name)
    return "Posible " + " / ".join(names) if names else "Posible hallazgo de seguridad"

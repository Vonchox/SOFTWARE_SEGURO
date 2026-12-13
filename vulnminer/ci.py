"""Motor de análisis para CI basado en el modelo VulnMiner existente."""

import fnmatch
import hashlib
import os
from pathlib import Path

from .features import candidates
from .model import Model
from .project import identify, read_source
from .ci_report import SEVERITY, category, microservice_for


class ModelIntegrityError(RuntimeError):
    pass


def verify_model(repo: Path) -> tuple[Model, str]:
    artifact = repo / "vulnminer" / "model.json"
    raw = artifact.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    manifest = repo / "vulnminer" / "MODEL.sha256"
    expected = manifest.read_text(encoding="utf-8").strip()
    if expected and not expected.startswith("\0") and sha != expected:
        raise ModelIntegrityError("El SHA-256 del modelo no coincide con MODEL.sha256")
    return Model.load(), sha


def analyze_files(repo: Path, files, model: Model, stage: str, scope: str,
                  commit: str, base: str) -> tuple[list[dict], int, list[dict]]:
    if os.environ.get("SIMULATE_MODEL_ERROR") == "true":
        raise RuntimeError("SIMULATE_MODEL_ERROR=true")

    findings = []
    skipped = []
    analyzed = 0
    severity_policy = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}

    for changed in files:
        if scope == "full" and any(fnmatch.fnmatch(changed.path, pattern) for pattern in FULL_EXCLUDED):
            skipped.append({"path": changed.path, "reason": "excluded_full_scope"})
            continue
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

        if scope == "diff":
            lines = text.splitlines()
            start = max(0, changed.line_start - 1)
            end = min(len(lines), max(start + 1, changed.line_end))
            candidate_text = "\n".join(lines[start:end])
            candidate_items = candidates(candidate_text)
            if candidate_items:
                candidate_items = list(candidate_items)
        else:
            candidate_items = list(candidates(text) or [])

        for candidate in candidate_items:
            confidence, labels, _ = model.predict(candidate.text, language)
            if not labels:
                continue
            if confidence < 0.60:
                continue
            old_severity = max((item[1] for label in labels for item in []), default="Media")
            label = sorted(labels)[0]
            from .catalog import BY_LABEL
            metadata = BY_LABEL.get(label)
            old_severity = metadata[1] if metadata else "Media"
            severity = SEVERITY.get(old_severity, "MEDIUM")
            if severity not in severity_policy:
                severity = "MEDIUM"
            categories = category(sorted(labels))
            line = changed.line_start + candidate.line - 1 if scope == "diff" else candidate.line
            recommendations = metadata[3] if metadata else "Revisar el control de seguridad y añadir una prueba de regresión."
            desc = "Posible " + " / ".join(dict.fromkeys(__import__("vulnminer.ci_report", fromlist=["WEB_NAMES"]).WEB_NAMES.get(x, x) for x in sorted(labels)))
            findings.append({
                "id": f"F-{len(findings)+1:03d}", "commit_id": commit,
                "microservice": microservice_for(changed.path), "file": changed.path,
                "line_start": line, "line_end": max(line, line + candidate.end_line - candidate.line),
                "category": categories, "severity": severity, "confidence": round(confidence, 5),
                "description": desc,
                "recommendation": recommendations,
                "detection_source": "model", "cwe": metadata[0] if metadata else None,
                "blocking": severity == "CRITICAL" or (severity in {"MEDIUM", "HIGH"} and confidence >= 0.60),
            })
    return findings, analyzed, skipped


FULL_EXCLUDED = (
    "docs/**", "notebooks/**", "lab/**", "results/**", "security-model/tests/**",
    "demo/**", "examples/demo-microservices/**", "examples/review-microservices/**",
    "vulnminer/report.py", "reports/**", "data/**",
)

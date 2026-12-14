"""Controles de autenticación y autorización (REQ-09, escenarios E02/E12).

Dos niveles:
1. los *fixtures* muestran los anti-patrones que el modelo debe detectar
   (decodificar sin verificar, acceso a objeto sin propiedad, TLS desactivado);
2. el **producto** (escáner, scripts y política) no debe contener ninguno de
   esos anti-patrones: quien vigila la seguridad tiene que estar limpio.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
DEMO = ROOT / "examples" / "demo-microservices"

PRODUCT_PATHS = [ROOT / "vulnminer", ROOT / "scripts", ROOT / "policy", ROOT / "security-model"]

FORBIDDEN = {
    "credencial incrustada": re.compile(r"(?i)(password|passwd|secret|api[_-]?key)\s*[:=]\s*[\"'][^\"']{6,}"),
    "token de Telegram incrustado": re.compile(r"\d{6,}:[A-Za-z0-9_-]{30,}"),
    "clave privada": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "verificación TLS desactivada": re.compile(r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]0"),
    "ejecución dinámica": re.compile(r"\beval\(|\bexec\(|shell\s*=\s*True"),
    "deserialización no segura": re.compile(r"pickle\.loads?\("),
}


def product_files() -> list[Path]:
    files = []
    for base in PRODUCT_PATHS:
        for path in base.rglob("*"):
            if not path.is_file() or path.suffix not in {".py", ".sh", ".yml", ".yaml", ".json", ".md"}:
                continue
            if "__pycache__" in path.parts or ".venv" in path.parts:
                continue
            # Los ficheros de prueba contienen a propósito credenciales de mentira.
            if path.name.startswith("test_") or "tests" in path.parts:
                continue
            files.append(path)
    return files


def test_product_code_contains_no_security_antipatterns():
    offenders = []
    for path in product_files():
        text = path.read_text(encoding="utf-8", errors="replace")
        for label, pattern in FORBIDDEN.items():
            if pattern.search(text):
                offenders.append(f"{path.relative_to(ROOT)}: {label}")
    assert not offenders, "anti-patrones en el producto:\n" + "\n".join(offenders)


def test_telegram_credentials_come_only_from_the_environment():
    notifier = (ROOT / "scripts" / "notify" / "telegram_notify.py").read_text(encoding="utf-8")
    assert 'os.environ.get("TELEGRAM_BOT_TOKEN", "")' in notifier
    assert "TELEGRAM_BOT_TOKEN=" not in notifier.replace("os.environ.get", "")


def test_no_environment_file_is_tracked():
    import subprocess

    tracked = subprocess.run(
        ["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True
    ).stdout.splitlines()
    leaked = [name for name in tracked if Path(name).name == ".env" or name.endswith(".pem")]
    assert not leaked, f"ficheros sensibles versionados: {leaked}"


def test_fixture_demonstrates_decoding_without_verification():
    """E02/A07: el fixture de usuario decodifica el token sin verificar la firma."""
    source = (DEMO / "user-service" / "src" / "users.js").read_text(encoding="utf-8")
    assert "jwt.decode(" in source
    assert "jwt.verify(" not in source


def test_fixture_demonstrates_missing_object_ownership_check():
    """E02/A01: el identificador llega a la persistencia sin control de propiedad."""
    source = (DEMO / "user-service" / "src" / "users.js").read_text(encoding="utf-8")
    assert "findById(" in source
    assert not re.search(r"(?i)(require_access|require_owner|checkOwnership)", source)


def test_secure_counterpart_exists_in_the_review_project():
    """El proyecto de revisión sí verifica firma y aplica la política de acceso."""
    catalog = (ROOT / "examples" / "review-microservices" / "catalog" / "app" / "catalog.py").read_text(encoding="utf-8")
    dashboard = (ROOT / "examples" / "review-microservices" / "dashboard" / "src" / "dashboard.ts").read_text(encoding="utf-8")
    assert "jwt.verify(" in catalog
    assert "require_access(" in dashboard


def test_gateway_fixture_keeps_debug_enabled_for_e012():
    source = (DEMO / "api-gateway" / "src" / "application.ts").read_text(encoding="utf-8")
    assert re.search(r"debug:\s*true", source)

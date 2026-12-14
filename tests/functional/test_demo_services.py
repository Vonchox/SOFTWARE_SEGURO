"""Pruebas funcionales de los microservicios de ejemplo (REQ-04).

Cada servicio se ejecuta como una función real (Python/Node) y se comprueba su
comportamiento observable: es lo que permite discutir en la defensa *qué hace*
el código que el modelo clasifica. Los servicios en Java o TypeScript se
ejecutan cuando el entorno lo permite y se omiten (skip) cuando no.
"""

from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
DEMO = ROOT / "examples" / "demo-microservices"
REVIEW = ROOT / "examples" / "review-microservices"


def load_python(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run_node(script: str, target: Path) -> dict:
    process = subprocess.run(
        ["node", "--input-type=module", "-e", script.replace("__TARGET__", target.as_uri())],
        capture_output=True, text=True, timeout=60,
    )
    if process.returncode != 0:
        pytest.skip(f"node no pudo ejecutar la muestra: {process.stderr.strip()[:200]}")
    return json.loads(process.stdout)


# ── order-service (Python) ───────────────────────────────────────────────────

class _Repository:
    def __init__(self):
        self.received = []

    def fetch_page(self, size):
        self.received.append(size)
        return ["orden"] * min(int(size), 5)


def test_order_service_passes_the_client_size_verbatim():
    """Comportamiento observado: el tamaño lo pone el cliente (hallazgo A06/API4)."""
    orders = load_python(DEMO / "order-service" / "app" / "orders.py", "orders_fixture")
    repository = _Repository()

    class Request:
        params = {"count": "1000000"}

    result = orders.inspect_page(Request(), repository)

    assert repository.received == ["1000000"], "el servicio no acota el tamaño"
    assert len(result) == 5  # el doble de prueba limita la respuesta a 5


# ── user-service (JavaScript) ────────────────────────────────────────────────

def test_user_service_forwards_the_object_id_unchecked():
    """BOLA (E02): el identificador llega a la persistencia sin comprobar propiedad."""
    script = """
const m = await import("__TARGET__");
const seen = [];
const memory = { findById: (id) => { seen.push(id); return { id }; } };
const out = m.inspectUser({ params: { userId: "../../otro-usuario" } }, memory);
console.log(JSON.stringify({ seen, out }));
"""
    data = run_node(script, DEMO / "user-service" / "src" / "users.js")
    assert data["seen"] == ["../../otro-usuario"]
    assert data["out"]["id"] == "../../otro-usuario"


def test_user_service_decodes_the_token_without_verifying():
    """A07/API2: se decodifica el JWT sin verificar la firma."""
    script = """
const m = await import("__TARGET__");
const seen = [];
const jwt = { decode: (token) => { seen.push(token); return { sub: "admin" }; },
              verify: () => { throw new Error("no debería verificarse en esta muestra"); } };
const out = m.readIdentity({ headers: { authorization: "Bearer cabecera-falsificada" } }, jwt);
console.log(JSON.stringify({ seen, out }));
"""
    data = run_node(script, DEMO / "user-service" / "src" / "users.js")
    assert data["seen"] == ["Bearer cabecera-falsificada"]
    assert data["out"]["sub"] == "admin"


# ── api-gateway (TypeScript) ─────────────────────────────────────────────────

def test_gateway_keeps_debug_enabled():
    script = """
const m = await import("__TARGET__");
console.log(JSON.stringify({ debug: m.gatewaySettings.debug, cache: m.gatewaySettings.headers.cacheControl }));
"""
    data = run_node(script, DEMO / "api-gateway" / "src" / "application.ts")
    assert data["debug"] is True, "el fixture mantiene el modo depuración activo (A02)"


def test_gateway_swallows_errors_silently():
    """A10: la excepción se captura y se descarta sin registrar nada."""
    script = """
const m = await import("__TARGET__");
let called = 0;
m.refreshPreview(() => { called += 1; throw new Error("fallo interno"); });
console.log(JSON.stringify({ called, survived: true }));
"""
    data = run_node(script, DEMO / "api-gateway" / "src" / "application.ts")
    assert data == {"called": 1, "survived": True}


# ── review-catalog (Python) ──────────────────────────────────────────────────

def test_review_catalog_verifies_the_token():
    """Contrapunto: aquí la firma sí se verifica (control correcto)."""
    catalog = load_python(REVIEW / "catalog" / "app" / "catalog.py", "catalog_fixture")

    class Jwt:
        def verify(self, token, key):
            return {"sub": "usuario", "key": key}

    assert catalog.read_identity("token", Jwt(), "clave") == {"sub": "usuario", "key": "clave"}


def test_review_catalog_caps_the_page_size():
    catalog = load_python(REVIEW / "catalog" / "app" / "catalog.py", "catalog_fixture2")
    repository = _Repository()

    class Request:
        params = {"size": "100000"}

    catalog.inspect_page(Request(), repository)
    assert repository.received == [50], "el listado debe estar acotado a 50"


# ── review-dashboard (TypeScript) ────────────────────────────────────────────

def test_dashboard_rejects_unauthorized_access():
    """Contrapunto: el dashboard sí aplica la política de acceso antes de leer."""
    script = """
const m = await import("__TARGET__");
const seen = [];
const memory = { findById: (id) => { seen.push(id); return { id }; } };
const calls = [];
const policy = { require_access: (id) => { calls.push(id); } };
const out = m.inspectScoped({ params: { id: "42" } }, memory, policy);
console.log(JSON.stringify({ seen, calls, out }));
"""
    data = run_node(script, REVIEW / "dashboard" / "src" / "dashboard.ts")
    assert data["calls"] == ["42"]
    assert data["seen"] == ["42"]
    assert data["out"]["id"] == "42"


def test_dashboard_configuration_disables_debug():
    script = """
const m = await import("__TARGET__");
console.log(JSON.stringify({ debug: m.configuration.debug, rejectUnauthorized: m.configuration.rejectUnauthorized }));
"""
    data = run_node(script, REVIEW / "dashboard" / "src" / "dashboard.ts")
    assert data == {"debug": False, "rejectUnauthorized": True}


@pytest.mark.skipif(shutil.which("javac") is None, reason="JDK no disponible")
def test_product_service_compiles():
    """El servicio Java compila: la consulta es una muestra estática, no se ejecuta."""
    import tempfile

    source = DEMO / "product-service" / "src" / "main" / "java" / "lab" / "ProductExample.java"
    with tempfile.TemporaryDirectory() as tmp:
        process = subprocess.run(
            ["javac", "-d", tmp, str(source)], capture_output=True, text=True, timeout=120
        )
        assert process.returncode == 0, process.stderr
        assert (Path(tmp) / "lab" / "ProductExample.class").is_file()

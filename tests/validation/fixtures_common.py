"""Fixtures sintéticos compartidos por los escenarios de validación."""
import copy
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ORG = json.loads((ROOT / "templates" / "org-baseline.json").read_text(encoding="utf-8"))
PII = ORG["PII"]  # criterios de PII del operador (patrones validados, palabras clave de campo)
RUT_OK = "11.111.111-1"  # RUT sintético con dígito verificador válido

OPENAPI = {
    "openapi": "3.0.0",
    "info": {"title": "api", "version": "1"},
    "paths": {"/users": {"post": {
        "requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/User"}}}},
        "responses": {"201": {"description": "ok", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/User"}}}}},
    }}},
    "components": {"schemas": {"User": {"type": "object", "properties": {"email": {"type": "string"}, "name": {"type": "string"}}}}},
}


def openapi_with(**props) -> dict:
    d = copy.deepcopy(OPENAPI)
    d["components"]["schemas"]["User"]["properties"].update(props)
    return d


def inv(field, direction, **kw):
    d = {"component": "openapi", "operation": "POST /users", "direction": direction, "field_path": field,
         "type": "string", "classification": "personal", "purpose": "P1", "owner": "team"}
    d.update(kw)
    return d


FULL_INV = [inv(f, d) for f in ("email", "name") for d in ("in", "out")]

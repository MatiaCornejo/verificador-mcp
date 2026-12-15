"""Extracción de campos desde JSON Schema y OpenAPI con localizador (SPEC §10)."""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Iterator, Optional

import yaml


@dataclass(frozen=True)
class FieldObs:
    component: str
    operation: str
    direction: str  # in | out | data
    field_path: str
    type: str
    locator: str

    @property
    def key(self) -> tuple[str, str, str, str]:
        return (self.component, self.operation, self.direction, self.field_path)


def parse_doc(name: str, data: bytes) -> Optional[Any]:
    try:
        text = data.decode("utf-8")
        if name.lower().endswith((".yaml", ".yml")):
            return yaml.safe_load(text)
        return json.loads(text)
    except (UnicodeDecodeError, ValueError, yaml.YAMLError):
        return None


def _resolve(doc: dict, ref: str) -> Optional[dict]:
    if not ref.startswith("#/"):
        return None  # sólo referencias locales; no se sigue nada externo
    node: Any = doc
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node if isinstance(node, dict) else None


def walk_schema(doc: dict, schema: Any, prefix: str = "", depth: int = 0, seen: Optional[set] = None) -> Iterator[tuple[str, str]]:
    """Genera (field_path, type) para cada propiedad alcanzable."""
    if not isinstance(schema, dict) or depth > 12:
        return
    seen = seen or set()
    if "$ref" in schema:
        ref = schema["$ref"]
        if ref in seen:
            return
        target = _resolve(doc, ref)
        if target is not None:
            yield from walk_schema(doc, target, prefix, depth + 1, seen | {ref})
        return
    for key in ("allOf", "oneOf", "anyOf"):
        for sub in schema.get(key, []) or []:
            yield from walk_schema(doc, sub, prefix, depth + 1, seen)
    if schema.get("type") == "array" or "items" in schema:
        yield from walk_schema(doc, schema.get("items"), prefix + "[]" if prefix else "[]", depth + 1, seen)
    props = schema.get("properties")
    for name, sub in (props.items() if isinstance(props, dict) else ()):
        path = f"{prefix}.{name}" if prefix else name
        t = sub.get("type", "ref" if "$ref" in sub else "object") if isinstance(sub, dict) else "any"
        if isinstance(sub, dict) and "$ref" in sub:
            target = _resolve(doc, sub["$ref"]) or {}
            t = target.get("type", "object")
        yield path, str(t)
        yield from walk_schema(doc, sub, path, depth + 1, seen)


def fields_from_doc(rel: str, doc: Any, component: str) -> list[FieldObs]:
    out: list[FieldObs] = []
    if not isinstance(doc, dict):
        return out
    if "openapi" in doc or "swagger" in doc:
        for path, item in (doc.get("paths") or {}).items():
            if not isinstance(item, dict):
                continue
            for method, op in item.items():
                if method.lower() not in {"get", "post", "put", "patch", "delete"} or not isinstance(op, dict):
                    continue
                opname = f"{method.upper()} {path}"
                base = f"{rel}#/paths/{path}/{method}"
                for prm in op.get("parameters") or []:
                    if isinstance(prm, dict) and "$ref" in prm:
                        prm = _resolve(doc, prm["$ref"]) or {}
                    if isinstance(prm, dict) and prm.get("name"):
                        sch = prm.get("schema") or {}
                        out.append(FieldObs(component, opname, "in", f"param:{prm['name']}", str(sch.get("type", "string")), base + "/parameters"))
                body = (op.get("requestBody") or {})
                if "$ref" in body:
                    body = _resolve(doc, body["$ref"]) or {}
                for ctype, media in (body.get("content") or {}).items():
                    for fp, t in walk_schema(doc, (media or {}).get("schema")):
                        out.append(FieldObs(component, opname, "in", fp, t, base + "/requestBody"))
                for code, resp in (op.get("responses") or {}).items():
                    if not str(code).startswith("2"):
                        continue
                    if isinstance(resp, dict) and "$ref" in resp:
                        resp = _resolve(doc, resp["$ref"]) or {}
                    for ctype, media in ((resp or {}).get("content") or {}).items():
                        for fp, t in walk_schema(doc, (media or {}).get("schema")):
                            out.append(FieldObs(component, opname, "out", fp, t, base + f"/responses/{code}"))
    elif "properties" in doc or "$schema" in doc or doc.get("type") == "object":
        for fp, t in walk_schema(doc, doc):
            out.append(FieldObs(component, "schema", "data", fp, t, rel + "#"))
    return out

"""Evaluadores compartidos por los checks basados en casos aportados."""
from __future__ import annotations

from typing import Optional

from ..contracts import CaseStatus as S

EFFECT_KEYS = ("db_writes", "queue_messages", "external_calls", "exports")


def effects_total(effects: Optional[dict]) -> Optional[int]:
    """None si no se observaron efectos (no se puede afirmar ausencia)."""
    if not isinstance(effects, dict) or not all(k in effects for k in EFFECT_KEYS):
        return None
    if any(type(effects[k]) is not int or effects[k] < 0 for k in EFFECT_KEYS):
        return None
    return sum(effects[k] for k in EFFECT_KEYS)


def eval_deny(obs: dict) -> tuple[S, str]:
    """Una operación que debía denegarse: 2xx, datos ajenos o cualquier efecto es fallo.

    Un 403 no basta: sin observación de efectos el caso queda inconcluso. Se admiten 401, 403 y 404; un 5xx
    (error del servidor) o un código ausente no demuestra que el control de acceso haya denegado.
    """
    code = obs.get("status_code")
    if isinstance(code, int) and 200 <= code < 300:
        return S.failed, f"la operación respondió {code} en vez de denegarse"
    if obs.get("foreign_data_returned"):
        return S.failed, "la respuesta contiene datos ajenos"
    effects = obs.get("effects")
    if isinstance(effects, dict) and any(type(effects.get(k)) is int and effects[k] > 0 for k in EFFECT_KEYS):
        return S.failed, f"respuesta {code} pero con efectos observados: {obs['effects']}"
    if effects_total(effects) is None:
        return S.inconclusive, f"respuesta {code} sin observación de efectos en DB/cola/exportación/proveedor"
    if type(code) is not int or code not in (401, 403, 404):
        return S.inconclusive, f"respuesta {code!r}: no es una denegación reconocida y no demuestra que el control de acceso actuó"
    return S.passed, f"denegado con {code} y sin efectos observados"


def absent(obs: dict, *keys: str) -> list[str]:
    """Claves que la observación aportada no trae (ausentes o `None`): una observación omitida no se interpreta como un valor favorable."""
    return [k for k in keys if obs.get(k) is None]


def as_int(v, default=None):
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


# --- esquema SQL declarado ----------------------------------------------------------
NONPERSONAL_CLASSES = {"tecnico", "técnico", "technical", "identificador", "identifier", "none", "no_personal", "no personal"}


def schema_sources(ctx) -> list[dict]:
    """Fuentes SQL: `schema_sources` del check o, si faltan, las `.sql` de `M01.data_sources` (mismo conjunto de evidencia)."""
    own = ctx.ref.get("schema_sources")
    if own:
        return list(own)
    return [s for s in ctx.global_ref.get("M01", {}).get("data_sources", []) if str(s.get("path", "")).lower().endswith(".sql")]


def load_schema(ctx):
    """(Schema | None, fuentes_ausentes, declaradas). El orden declarado es el orden de reproducción."""
    from ..readers.sqlschema import parse_schema

    srcs = schema_sources(ctx)
    data, missing = [], []
    for s in srcs:
        raw = ctx.read_source(s)
        if raw is None:
            missing.append(str(s.get("path", "")))
        else:
            data.append((str(s.get("source_id", s.get("path", ""))), str(s["path"]), raw, s.get("dialect")))
    return (parse_schema(data) if data else None), missing, bool(srcs)


def personal_tables(ctx, schema):
    """Tablas con datos personales: del inventario del operador (component=sql) o, sin él, de PII.field_keywords."""
    from ..readers import pii
    from ..readers.sqlschema import canon

    by: dict[str, set[str]] = {}
    for i in ctx.global_ref.get("M01", {}).get("inventory", []):
        if i.get("component") == "sql" and str(i.get("classification", "")).lower() not in NONPERSONAL_CLASSES:
            by.setdefault(canon(str(i.get("operation", ""))), set()).add(str(i.get("field_path", "")).lower())
    source = "inventario M01 (component=sql)"
    reg = ctx.pii_registry()
    if not by and not reg.keywords:
        return {}, "sin inventario SQL ni PII.field_keywords"
    if reg.keywords:
        source = source + " y PII.field_keywords" if by else "PII.field_keywords"
        classified = {(canon(str(i.get("operation", ""))), str(i.get("field_path", "")).lower())
                      for i in ctx.global_ref.get("M01", {}).get("inventory", [])
                      if i.get("component") == "sql" and i.get("classification")}
        for t in schema.tables.values():
            cols = {c for c in t.columns if (t.name, c) not in classified and pii.keyword_for(c, reg)}
            if cols:
                by.setdefault(t.name, set()).update(cols)
    return {t: c for t, c in by.items() if t in schema.tables}, source


# --- código ---------------------------------------------------------------------------
DEFAULT_AUTH_MARKERS = ("auth", "login", "jwt", "token", "session", "permission", "current_user", "guard", "protected", "bearer", "oauth",
                        "apikey", "api_key", "authorize", "role", "principal", "identity", "verify_token", "verifytoken", "verify_jwt", "verifyjwt", "verify_auth", "verify_session", "locals")
DEFAULT_SECRET_NAMES = ("password", "passwd", "secret", "token", "apikey", "api_key", "authorization", "cookie", "jwt", "credential")
DEFAULT_RECORD_NAMES = ("row", "rows", "record", "records", "data", "payload", "body", "request", "req", "form", "params", "kwargs", "args",
                        "item", "entity", "dto", "user", "patient", "customer", "profile", "session")


def org_value(ctx, check: str, key: str, default):
    """Valor del operador (org/proyecto) o, si falta, el genérico; devuelve (valor, es_del_operador)."""
    v = ctx.global_ref.get(check, {}).get(key)
    return (v, True) if v else (default, False)


def package_destinations(ctx) -> list[tuple[str, str, str]]:
    """(destino, paquete, localizador) de las dependencias/importaciones que el operador mapeó en `M10.sdk_table`."""
    table = {str(k).lower(): v for k, v in (ctx.global_ref.get("M10", {}).get("sdk_table") or {}).items()}
    if not table:
        return []
    from ..readers.code.observations import is_test_path

    seen, out = set(), []
    for p in ctx.code_model().packages:
        if is_test_path(p.locator):
            continue
        dest = table.get(p.name.lower())
        dests = tuple([dest] if isinstance(dest, str) else list(dest or ()))
        if dests and (dests, p.name) not in seen:
            seen.add((dests, p.name))
            for d in dests:
                out.append((d, p.name, p.locator))
    return out


def operator_sdk_table(ctx) -> bool:
    """Si el operador declaró `M10.sdk_table`, sustituye a la tabla incluida de SDK conocidos."""
    return bool(ctx.global_ref.get("M10", {}).get("sdk_table"))


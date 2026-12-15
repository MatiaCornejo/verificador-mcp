"""Paquete de patrones Python (biblioteca estándar `ast`; nunca ejecuta el código examinado).

Reconoce modelos de datos (Pydantic/SQLModel/dataclass/TypedDict/NamedTuple/SQLAlchemy/Django), rutas
(FastAPI/Starlette, Flask, Blueprint) con sus dependencias y decoradores, llamadas de logging e importaciones."""
from __future__ import annotations

import ast
import sys
from typing import Iterator

from .observations import Dto, LogCall, Package, Route
from .registry import register

HTTP = {"get", "post", "put", "patch", "delete", "options", "head"}
LOG_LEVELS = {"debug", "info", "warning", "warn", "error", "exception", "critical", "fatal", "log"}
MODEL_BASES = {"BaseModel": "pydantic", "SQLModel": "sqlmodel", "TypedDict": "typeddict", "NamedTuple": "namedtuple", "Model": "django-orm",
               "Base": "sqlalchemy", "DeclarativeBase": "sqlalchemy"}
FIELD_CALLS = {"Column", "mapped_column", "Field", "relationship"}
SKIP_FIELDS = {"model_config", "Config", "__tablename__", "__table_args__", "__slots__"}
DEPEND_FUNCS = {"Depends", "Security"}


def _name(node: ast.AST) -> str:
    try:
        return ast.unparse(node)
    except Exception:  # pragma: no cover
        return ""


def _tail(name: str) -> str:
    return name.rsplit(".", 1)[-1]


def _depends(node: ast.AST) -> Iterator[str]:
    """Nombres de las funciones usadas en Depends(...)/Security(...) dentro de `node`."""
    for n in ast.walk(node):
        if isinstance(n, ast.Call) and _tail(_name(n.func)) in DEPEND_FUNCS and n.args:
            yield _name(n.args[0])


def _model_kind(cls: ast.ClassDef) -> str | None:
    for b in cls.bases:
        t = _tail(_name(b))
        if t in MODEL_BASES:
            return MODEL_BASES[t]
        if t.endswith("Model") and t not in ("Model",):
            return "pydantic"  # BaseModel derivado: ApiModel, CamelModel…
    for d in cls.decorator_list:
        if _tail(_name(d.func if isinstance(d, ast.Call) else d)) == "dataclass":
            return "dataclass"
    return None


def _fields(cls: ast.ClassDef) -> Iterator[tuple[str, str, int]]:
    for st in cls.body:
        if isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name) and st.target.id not in SKIP_FIELDS and not st.target.id.startswith("_"):
            yield st.target.id, _name(st.annotation), st.lineno
        elif isinstance(st, ast.Assign) and isinstance(st.value, ast.Call):
            fn = _tail(_name(st.value.func))
            if fn in FIELD_CALLS or fn.endswith("Field"):
                for t in st.targets:
                    if isinstance(t, ast.Name) and t.id not in SKIP_FIELDS and not t.id.startswith("_"):
                        yield t.id, fn, st.lineno


def _route_of(dec: ast.AST) -> tuple[str, str] | None:
    if not isinstance(dec, ast.Call) or not isinstance(dec.func, ast.Attribute):
        return None
    attr = dec.func.attr
    first = dec.args[0] if dec.args else None
    path = first.value if isinstance(first, ast.Constant) and isinstance(first.value, str) else None
    if path is None:
        for kw in dec.keywords:
            if kw.arg == "path" and isinstance(kw.value, ast.Constant):
                path = str(kw.value.value)
    if path is None:
        return None
    if attr in HTTP:
        return attr.upper(), path
    if attr in ("route", "api_route", "websocket"):
        methods = ["GET"]
        for kw in dec.keywords:
            if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple)):
                methods = [str(e.value).upper() for e in kw.value.elts if isinstance(e, ast.Constant)] or methods
        return "/".join(methods), path
    return None


def _literal_log_calls(tree):
    known = set()
    for scope in ast.walk(tree):
        body = getattr(scope, "body", None)
        if not isinstance(body, list):
            continue
        for previous, current in zip(body, body[1:]):
            if not (isinstance(previous, ast.Assign) and len(previous.targets) == 1
                    and isinstance(previous.targets[0], ast.Name)
                    and isinstance(previous.value, ast.Constant)
                    and previous.value.value in (None, False, True)
                    and isinstance(current, ast.Expr) and isinstance(current.value, ast.Call)):
                continue
            call = current.value
            if (len(call.args) == 1 and not call.keywords and isinstance(call.args[0], ast.Name)
                    and call.args[0].id == previous.targets[0].id):
                known.add(call)
    return known


def _log_names(call: ast.Call) -> tuple[tuple[str, ...], tuple[str, ...]]:
    names, whole = [], []

    def visit(n: ast.AST, top: bool) -> None:
        if isinstance(n, ast.Name):
            names.append(n.id)
            if top:
                whole.append(n.id)
        elif isinstance(n, ast.Attribute):
            names.append(n.attr)
            visit(n.value, False)
        elif isinstance(n, ast.Subscript):
            if isinstance(n.slice, ast.Constant) and isinstance(n.slice.value, str):
                names.append(n.slice.value)
            visit(n.value, False)
        elif isinstance(n, ast.JoinedStr):
            for v in n.values:
                if isinstance(v, ast.FormattedValue):
                    visit(v.value, True)
        elif isinstance(n, ast.Call):
            fn = _tail(_name(n.func))
            if fn in ("str", "repr", "dict", "vars", "format", "json", "dumps") and n.args:
                for a in n.args:
                    visit(a, True)
            else:
                visit(n.func, False)
                for a in n.args:
                    visit(a, False)
        elif isinstance(n, ast.BinOp):
            visit(n.left, False)
            visit(n.right, True)
        elif isinstance(n, (ast.Tuple, ast.List, ast.Dict, ast.Set)):
            for e in (n.values if isinstance(n, ast.Dict) else n.elts):
                if e is not None:
                    visit(e, False)
            if isinstance(n, ast.Dict):
                for k in n.keys:
                    if isinstance(k, ast.Constant) and isinstance(k.value, str):
                        names.append(k.value)

    for a in call.args:
        visit(a, True)
    for kw in call.keywords:
        if kw.arg:
            names.append(kw.arg)
        visit(kw.value, False)
    return tuple(dict.fromkeys(names)), tuple(dict.fromkeys(whole))


class PythonPack:
    name = "python"
    extensions = (".py",)
    filenames: tuple[str, ...] = ()
    recognizes = (
        "modelos: Pydantic/SQLModel/dataclass/TypedDict/NamedTuple/SQLAlchemy/Django (campos con tipo)",
        "rutas: decoradores FastAPI/Starlette (get/post/…), Flask/Blueprint (route); dependencias Depends/Security y decoradores como marcadores",
        "logging: print y llamadas logger.<nivel>/log.<nivel> con los identificadores de los argumentos",
        "importaciones de paquetes",
    )

    def extract(self, path: str, data: bytes):
        try:
            tree = ast.parse(data.decode("utf-8", "replace"))
        except (SyntaxError, ValueError, RecursionError):
            return None
        obs: list = []
        router_deps: dict[str, tuple[str, ...]] = {}
        router_prefix: dict[str, str] = {}
        for n in ast.walk(tree):
            if isinstance(n, ast.Assign) and isinstance(n.value, ast.Call) and _tail(_name(n.value.func)) in ("APIRouter", "FastAPI", "Blueprint", "Router"):
                deps = tuple(_depends(n.value))
                prefix = next((kw.value.value for kw in n.value.keywords if kw.arg in ("prefix", "url_prefix") and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str)), "")
                for t in n.targets:
                    if isinstance(t, ast.Name):
                        if deps:
                            router_deps[t.id] = deps
                        if prefix:
                            router_prefix[t.id] = prefix.rstrip("/")
        literal_logs = _literal_log_calls(tree)
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                obs += [Package("pypi", a.name.split(".")[0], f"{path}:{n.lineno}") for a in n.names if a.name.split(".")[0] not in sys.stdlib_module_names]
            elif isinstance(n, ast.ImportFrom) and n.module and n.level == 0 and n.module.split(".")[0] not in sys.stdlib_module_names:
                obs.append(Package("pypi", n.module.split(".")[0], f"{path}:{n.lineno}"))
            elif isinstance(n, ast.ClassDef):
                kind = _model_kind(n)
                if kind:
                    obs += [Dto(n.name, f, t, f"{path}:{ln}", kind) for f, t, ln in _fields(n)]
            elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for dec in n.decorator_list:
                    route = _route_of(dec)
                    if not route:
                        continue
                    markers: list[str] = []
                    markers += list(_depends(dec))
                    markers += list(_depends(n.args))
                    for a in list(n.args.args) + list(n.args.kwonlyargs):
                        if a.annotation is not None:
                            markers += list(_depends(a.annotation))
                    markers += [_name(d.func if isinstance(d, ast.Call) else d) for d in n.decorator_list if d is not dec]
                    owner = _name(dec.func.value) if isinstance(dec.func, ast.Attribute) else ""
                    markers += list(router_deps.get(owner, ()))
                    full = router_prefix.get(owner, "") + route[1] if route[1].startswith("/") or not route[1] else router_prefix.get(owner, "") + "/" + route[1]
                    obs.append(Route(route[0], full or "/", tuple(dict.fromkeys(m for m in markers if m)), f"{path}:{n.lineno}", "python-web"))
            elif isinstance(n, ast.Call):
                callee = _name(n.func)
                tail = _tail(callee)
                is_print = isinstance(n.func, ast.Name) and n.func.id == "print"
                recv = _name(n.func.value).lower() if isinstance(n.func, ast.Attribute) else ""
                if is_print or (tail in LOG_LEVELS and ("log" in recv)):
                    names, whole = ((), ()) if n in literal_logs else _log_names(n)
                    obs.append(LogCall(callee, names, whole, f"{path}:{n.lineno}", "python"))
        return obs


register(PythonPack())

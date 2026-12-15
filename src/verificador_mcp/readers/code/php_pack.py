"""Paquete de patrones PHP (gramática tree-sitter empaquetada; sólo se parsea, no se ejecuta).

Reconoce rutas Laravel (`Route::get/post/...`, encadenadas con `middleware`/`prefix` y agrupadas con `group`), controladores con
`$this->middleware(...)`, modelos (propiedades tipadas, promoción en el constructor, `$fillable`) y logging (`Log::info`, `error_log`, `$logger->info`…)."""
from __future__ import annotations

import tree_sitter as ts
import tree_sitter_php as _php

from .observations import Dto, GlobalGuard, LogCall, Route
from .registry import register

HTTP = {"get", "post", "put", "patch", "delete", "options", "head", "any"}
LOG_LEVELS = {"emergency", "alert", "critical", "error", "warning", "notice", "info", "debug", "log"}
LOG_FUNCS = {"error_log", "logger", "dd", "dump", "var_dump", "print_r", "var_export"}
ELOQUENT_CONFIG = {"fillable", "guarded", "hidden", "visible", "casts", "table", "primarykey", "with", "appends", "dates", "connection", "timestamps", "incrementing", "keytype", "dispatchesevents", "touches"}
_LANG: list[ts.Language] = []


def _lang() -> ts.Language:
    if not _LANG:
        _LANG.append(ts.Language(_php.language_php()))
    return _LANG[0]


def _text(n) -> str:
    return n.text.decode("utf-8", "replace") if n is not None else ""


def _walk(n):
    stack = [n]
    while stack:
        cur = stack.pop()
        yield cur
        stack.extend(reversed(cur.children))


def _str(n) -> str | None:
    if n is None or n.type not in ("string", "encapsed_string"):
        return None
    return "".join(_text(c) for c in n.children if c.type in ("string_content", "string_value", "escape_sequence"))


def _args(call) -> list:
    a = call.child_by_field_name("arguments")
    out = []
    for c in (a.children if a is not None else []):
        if c.type == "argument":
            named = [x for x in c.children if x.is_named and x.type != "name" or x.type == "name" and c.child_count == 1]
            out.append(named[-1] if named else c)
    return out


def _strings(n) -> list[str]:
    """Todas las cadenas literales de un argumento (p. ej. `['auth', 'verified']`)."""
    return [s for x in _walk(n) if x.type == "string" and (s := _str(x))]


def _chain(call) -> tuple[bool, list[tuple[str, object]]]:
    """(¿arranca en `Route::`?, [(método, nodo de llamada)] desde la raíz hacia afuera)."""
    items, cur = [], call
    while cur is not None and cur.type in ("member_call_expression", "scoped_call_expression"):
        name = _text(cur.child_by_field_name("name"))
        items.append((name, cur))
        if cur.type == "scoped_call_expression":
            return _text(cur.child_by_field_name("scope")) == "Route", list(reversed(items))
        cur = cur.child_by_field_name("object")
    return False, []


def _group_array(arg) -> tuple[list[str], str]:
    """`Route::group(['middleware' => 'auth', 'prefix' => 'api'], …)` → (middleware, prefix)."""
    mw, prefix = [], ""
    if arg is not None and arg.type == "array_creation_expression":
        for el in arg.children:
            kids = [k for k in el.children if k.is_named]
            if len(kids) == 2 and _str(kids[0]) == "middleware":
                mw += _strings(kids[1])
            elif len(kids) == 2 and _str(kids[0]) == "prefix":
                prefix = _str(kids[1]) or ""
    return mw, prefix


def _join(prefix: str, path: str) -> str:
    return ("/" + "/".join(p.strip("/") for p in (prefix, path) if p.strip("/"))) if (prefix.strip("/") or path.strip("/")) else "/"


class PhpPack:
    name = "php"
    extensions = (".php",)
    filenames: tuple[str, ...] = ()
    recognizes = (
        "modelos: propiedades tipadas, promoción en el constructor y `$fillable` de Eloquent",
        "rutas: Laravel `Route::get/post/put/patch/delete/any/match/resource` con `middleware`/`prefix` encadenados o en `Route::group`; `$this->middleware(...)` de controladores",
        "logging: `Log::<nivel>`, `error_log`, `logger`, `dd`/`dump`/`var_dump`/`print_r` y `$logger-><nivel>` con las propiedades y claves de los argumentos",
    )

    def extract(self, path: str, data: bytes) -> list | None:
        tree = ts.Parser(_lang()).parse(data)
        obs: list = []
        self._routes(tree.root_node, path, (), "", obs)
        for n in _walk(tree.root_node):
            loc = f"{path}:{n.start_point[0] + 1}"
            if n.type == "class_declaration":
                obs += self._model(n, path)
            elif n.type == "member_call_expression" and _text(n.child_by_field_name("object")) == "$this" and _text(n.child_by_field_name("name")) == "middleware":
                obs += [GlobalGuard(m, loc, "laravel") for m in dict.fromkeys(s for a in _args(n) for s in _strings(a))]
            call = self._log(n)
            if call:
                names, whole = self._log_names(n)
                obs.append(LogCall(call, names, whole, loc, "php"))
        return obs

    # -- rutas ------------------------------------------------------------------------------------------------
    def _routes(self, n, path: str, markers: tuple, prefix: str, obs: list) -> None:
        if n.type in ("member_call_expression", "scoped_call_expression"):
            rooted, chain = _chain(n)
            if rooted and chain:
                self._route_chain(n, chain, path, markers, prefix, obs)
                return
        for c in n.children:
            self._routes(c, path, markers, prefix, obs)

    def _route_chain(self, call, chain, path: str, markers: tuple, prefix: str, obs: list) -> None:
        mw, pre = list(markers), prefix
        for name, node in chain[:-1]:
            if name == "middleware":
                mw += [s for a in _args(node) for s in _strings(a)]
            elif name == "prefix":
                pre = _join(pre, next((_str(a) or "" for a in _args(node)), ""))
        last_name, last = chain[-1]
        args = _args(last)
        loc = f"{path}:{call.start_point[0] + 1}"
        low = last_name.lower()
        if low in HTTP and args:
            obs.append(Route(low.upper() if low != "any" else "ANY", _join(pre, _str(args[0]) or ""), tuple(dict.fromkeys(mw)), loc, "laravel"))
        elif low == "match" and len(args) >= 2:
            obs.append(Route("/".join(s.upper() for s in _strings(args[0])) or "ANY", _join(pre, _str(args[1]) or ""), tuple(dict.fromkeys(mw)), loc, "laravel"))
        elif low in ("resource", "apiresource") and args:
            obs.append(Route("ANY", _join(pre, _str(args[0]) or ""), tuple(dict.fromkeys(mw)), loc, "laravel"))
        elif low == "group" and args:
            gmw, gpre = _group_array(args[0]) if args[0].type == "array_creation_expression" else ([], "")
            body = next((a for a in reversed(args) if a.type in ("anonymous_function", "arrow_function")), None)
            if body is not None:
                self._routes(body, path, tuple(dict.fromkeys(mw + gmw)), _join(pre, gpre), obs)
            return
        for a in args:  # cierres anidados dentro de otras llamadas
            if a.type in ("anonymous_function", "arrow_function"):
                self._routes(a, path, tuple(mw), pre, obs)

    # -- modelos ----------------------------------------------------------------------------------------------
    def _model(self, cls, path: str) -> list:
        name, out = _text(cls.child_by_field_name("name")), []
        for n in _walk(cls):
            loc = f"{path}:{n.start_point[0] + 1}"
            if n.type == "property_declaration":
                if any(_text(c) == "static" for c in n.children if c.type == "static_modifier"):
                    continue
                typ = next((_text(c) for c in n.children if c.type in ("primitive_type", "named_type", "optional_type", "union_type", "qualified_name")), "mixed")
                for el in (c for c in n.children if c.type == "property_element"):
                    var = el.child_by_field_name("name") or next((c for c in el.children if c.type == "variable_name"), None)
                    fname = _text(var).lstrip("$")
                    if fname.lower() == "fillable":
                        out += [Dto(name, s, "string", loc, "laravel-fillable") for s in _strings(el)]
                    elif fname.lower() not in ELOQUENT_CONFIG:
                        out.append(Dto(name, fname, typ, loc, "php-class"))
            elif n.type == "property_promotion_parameter":
                var = next((c for c in n.children if c.type == "variable_name"), None)
                typ = next((_text(c) for c in n.children if c.type in ("primitive_type", "named_type", "optional_type", "union_type")), "mixed")
                if var is not None:
                    out.append(Dto(name, _text(var).lstrip("$"), typ, loc, "php-class"))
        return out

    # -- logging ----------------------------------------------------------------------------------------------
    def _log(self, n) -> str:
        if n.type == "scoped_call_expression" and _text(n.child_by_field_name("scope")) in ("Log", "Logger") and _text(n.child_by_field_name("name")).lower() in LOG_LEVELS:
            return f"Log::{_text(n.child_by_field_name('name'))}"
        if n.type == "function_call_expression":
            fn = _text(n.child_by_field_name("function"))
            if fn.lower() in LOG_FUNCS:
                return fn
        if n.type == "member_call_expression" and _text(n.child_by_field_name("name")).lower() in LOG_LEVELS and "log" in _text(n.child_by_field_name("object")).lower():
            return f"{_text(n.child_by_field_name('object'))}->{_text(n.child_by_field_name('name'))}"
        return ""

    def _log_names(self, call) -> tuple[tuple[str, ...], tuple[str, ...]]:
        names, whole = [], []
        a = call.child_by_field_name("arguments")
        for n in _walk(a) if a is not None else []:
            if n.type == "member_access_expression":
                nm = n.child_by_field_name("name")
                if nm is not None:
                    names.append(_text(nm))
            elif n.type == "variable_name":
                parent = n.parent
                names.append(_text(n).lstrip("$"))
                if parent is not None and parent.type in ("argument", "array_element_initializer"):
                    whole.append(_text(n).lstrip("$"))
            elif n.type == "array_element_initializer":
                kids = [k for k in n.children if k.is_named]
                if len(kids) == 2 and (key := _str(kids[0])):
                    names.append(key)
        return tuple(dict.fromkeys(names)), tuple(dict.fromkeys(whole))


register(PhpPack())

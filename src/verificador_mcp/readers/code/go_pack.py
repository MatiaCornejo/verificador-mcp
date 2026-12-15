"""Paquete de patrones Go (gramática tree-sitter empaquetada; sólo se parsea, no se ejecuta).

Reconoce rutas gin/echo/fiber/chi/net-http (`r.GET("/x", mw, handler)`, `Group` con prefijo y middleware, `Use`), structs con sus campos
(etiqueta `json` si existe), logging (`log`, `slog`, `zap`, `logrus`, `fmt.Print*`) e importaciones de módulos."""
from __future__ import annotations

import re

import tree_sitter as ts
import tree_sitter_go as _go

from .observations import Dto, GlobalGuard, LogCall, Package, Route
from .registry import register

HTTP = {"get", "post", "put", "patch", "delete", "options", "head", "any", "handle", "handlefunc"}
LOG_METHODS = re.compile(r"^(print|println|printf|fatal|fatalf|fatalln|panic|panicf|panicln|info|infof|infow|infoln|debug|debugf|debugw|warn|warnf|warning|warningf|error|errorf|errorw|trace|tracef|log)$", re.I)
LOG_RECEIVERS = ("log", "slog", "zap", "logrus", "klog", "sugar", "logger", "l")
KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_LANG: list[ts.Language] = []


def _lang() -> ts.Language:
    if not _LANG:
        _LANG.append(ts.Language(_go.language()))
    return _LANG[0]


def _text(n) -> str:
    return n.text.decode("utf-8", "replace") if n is not None else ""


def _walk(n):
    stack = [n]
    while stack:
        cur = stack.pop()
        yield cur
        stack.extend(reversed(cur.children))


def _lit(n) -> str | None:
    if n is None or n.type not in ("interpreted_string_literal", "raw_string_literal"):
        return None
    return _text(n)[1:-1]


def _args(call) -> list:
    a = call.child_by_field_name("arguments")
    return [c for c in (a.children if a is not None else []) if c.is_named]


def _callee(n) -> str:
    """Nombre legible de un middleware: `authRequired()` → authRequired; `middleware.JWT(x)` → middleware.JWT; `mw` → mw."""
    if n.type == "call_expression":
        return _text(n.child_by_field_name("function"))
    return _text(n)


def _join(prefix: str, path: str) -> str:
    return ("/" + "/".join(p.strip("/") for p in (prefix, path) if p.strip("/"))) if (prefix.strip("/") or path.strip("/")) else "/"


class GoPack:
    name = "go"
    extensions = (".go",)
    filenames: tuple[str, ...] = ()
    recognizes = (
        "modelos: structs con campos (nombre de la etiqueta `json` si existe)",
        "rutas: gin/echo/fiber/chi (`GET/Get/POST…`), net/http (`Handle`/`HandleFunc`), `Group` con prefijo y middleware, `Use` como guarda global",
        "logging: `log.*`, `slog.*`, `zap`/`logrus` y `fmt.Print*` con los campos y claves de los argumentos",
        "importaciones de módulos (no estándar)",
    )

    def extract(self, path: str, data: bytes) -> list | None:
        tree = ts.Parser(_lang()).parse(data)
        obs: list = []
        groups: dict[str, tuple[str, tuple]] = {}   # variable → (prefijo, middleware)
        for n in _walk(tree.root_node):     # orden de documento: las declaraciones preceden a su uso
            loc = f"{path}:{n.start_point[0] + 1}"
            if n.type == "import_spec":
                mod = _lit(next((c for c in n.children if c.type.endswith("string_literal")), None)) or ""
                if "." in mod.split("/")[0]:
                    obs.append(Package("go", mod, loc))
            elif n.type == "type_spec" and any(c.type == "struct_type" for c in n.children):
                obs += self._struct(n, path)
            elif n.type in ("short_var_declaration", "assignment_statement"):
                self._group_decl(n, groups)
            elif n.type == "call_expression":
                self._call(n, path, loc, groups, obs)
        return obs

    # -- rutas y grupos ---------------------------------------------------------------------------------------
    def _group_decl(self, n, groups: dict) -> None:
        left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
        if left is None or right is None:
            return
        lhs = [c for c in left.children if c.is_named]
        rhs = [c for c in right.children if c.is_named]
        for var, val in zip(lhs, rhs):
            if val.type != "call_expression":
                continue
            fn = val.child_by_field_name("function")
            if fn is not None and fn.type == "selector_expression" and _text(fn.child_by_field_name("field")).lower() == "group":
                base = groups.get(_text(fn.child_by_field_name("operand")), ("", ()))
                args = _args(val)
                path = _lit(args[0]) if args else ""
                groups[_text(var)] = (_join(base[0], path or ""), base[1] + tuple(_callee(a) for a in args[1:]))

    def _call(self, call, path: str, loc: str, groups: dict, obs: list) -> None:
        fn = call.child_by_field_name("function")
        if fn is None or fn.type != "selector_expression":
            return
        recv, method = fn.child_by_field_name("operand"), _text(fn.child_by_field_name("field"))
        recv_t, low, args = _text(recv), method.lower(), _args(call)
        prefix, markers = groups.get(recv_t, ("", ()))
        if low == "use" and args and recv_t not in ("fmt",):
            new = tuple(_callee(a) for a in args)
            groups[recv_t] = (prefix, markers + new)
            if recv_t not in groups or recv_t.lower() in ("r", "router", "app", "e", "mux", "engine", "api") or prefix == "":
                obs += [GlobalGuard(m, loc, "go-web") for m in new]
            return
        if low in HTTP and args:
            first = _lit(args[0])
            if first is None:
                return
            verb, route_path = low.upper(), first
            m = re.match(r"^(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)\s+(/\S*)", first)   # net/http 1.22: "GET /x"
            if m:
                verb, route_path = m.group(1), m.group(2)
            elif not first.startswith("/"):
                return
            if low in ("handle", "handlefunc") and not m:
                verb = "ANY"
            mids = [_callee(a) for a in args[1:-1]]
            last = args[-1] if len(args) > 1 else None
            if last is not None and last.type == "call_expression":   # handler envuelto: auth(handler)
                mids.append(_callee(last))
            obs.append(Route(verb, _join(prefix, route_path), tuple(dict.fromkeys(markers + tuple(mids))), loc, "go-web"))
            return
        recv_l = recv_t.lower()
        if LOG_METHODS.match(method) and (recv_l in LOG_RECEIVERS or "log" in recv_l or (recv_l == "fmt" and low.startswith("print"))):
            names, whole = self._log_names(call)
            obs.append(LogCall(f"{recv_t}.{method}", names, whole, loc, "go"))

    # -- structs ----------------------------------------------------------------------------------------------
    def _struct(self, spec, path: str) -> list:
        name, out = _text(spec.child_by_field_name("name")), []
        for fd in (n for n in _walk(spec) if n.type == "field_declaration"):
            idents = [_text(c) for c in fd.children if c.type == "field_identifier"]
            typ = _text(fd.child_by_field_name("type"))
            tag = _lit(next((c for c in fd.children if c.type in ("raw_string_literal", "interpreted_string_literal")), None)) or ""
            m = re.search(r'json:"([^",]+)', tag)
            for ident in idents:
                out.append(Dto(name, (m.group(1) if m and len(idents) == 1 and m.group(1) != "-" else ident), typ, f"{path}:{fd.start_point[0] + 1}", "go-struct"))
        return out

    # -- logging ----------------------------------------------------------------------------------------------
    def _log_names(self, call) -> tuple[tuple[str, ...], tuple[str, ...]]:
        names, whole = [], []
        for i, a in enumerate(_args(call)):
            for n in _walk(a):
                if n.type == "selector_expression":
                    names.append(_text(n.child_by_field_name("field")))
                elif n.type == "identifier":
                    names.append(_text(n))
                    if n is a:
                        whole.append(_text(n))
                elif n.type == "interpreted_string_literal" and not (i == 0 and n is a):   # el primer literal es el mensaje o el formato
                    s = _lit(n) or ""
                    if KEY.match(s) and " " not in s:   # clave de slog/zap ("email", patient), no un formato
                        names.append(s)
        return tuple(dict.fromkeys(names)), tuple(dict.fromkeys(whole))


register(GoPack())

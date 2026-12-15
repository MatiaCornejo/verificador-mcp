"""Paquete de patrones JavaScript/TypeScript (gramáticas tree-sitter empaquetadas; sólo se parsea, no se ejecuta).

Reconoce rutas Express/Fastify/Koa-like (app.get('/x', mw, handler)), NestJS (@Controller/@Get/@UseGuards),
SvelteKit (+server.ts), modelos (interface, type, class, z.object), logging (console/logger) e importaciones."""
from __future__ import annotations

import re
from pathlib import PurePosixPath

import tree_sitter as ts
import tree_sitter_javascript as _js
import tree_sitter_typescript as _tsx

from .observations import Dto, GlobalGuard, LogCall, Package, Route
from .registry import register

HTTP = {"get", "post", "put", "patch", "delete", "options", "head", "all"}
NEST_HTTP = {"Get", "Post", "Put", "Patch", "Delete", "Options", "Head", "All"}
LOG_LEVELS = {"log", "info", "debug", "warn", "warning", "error", "trace", "fatal", "verbose", "dir"}
SVELTE_ROUTE = re.compile(r"(?:^|/)routes/(.*)/\+server\.(?:ts|js)$|(?:^|/)routes/\+server\.(?:ts|js)$")
SVELTE_AUTH_HINT = re.compile(r"locals\.(?:user|session|auth)|getSession|getUser|requireUser|requireAuth|authenticate|isAuthenticated", re.I)
_LANGS: dict[str, ts.Language] = {}


def _lang(key: str) -> ts.Language:
    if key not in _LANGS:
        _LANGS[key] = ts.Language({"js": _js.language, "ts": _tsx.language_typescript, "tsx": _tsx.language_tsx}[key]())
    return _LANGS[key]


def _text(n) -> str:
    return n.text.decode("utf-8", "replace") if n is not None else ""


def _walk(n):
    stack = [n]
    while stack:
        cur = stack.pop()
        yield cur
        stack.extend(reversed(cur.children))


def _str_value(n) -> str | None:
    if n is None:
        return None
    if n.type == "string":
        return _text(n)[1:-1]
    if n.type == "template_string" and "${" not in _text(n):
        return _text(n)[1:-1]
    return None


def _names_in(n) -> tuple[list[str], list[str]]:
    names, whole = [], []

    def visit(x, top: bool) -> None:
        t = x.type
        if t == "identifier":
            names.append(_text(x))
            if top:
                whole.append(_text(x))
        elif t == "member_expression":
            prop = x.child_by_field_name("property")
            names.append(_text(prop))
            visit(x.child_by_field_name("object"), False)
        elif t == "subscript_expression":
            idx = x.child_by_field_name("index")
            v = _str_value(idx)
            if v:
                names.append(v)
            visit(x.child_by_field_name("object"), False)
        elif t == "template_string":
            for c in x.children:
                if c.type == "template_substitution":
                    for cc in c.children:
                        if cc.is_named:
                            visit(cc, True)
        elif t == "call_expression":
            fn = _text(x.child_by_field_name("function"))
            args = x.child_by_field_name("arguments")
            if fn.rsplit(".", 1)[-1] in ("stringify", "String", "toString") and args is not None:
                for a in args.named_children:
                    visit(a, True)
                if fn.endswith("toString"):
                    visit(x.child_by_field_name("function"), True)
            else:
                visit(x.child_by_field_name("function"), False)
                if args is not None:
                    for a in args.named_children:
                        visit(a, False)
        elif t in ("object", "array", "arguments", "binary_expression", "parenthesized_expression", "pair", "spread_element"):
            for c in x.named_children:
                if t == "pair":
                    k = _str_value(c) or (_text(c) if c.type in ("property_identifier", "identifier") else None)
                    if k and c is x.named_children[0]:
                        names.append(k)
                        continue
                visit(c, False)

    visit(n, True)
    return names, whole


def _stmt_ts_fields(node, path, model, framework):
    for c in _walk(node):
        if c.type in ("property_signature", "public_field_definition", "field_definition"):
            nm = c.child_by_field_name("name")
            tp = c.child_by_field_name("type")
            if nm is not None:
                yield Dto(model, _text(nm), _text(tp).lstrip(": ").strip() or "any", f"{path}:{c.start_point[0] + 1}", framework)


class JsPack:
    name = "javascript-typescript"
    extensions = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx")
    filenames: tuple[str, ...] = ()
    recognizes = (
        "rutas: app/router.<verbo>('/ruta', middleware…, handler) estilo Express/Fastify; NestJS (@Controller, @Get…, @UseGuards); SvelteKit (+server.ts)",
        "modelos: interface, type con objeto, clases con campos, z.object({…})",
        "logging: console.<nivel> y llamadas logger.<nivel> con los identificadores de los argumentos",
        "importaciones: import … from 'x' y require('x')",
    )

    def extract(self, path: str, data: bytes):
        ext = PurePosixPath(path).suffix.lower()
        key = "tsx" if ext in (".tsx", ".jsx") else ("ts" if ext == ".ts" else "js")
        tree = ts.Parser(_lang(key)).parse(data)
        root = tree.root_node
        obs: list = []
        guards: list[str] = []
        for n in _walk(root):
            t = n.type
            if t == "import_statement":
                src = _str_value(n.child_by_field_name("source"))
                if src and not src.startswith((".", "/")):
                    obs.append(Package("npm", self._pkg(src), f"{path}:{n.start_point[0] + 1}"))
            elif t == "call_expression":
                fn = n.child_by_field_name("function")
                args = n.child_by_field_name("arguments")
                fname = _text(fn)
                if fname == "require" and args is not None and args.named_children:
                    v = _str_value(args.named_children[0])
                    if v and not v.startswith((".", "/")):
                        obs.append(Package("npm", self._pkg(v), f"{path}:{n.start_point[0] + 1}"))
                if fn is not None and fn.type == "member_expression" and args is not None:
                    prop = _text(fn.child_by_field_name("property"))
                    obj = _text(fn.child_by_field_name("object"))
                    a = args.named_children
                    if prop in HTTP and a and _str_value(a[0]) is not None and (_str_value(a[0]).startswith("/") or _str_value(a[0]) == ""):
                        mids = [x for x in a[1:-1] if x.type in ("identifier", "member_expression", "call_expression")]
                        obs.append(Route(prop.upper(), _str_value(a[0]), tuple(_text(m).split("(")[0] for m in mids), f"{path}:{n.start_point[0] + 1}", "express-like"))
                    elif prop == "use" and a and a[0].type in ("identifier", "member_expression", "call_expression") and _str_value(a[0]) is None:
                        guards.append(_text(a[0]).split("(")[0])
                    if (obj.lower().endswith(("console",)) or re.search(r"log", obj, re.I)) and prop in LOG_LEVELS:
                        names, whole = [], []
                        for x in a:
                            nn, ww = _names_in(x)
                            names += nn
                            whole += ww
                        obs.append(LogCall(f"{obj}.{prop}", tuple(dict.fromkeys(names)), tuple(dict.fromkeys(whole)), f"{path}:{n.start_point[0] + 1}", "javascript"))
                if fname in ("z.object", "object") and fname.startswith("z.") and args is not None and args.named_children:
                    model = "zod-object"
                    parent = n.parent
                    if parent is not None and parent.type == "variable_declarator":
                        model = _text(parent.child_by_field_name("name"))
                    obj_node = args.named_children[0]
                    for pr in obj_node.named_children:
                        if pr.type == "pair":
                            k = pr.named_children[0]
                            obs.append(Dto(model, _str_value(k) or _text(k), _text(pr.named_children[-1]).split("(")[0], f"{path}:{pr.start_point[0] + 1}", "zod"))
            elif t == "interface_declaration":
                obs += list(_stmt_ts_fields(n, path, _text(n.child_by_field_name("name")), "typescript-interface"))
            elif t == "type_alias_declaration":
                val = n.child_by_field_name("value")
                if val is not None and val.type == "object_type":
                    obs += list(_stmt_ts_fields(val, path, _text(n.child_by_field_name("name")), "typescript-type"))
            elif t == "class_declaration":
                obs += self._class(n, path)
            elif t in ("export_statement",) and SVELTE_ROUTE.search(path):
                obs += self._svelte(n, path)
        for g in guards:
            obs.append(GlobalGuard(g, path, "express-like"))
        if guards:
            obs = [self._with_guards(o, guards) for o in obs]
        return obs

    @staticmethod
    def _pkg(src: str) -> str:
        parts = src.split("/")
        return "/".join(parts[:2]) if src.startswith("@") and len(parts) > 1 else parts[0]

    @staticmethod
    def _with_guards(o, guards):
        if isinstance(o, Route) and o.framework == "express-like":  # un guard global de app.use() sólo cubre rutas del mismo estilo
            return Route(o.method, o.path, tuple(dict.fromkeys(list(o.markers) + [f"global:{g}" for g in guards])), o.locator, o.framework)
        return o

    def _class(self, n, path):
        out = []
        name = _text(n.child_by_field_name("name"))
        decs = [c for c in n.children if c.type == "decorator"]
        ctrl = next((d for d in decs if _text(d).startswith("@Controller")), None)
        body = n.child_by_field_name("body")
        if ctrl is None:
            if body is not None:
                out += list(_stmt_ts_fields(body, path, name, "typescript-class"))
            return out
        base = ""
        m = re.search(r"@Controller\(\s*['\"`]([^'\"`]*)", _text(ctrl))
        if m:
            base = "/" + m.group(1).strip("/")
        class_markers = [self._deco_marker(d) for d in decs if _text(d).startswith(("@UseGuards", "@Roles", "@Auth", "@UseInterceptors"))]
        if body is None:
            return out
        pending: list = []
        for c in body.children:
            if c.type == "decorator":
                pending.append(c)
                continue
            if c.type == "method_definition":
                ds = pending + [x for x in c.children if x.type == "decorator"]
                for d in ds:
                    dm = re.match(r"@(\w+)\(\s*(?:['\"`]([^'\"`]*)['\"`])?", _text(d))
                    if dm and dm.group(1) in NEST_HTTP:
                        sub = ("/" + dm.group(2).strip("/")) if dm.group(2) else ""
                        markers = class_markers + [self._deco_marker(x) for x in ds if _text(x).startswith(("@UseGuards", "@Roles", "@Auth"))]
                        out.append(Route(dm.group(1).upper(), (base + sub) or "/", tuple(dict.fromkeys(markers)), f"{path}:{c.start_point[0] + 1}", "nestjs"))
            pending = []
        return out

    @staticmethod
    def _deco_marker(d) -> str:
        return _text(d).strip().replace("\n", " ")[:80]

    def _svelte(self, n, path):
        m = SVELTE_ROUTE.search(path)
        seg = (m.group(1) if m and m.group(1) else "")
        parts = [("[" + p[1:-1] + "]") if p.startswith("[") else p for p in seg.split("/") if p and not (p.startswith("(") and p.endswith(")"))]
        route_path = "/" + "/".join(parts)
        text = _text(n)
        out = []
        for verb in ("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"):
            if re.search(rf"export\s+(?:const|async\s+function|function)\s+{verb}\b", text):
                markers = tuple(sorted(set(h.group(0) for h in SVELTE_AUTH_HINT.finditer(text))))
                out.append(Route(verb, route_path, markers, f"{path}:{n.start_point[0] + 1}", "sveltekit"))
        return out


register(JsPack())

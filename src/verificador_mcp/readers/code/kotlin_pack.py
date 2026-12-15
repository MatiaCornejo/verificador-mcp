"""Paquete de patrones Kotlin (gramática tree-sitter empaquetada; sólo se parsea, no se ejecuta).

Reconoce rutas Spring (`@RestController` + `@Get/Post/…Mapping`, con `@PreAuthorize`/`@Secured` como marcadores) y Ktor (`routing { authenticate { get("/x") { } } }`,
`route("/p") { }`), modelos (`data class` y entidades con propiedades) y logging (`log.info`, `println`) con las propiedades de los argumentos."""
from __future__ import annotations

import re

import tree_sitter as ts
import tree_sitter_kotlin as _kotlin

from .observations import Dto, GlobalGuard, LogCall, Route
from .registry import register

SPRING = {"GetMapping": "GET", "PostMapping": "POST", "PutMapping": "PUT", "PatchMapping": "PATCH", "DeleteMapping": "DELETE", "RequestMapping": "ANY"}
SECURITY = {"PreAuthorize", "PostAuthorize", "Secured", "RolesAllowed", "PermitAll", "DenyAll", "Authenticated"}
KTOR_HTTP = {"get", "post", "put", "patch", "delete", "options", "head"}
MODEL_ANNOTATIONS = {"Entity", "Document", "Table", "Embeddable", "MappedSuperclass", "Serializable"}
MODEL_SUFFIXES = ("Dto", "DTO", "Request", "Response", "Entity", "Model", "Form", "Payload", "Command", "Event")
LOG_LEVELS = {"trace", "debug", "info", "warn", "warning", "error", "fatal", "log"}
_LANG: list[ts.Language] = []


def _lang() -> ts.Language:
    if not _LANG:
        _LANG.append(ts.Language(_kotlin.language()))
    return _LANG[0]


def _text(n) -> str:
    return n.text.decode("utf-8", "replace") if n is not None else ""


def _walk(n):
    stack = [n]
    while stack:
        cur = stack.pop()
        yield cur
        stack.extend(reversed(cur.children))


def _join(prefix: str, path: str) -> str:
    return ("/" + "/".join(p.strip("/") for p in (prefix, path) if p.strip("/"))) if (prefix.strip("/") or path.strip("/")) else "/"


def _ann_info(a) -> tuple[str, list[str], str]:
    """(nombre, cadenas, texto) de una anotación `@Nombre("x")` o `@Nombre`."""
    name = next((_text(c) for c in _walk(a) if c.type == "identifier"), "")
    return name, [_text(c) for c in _walk(a) if c.type == "string_content"], _text(a)


def _mapping_method(text: str) -> str:
    m = re.search(r"RequestMethod\.([A-Z]+)", text)
    return m.group(1) if m else "ANY"


def _modifier_annotations(node) -> list:
    mods = next((c for c in node.children if c.type == "modifiers"), None)
    return [c for c in (mods.children if mods is not None else []) if c.type == "annotation"]


class KotlinPack:
    name = "kotlin"
    extensions = (".kt",)
    filenames: tuple[str, ...] = ()
    recognizes = (
        "modelos: `data class` y clases con propiedades (entidades, DTO) con sus campos",
        "rutas: Spring (`@Get/Post/Put/Patch/DeleteMapping`, `@RequestMapping`; `@PreAuthorize`/`@Secured` como marcadores) y Ktor (`routing`/`route`/`get`…; `authenticate { }` como marcador)",
        "logging: `log.<nivel>`/`logger.<nivel>` y `println`/`print` con las propiedades de los argumentos, incluidas plantillas de cadena",
    )

    def extract(self, path: str, data: bytes) -> list | None:
        tree = ts.Parser(_lang()).parse(data)
        obs: list = []
        root = tree.root_node
        kids = root.children
        for i, n in enumerate(kids):
            if n.type == "class_declaration":
                # la gramática deja las anotaciones de clase como nodos hermanos previos (annotated_expression)
                prev = []
                j = i - 1
                while j >= 0 and kids[j].type == "annotated_expression":
                    prev.append(kids[j])
                    j -= 1
                obs += self._spring(n, prev, path)
        for n in _walk(root):
            loc = f"{path}:{n.start_point[0] + 1}"
            if n.type == "class_declaration":
                obs += self._model(n, path)
            elif n.type == "call_expression":
                call = self._log(n)
                if call:
                    names, whole = self._log_names(n)
                    obs.append(LogCall(call, names, whole, loc, "kotlin"))
        self._ktor(root, path, (), "", False, obs)
        return obs

    # -- Spring -----------------------------------------------------------------------------------------------
    def _spring(self, cls, prev: list, path: str) -> list:
        class_anns = []
        for p in prev:
            for a in (c for c in _walk(p) if c.type == "annotation"):
                class_anns.append(_ann_info(a))
        class_anns += [_ann_info(a) for a in _modifier_annotations(cls)]
        names = {n for n, _, _ in class_anns}
        if not names & {"RestController", "Controller", "RequestMapping"}:
            return []
        prefix = ""
        for n, strs, _ in class_anns:
            if n == "RequestMapping":
                prefix = _join(prefix, strs[0] if strs else "")
        class_markers = tuple(n for n, _, _ in class_anns if n in SECURITY)
        out = []
        for f in (c for c in _walk(cls) if c.type == "function_declaration"):
            anns = [_ann_info(a) for a in _modifier_annotations(f)]
            marks = tuple(n for n, _, _ in anns if n in SECURITY)
            markers = marks if "PermitAll" in marks else class_markers + marks
            for n, strs, text in anns:
                if n in SPRING:
                    verb = SPRING[n] if n != "RequestMapping" else _mapping_method(text)
                    out.append(Route(verb, _join(prefix, strs[0] if strs else ""), tuple(dict.fromkeys(markers)), f"{path}:{f.start_point[0] + 1}", "kotlin-spring"))
        return out

    # -- Ktor -------------------------------------------------------------------------------------------------
    def _ktor(self, n, path: str, markers: tuple, prefix: str, in_routing: bool, obs: list) -> None:
        if n.type == "call_expression":
            callee, args, body = self._shape(n)
            if callee == "routing" and body is not None:
                self._ktor(body, path, markers, prefix, True, obs)
                return
            if in_routing and callee and body is not None:
                if callee in KTOR_HTTP and args:
                    obs.append(Route(callee.upper(), _join(prefix, args[0]), markers, f"{path}:{n.start_point[0] + 1}", "ktor"))
                    return
                if callee == "authenticate":
                    self._ktor(body, path, markers + ("authenticate",), prefix, True, obs)
                    return
                if callee == "route":
                    self._ktor(body, path, markers, _join(prefix, args[0] if args else ""), True, obs)
                    return
        for c in n.children:
            self._ktor(c, path, markers, prefix, in_routing, obs)

    @staticmethod
    def _shape(call) -> tuple[str, list[str], object]:
        """`foo("a") { … }` es call(call(foo, args), lambda); `routing { … }` es call(foo, lambda)."""
        first = call.children[0] if call.children else None
        lam = next((c for c in call.children if c.type == "annotated_lambda"), None)
        if first is not None and first.type == "call_expression":
            inner = first.children[0] if first.children else None
            va = next((c for c in first.children if c.type == "value_arguments"), None)
            args = [_text(c) for c in (va.children if va is not None else []) if c.type == "value_argument"]
            strs = [next((_text(x) for x in _walk(a) if x.type == "string_content"), "") for a in (va.children if va is not None else []) if a.type == "value_argument"]
            return (_text(inner) if inner is not None and inner.type == "identifier" else ""), strs or args, lam
        if first is not None and first.type == "identifier" and lam is not None:
            return _text(first), [], lam
        return "", [], None

    # -- modelos ----------------------------------------------------------------------------------------------
    def _model(self, cls, path: str) -> list:
        name = _text(next((c for c in cls.children if c.type == "identifier"), None))
        mods = {_text(c) for c in _walk(next((x for x in cls.children if x.type == "modifiers"), cls)) if c.type in ("class_modifier", "identifier")} if any(x.type == "modifiers" for x in cls.children) else set()
        is_model = "data" in mods or bool(mods & MODEL_ANNOTATIONS) or name.endswith(MODEL_SUFFIXES)
        if not is_model:
            return []
        out = []
        ctor = next((c for c in cls.children if c.type == "primary_constructor"), None)
        for p in (c for c in _walk(ctor) if c.type == "class_parameter") if ctor is not None else []:
            if any(x.type in ("val", "var") for x in p.children):
                ident = next((x for x in p.children if x.type == "identifier"), None)
                typ = _text(next((x for x in p.children if x.type in ("user_type", "nullable_type")), None))
                out.append(Dto(name, _text(ident), typ, f"{path}:{p.start_point[0] + 1}", "kotlin-data-class" if "data" in mods else "kotlin-class"))
        body = next((c for c in cls.children if c.type == "class_body"), None)
        for pr in (c for c in (body.children if body is not None else []) if c.type == "property_declaration"):
            ident = next((_text(x) for x in _walk(pr) if x.type == "identifier"), "")
            vis = {_text(x) for x in _walk(pr) if x.type == "visibility_modifier"}
            if ident and "private" not in vis and ident not in ("log", "logger"):
                out.append(Dto(name, ident, "", f"{path}:{pr.start_point[0] + 1}", "kotlin-class"))
        return out

    # -- logging ----------------------------------------------------------------------------------------------
    def _log(self, call) -> str:
        fn = call.children[0] if call.children else None
        if fn is None:
            return ""
        if fn.type == "identifier" and _text(fn) in ("println", "print"):
            return _text(fn)
        if fn.type == "navigation_expression":
            ids = [c for c in fn.children if c.type == "identifier"]
            if len(ids) >= 2 and _text(ids[-1]).lower() in LOG_LEVELS and "log" in _text(ids[0]).lower():
                return _text(fn)
        return ""

    def _log_names(self, call) -> tuple[tuple[str, ...], tuple[str, ...]]:
        names, whole = [], []
        va = next((c for c in call.children if c.type == "value_arguments"), None)
        for arg in (c for c in (va.children if va is not None else []) if c.type == "value_argument"):
            top = [c for c in arg.children if c.is_named]
            if len(top) == 1 and top[0].type == "identifier":
                whole.append(_text(top[0]))
            for n in _walk(arg):
                if n.type == "navigation_expression":
                    ids = [c for c in n.children if c.type == "identifier"]
                    names += [_text(i) for i in ids]
                elif n.type == "identifier" and n.parent is not None and n.parent.type not in ("navigation_expression", "value_argument", "user_type"):
                    names.append(_text(n))
                elif n.type == "identifier" and n.parent is not None and n.parent.type == "value_argument":
                    names.append(_text(n))
        return tuple(dict.fromkeys(names)), tuple(dict.fromkeys(whole))


register(KotlinPack())

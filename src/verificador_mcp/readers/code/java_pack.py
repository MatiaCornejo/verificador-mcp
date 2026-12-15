"""Paquete de patrones Java (gramática tree-sitter empaquetada; sólo se parsea, no se ejecuta).

Reconoce rutas Spring MVC (`@RestController`/`@Controller` con `@RequestMapping` y `@Get/Post/Put/Delete/PatchMapping`) y JAX-RS (`@Path` + `@GET`…),
con las anotaciones de seguridad (`@PreAuthorize`, `@Secured`, `@RolesAllowed`…) como marcadores; `anyRequest().authenticated()` como guarda global;
modelos (records, entidades JPA, clases Lombok y DTO) y logging (`log.info`, `System.out.println`…)."""
from __future__ import annotations

import re

import tree_sitter as ts
import tree_sitter_java as _java

from .observations import Dto, GlobalGuard, LogCall, Route
from .registry import register

SPRING = {"GetMapping": "GET", "PostMapping": "POST", "PutMapping": "PUT", "PatchMapping": "PATCH", "DeleteMapping": "DELETE", "RequestMapping": "ANY"}
JAXRS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
SECURITY = {"PreAuthorize", "PostAuthorize", "Secured", "RolesAllowed", "PermitAll", "DenyAll", "Authenticated", "PreFilter", "PostFilter", "WithMockUser"}
MODEL_ANNOTATIONS = {"Entity", "Data", "Value", "Getter", "Setter", "Embeddable", "Document", "Table", "MappedSuperclass", "Builder", "AllArgsConstructor", "NoArgsConstructor"}
MODEL_SUFFIXES = ("Dto", "DTO", "Request", "Response", "Entity", "Model", "Form", "Payload", "Command", "Event")
LOG_LEVELS = {"trace", "debug", "info", "warn", "warning", "error", "fatal", "severe", "fine", "finer", "finest", "log"}
_LANG: list[ts.Language] = []


def _lang() -> ts.Language:
    if not _LANG:
        _LANG.append(ts.Language(_java.language()))
    return _LANG[0]


def _text(n) -> str:
    return n.text.decode("utf-8", "replace") if n is not None else ""


def _walk(n):
    stack = [n]
    while stack:
        cur = stack.pop()
        yield cur
        stack.extend(reversed(cur.children))


def _annotations(node) -> list:
    mods = next((c for c in node.children if c.type == "modifiers"), None)
    return [c for c in (mods.children if mods is not None else []) if c.type in ("annotation", "marker_annotation")]


def _ann_name(a) -> str:
    return _text(next((c for c in a.children if c.type in ("identifier", "scoped_identifier")), None)).split(".")[-1]


def _ann_strings(a) -> list[str]:
    return [_text(c) for c in _walk(a) if c.type == "string_fragment"]


def _ann_method(a) -> str:
    m = re.search(r"RequestMethod\.([A-Z]+)", _text(a))
    return m.group(1) if m else "ANY"


def _join(prefix: str, path: str) -> str:
    return ("/" + "/".join(p.strip("/") for p in (prefix, path) if p.strip("/"))) if (prefix.strip("/") or path.strip("/")) else "/"


def _camel(name: str) -> str:
    for p in ("get", "is", "has"):
        if name.startswith(p) and len(name) > len(p) and name[len(p)].isupper():
            name = name[len(p):]
            break
    return name[:1].lower() + name[1:]


class JavaPack:
    name = "java"
    extensions = (".java",)
    filenames: tuple[str, ...] = ()
    recognizes = (
        "modelos: records, entidades JPA, clases Lombok y DTO (campos no estáticos)",
        "rutas: Spring MVC (`@Get/Post/Put/Patch/DeleteMapping`, `@RequestMapping` de clase y método) y JAX-RS (`@Path` + `@GET`…); `@PreAuthorize`/`@Secured`/`@RolesAllowed` como marcadores; `anyRequest().authenticated()` como guarda global",
        "logging: `log.<nivel>`/`logger.<nivel>` y `System.out/err.print*` con los campos y getters de los argumentos",
    )

    def extract(self, path: str, data: bytes) -> list | None:
        tree = ts.Parser(_lang()).parse(data)
        obs: list = []
        for n in _walk(tree.root_node):
            loc = f"{path}:{n.start_point[0] + 1}"
            if n.type in ("class_declaration", "record_declaration", "interface_declaration"):
                obs += self._routes(n, path)
                if n.type != "interface_declaration":
                    obs += self._model(n, path)
            elif n.type == "method_invocation":
                call = self._log(n)
                if call:
                    names, whole = self._log_names(n)
                    obs.append(LogCall(call, names, whole, loc, "java"))
                if _text(n.child_by_field_name("name")) == "authenticated" and ".anyRequest()" in _text(n).replace("\n", "").replace(" ", ""):
                    obs.append(GlobalGuard("anyRequest().authenticated()", loc, "spring-security"))
        return obs

    # -- rutas ------------------------------------------------------------------------------------------------
    def _routes(self, cls, path: str) -> list:
        anns = _annotations(cls)
        names = {_ann_name(a) for a in anns}
        prefix = ""
        for a in anns:
            if _ann_name(a) in ("RequestMapping", "Path"):
                prefix = _join(prefix, next(iter(_ann_strings(a)), ""))
        class_markers = tuple(_ann_name(a) for a in anns if _ann_name(a) in SECURITY)
        is_controller = bool(names & {"RestController", "Controller", "Path", "RequestMapping"})
        out = []
        body = next((c for c in cls.children if c.type in ("class_body", "interface_body")), None)
        for m in (c for c in (body.children if body is not None else []) if c.type == "method_declaration"):
            manns = _annotations(m)
            verbs = [(SPRING[_ann_name(a)] if _ann_name(a) != "RequestMapping" else _ann_method(a), next(iter(_ann_strings(a)), "")) for a in manns if _ann_name(a) in SPRING]
            verbs += [(_ann_name(a), "") for a in manns if _ann_name(a) in JAXRS]
            if not verbs or not is_controller:
                continue
            sub = next((next(iter(_ann_strings(a)), "") for a in manns if _ann_name(a) == "Path"), "")
            method_marks = tuple(_ann_name(a) for a in manns if _ann_name(a) in SECURITY)
            markers = method_marks if "PermitAll" in method_marks else class_markers + method_marks   # @PermitAll en el método anula la seguridad de la clase
            for verb, route in verbs:
                out.append(Route(verb, _join(prefix, route or sub), tuple(dict.fromkeys(markers)), f"{path}:{m.start_point[0] + 1}", "java-web"))
        return out

    # -- modelos ----------------------------------------------------------------------------------------------
    def _model(self, cls, path: str) -> list:
        name = _text(cls.child_by_field_name("name"))
        anns = {_ann_name(a) for a in _annotations(cls)}
        if cls.type == "record_declaration":
            params = cls.child_by_field_name("parameters")
            return [Dto(name, _text(p.child_by_field_name("name")), _text(p.child_by_field_name("type")), f"{path}:{p.start_point[0] + 1}", "java-record")
                    for p in (params.children if params is not None else []) if p.type == "formal_parameter"]
        if not (anns & MODEL_ANNOTATIONS or name.endswith(MODEL_SUFFIXES)):
            return []
        body = cls.child_by_field_name("body")
        out = []
        for f in (c for c in (body.children if body is not None else []) if c.type == "field_declaration"):
            mods = {_text(c) for c in next((x for x in f.children if x.type == "modifiers"), f).children} if any(x.type == "modifiers" for x in f.children) else set()
            typ = _text(f.child_by_field_name("type"))
            if "static" in mods or typ == "Logger":
                continue
            out += [Dto(name, _text(v.child_by_field_name("name")), typ, f"{path}:{f.start_point[0] + 1}", "java-entity" if "Entity" in anns else "java-class")
                    for v in f.children if v.type == "variable_declarator"]
        return out

    # -- logging ----------------------------------------------------------------------------------------------
    def _log(self, call) -> str:
        name, obj = _text(call.child_by_field_name("name")), call.child_by_field_name("object")
        recv = _text(obj)
        if name.lower() in LOG_LEVELS and obj is not None and "log" in recv.lower():
            return f"{recv}.{name}"
        if recv in ("System.out", "System.err") and name.startswith("print"):
            return f"{recv}.{name}"
        return ""

    def _log_names(self, call) -> tuple[tuple[str, ...], tuple[str, ...]]:
        names, whole = [], []
        a = call.child_by_field_name("arguments")
        for arg in (c for c in (a.children if a is not None else []) if c.is_named):
            if arg.type == "identifier":
                whole.append(_text(arg))
            for n in _walk(arg):
                if n.type == "method_invocation":
                    nm = _text(n.child_by_field_name("name"))
                    if re.match(r"^(get|is|has)[A-Z]", nm):
                        names.append(_camel(nm))
                elif n.type == "field_access":
                    names.append(_text(n.child_by_field_name("field")))
                elif n.type == "identifier" and n.parent is not None and n.parent.type not in ("method_invocation", "field_access"):
                    names.append(_text(n))
        return tuple(dict.fromkeys(names)), tuple(dict.fromkeys(whole))


register(JavaPack())

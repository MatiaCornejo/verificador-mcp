"""Paquete de patrones Dart/Flutter (gramática tree-sitter empaquetada; sólo se parsea).

Reconoce clases con campos (modelos), llamadas de logging (print, debugPrint, log, logger.<nivel>) e
importaciones `package:`. Dart/Flutter es normalmente un cliente: no se extraen rutas."""
from __future__ import annotations

import re

import tree_sitter as ts
import tree_sitter_dart as _dart

from .observations import Dto, LogCall, Package
from .registry import register

WIDGET_SUPERS = {"State", "StatelessWidget", "StatefulWidget", "ConsumerState", "ConsumerWidget", "ConsumerStatefulWidget", "HookWidget", "HookConsumerWidget"}
LOG_FUNCS = {"print", "debugPrint", "log", "printError", "debugPrintStack"}
LOG_RECV = re.compile(r"log", re.I)
LOG_LEVELS = {"d", "i", "w", "e", "v", "t", "f", "wtf", "debug", "info", "warning", "warn", "severe", "shout", "fine", "finer", "finest", "config", "log", "trace", "error", "fatal"}
IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
KEYWORDS = {"null", "true", "false", "this", "super", "new", "const", "final", "var", "if", "else", "await", "async", "is", "as", "in", "for", "return", "toString", "runtimeType"}
_LANG = None


def _lang() -> ts.Language:
    global _LANG
    if _LANG is None:
        _LANG = ts.Language(_dart.language())
    return _LANG


def _text(n) -> str:
    return n.text.decode("utf-8", "replace") if n is not None else ""


def _walk(n):
    stack = [n]
    while stack:
        cur = stack.pop()
        yield cur
        stack.extend(reversed(cur.children))


def _arg_names(text: str) -> tuple[list[str], list[str]]:
    """Identificadores usados en los argumentos: interpolaciones ($x, ${a.b}) y expresiones fuera de cadenas."""
    names, whole = [], []
    # contenido de interpolaciones
    for m in re.finditer(r"\$\{([^}]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)", text):
        expr = m.group(1) or m.group(2)
        ids = [i for i in IDENT.findall(expr) if i not in KEYWORDS]
        names += ids
        if ids and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", expr.strip()):
            whole.append(expr.strip())
    # identificadores fuera de literales de cadena
    stripped = re.sub(r"'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"", " ", text)
    stripped = re.sub(r"\.(toString|toJson|toMap)\(\)", "", stripped)
    ids = [i for i in IDENT.findall(stripped) if i not in KEYWORDS]
    names += ids
    for a in re.split(r",(?![^(]*\))", stripped.strip().strip("()")):
        a = a.strip()
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", a) and a not in KEYWORDS:
            whole.append(a)
    return list(dict.fromkeys(names)), list(dict.fromkeys(whole))


class DartPack:
    name = "dart-flutter"
    extensions = (".dart",)
    filenames: tuple[str, ...] = ()
    recognizes = (
        "modelos: campos declarados en clases (final String email; String? name;)",
        "logging: print, debugPrint, log y logger.<nivel> con los identificadores de los argumentos (incluye interpolaciones)",
        "importaciones package:",
        "no extrae rutas (cliente móvil/web); el análisis de permisos nativos está en los manifiestos",
    )

    def extract(self, path: str, data: bytes):
        root = ts.Parser(_lang()).parse(data).root_node
        obs: list = []
        for n in _walk(root):
            t = n.type
            if t == "library_import":
                m = re.search(r"package:([A-Za-z0-9_]+)/", _text(n))
                if m:
                    obs.append(Package("pub", m.group(1), f"{path}:{n.start_point[0] + 1}"))
            elif t == "class_definition":
                nm = next((c for c in n.children if c.type == "identifier"), None)
                body = next((c for c in n.children if c.type == "class_body"), None)
                if nm is None or body is None:
                    continue
                header = _text(n)[: _text(n).find("{")] if "{" in _text(n) else _text(n)
                sup = re.search(r"\bextends\s+(\w+)", header)
                if sup and sup.group(1) in WIDGET_SUPERS:
                    continue  # estado de interfaz (controladores, banderas), no un modelo de datos
                for d in body.children:
                    if d.type != "declaration":
                        continue
                    txt = _text(d)
                    if "static " in txt or re.match(r"\s*(const\s+)?[A-Za-z_]\w*\s*\(", txt):
                        continue  # constantes estáticas y constructores
                    ids = [c for c in _walk(d) if c.type == "initialized_identifier"]
                    tp = " ".join(_text(c) for c in d.children if c.type in ("type_identifier", "nullable_type", "final_builtin", "inferred_type", "function_type", "type_arguments"))
                    typ = re.sub(r"\b(final|late)\b", "", txt.split(_text(ids[0]))[0]).strip() if ids else tp
                    for i in ids:
                        ident = next((c for c in _walk(i) if c.type == "identifier"), None)
                        if ident is not None and not _text(ident).startswith("_"):  # campo privado: detalle interno, no contrato de datos
                            obs.append(Dto(_text(nm), _text(ident), typ or "dynamic", f"{path}:{d.start_point[0] + 1}", "dart-class"))
            elif t == "expression_statement":
                kids = n.children
                if not kids or kids[0].type != "identifier":
                    continue
                first = _text(kids[0])
                sels = [c for c in kids[1:] if c.type == "selector"]
                call, recv = None, ""
                if first in LOG_FUNCS and sels and _text(sels[0]).startswith("("):
                    call, args = first, _text(sels[0])
                elif LOG_RECV.search(first) and len(sels) >= 2 and _text(sels[0]).startswith(".") and _text(sels[0])[1:] in LOG_LEVELS and _text(sels[1]).startswith("("):
                    call, args = f"{first}{_text(sels[0])}", _text(sels[1])
                if call:
                    names, whole = _arg_names(args)
                    obs.append(LogCall(call, tuple(names), tuple(whole), f"{path}:{n.start_point[0] + 1}", "dart"))
        return obs


register(DartPack())

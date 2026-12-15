"""Lector de exportaciones de datos (CSV, JSON, JSONL, SQL de texto) sobre bytes ya leídos.

Sólo normaliza a registros con localizador; no concluye nada ni conserva valores fuera de la
llamada. El acceso a disco (confinado y acotado) lo hace `Ctx`; BSON no está soportado.
Adaptado del lector de `password-audit` (sin lectura incremental ni conexiones).
"""
from __future__ import annotations

import csv
import io
import json
import re
from dataclasses import dataclass
from typing import Any, Iterator, Optional

FORMATS = {"csv", "json", "jsonl", "sql"}
UNSUPPORTED_NOTE = "formatos soportados: csv, json, jsonl, sql de texto (BSON y conexiones a bases no)"
# Marca de columna vista en un esquema (CREATE/ALTER TABLE) sin valor asociado.
SCHEMA_ONLY = object()


class FormatError(ValueError):
    pass


@dataclass(frozen=True)
class Record:
    locator: str
    fields: dict  # puede contener SCHEMA_ONLY como valor (sólo SQL de esquema)
    table: Optional[str] = None


def format_of(name: str) -> str:
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if ext not in FORMATS:
        raise FormatError(f"formato no soportado: {ext or 'sin extensión'}; {UNSUPPORTED_NOTE}")
    return ext


def records(name: str, data: bytes, fmt: Optional[str] = None, schema_candidate=lambda n: True) -> Iterator[Record]:
    """Registros de una exportación; `schema_candidate` filtra columnas de CREATE/ALTER TABLE (SQL)."""
    fmt = fmt or format_of(name)
    if fmt not in FORMATS:
        raise FormatError(f"formato no soportado: {fmt}; {UNSUPPORTED_NOTE}")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as e:
        raise FormatError("la exportación no es UTF-8") from e
    if fmt == "csv":
        try:
            reader = csv.DictReader(io.StringIO(text, newline=""), strict=True)
            headers = reader.fieldnames or []
            if not headers or len(headers) != len(set(headers)) or any(not h.strip() for h in headers):
                raise FormatError("encabezado CSV vacío o ambiguo")
            for n, row in enumerate(reader, 2):
                if None in row or None in row.values():
                    raise FormatError(f"fila CSV {n} con número de columnas inconsistente")
                yield Record(f"{name}:fila {n}", row)
        except csv.Error as exc:
            raise FormatError("CSV no interpretable") from exc
    elif fmt == "jsonl":
        for n, line in enumerate(text.splitlines(), 1):
            if not line.strip():
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError as e:
                raise FormatError(f"línea {n} no es JSON válido") from e
            if not isinstance(item, dict):
                raise FormatError(f"la línea {n} del JSONL no es un objeto")
            yield Record(f"{name}:línea {n}", item)
    elif fmt == "json":
        try:
            doc = json.loads(text)
        except json.JSONDecodeError as e:
            raise FormatError("JSON inválido") from e
        if isinstance(doc, dict):
            doc = doc.get("records", doc.get("rows"))
        if not isinstance(doc, list):
            raise FormatError("el JSON debe ser una lista o un objeto con una lista records/rows")
        for i, item in enumerate(doc):
            if not isinstance(item, dict):
                raise FormatError(f"el registro {i} del JSON no es un objeto")
            yield Record(f"{name}[{i}]", item)
    else:
        counts: dict[str, int] = {}
        for table, row in sql_records(io.StringIO(text), schema_candidate):
            counts[table] = counts.get(table, 0) + 1
            yield Record(f"{name}:{table}#{counts[table]}", row, table)


def flatten(doc: Any, prefix: str = "") -> Iterator[tuple[str, Any]]:
    """Hojas escalares con ruta punteada; las listas se marcan con `[]`."""
    if isinstance(doc, dict):
        for k, v in doc.items():
            yield from flatten(v, f"{prefix}.{k}" if prefix else str(k))
    elif isinstance(doc, list):
        for v in doc:
            yield from flatten(v, f"{prefix}[]")
    else:
        yield prefix, doc


# --- SQL de texto (INSERT, COPY ... FROM stdin, CREATE/ALTER TABLE) ---------------------------
IDENT = r'(?:"[^"]+"|`[^`]+`|\[[^]]+\]|[\w]+)'
QUALIFIED = rf"{IDENT}(?:\.{IDENT})?"
INSERT = re.compile(rf"^INSERT\s+INTO\s+({QUALIFIED})\s*\((.*)\)\s*VALUES\s*(.*)$", re.I | re.S)
COPY = re.compile(rf"^COPY\s+({QUALIFIED})\s*\((.*?)\)\s+FROM\s+stdin\b.*$", re.I | re.S)
CREATE_TABLE = re.compile(rf"^CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?({QUALIFIED})\s*\((.*)\)[^)]*$", re.I | re.S)
ALTER_TABLE = re.compile(rf"^ALTER\s+TABLE\s+(?:ONLY\s+)?({QUALIFIED})(?:\s|$)", re.I | re.S)
ADD_COLUMN = re.compile(rf"ADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?({IDENT})", re.I)
DROP_COLUMN = re.compile(rf"DROP\s+COLUMN\s+(?:IF\s+EXISTS\s+)?({IDENT})", re.I)
CONSTRAINT_KEYWORDS = {"PRIMARY", "FOREIGN", "UNIQUE", "CHECK", "CONSTRAINT", "KEY", "EXCLUDE", "INDEX"}
NVARCHAR_PREFIX = re.compile(r"(?<![A-Za-z0-9_])[nN](?='(?:[^']|'')*')")


def _identifier(name: str) -> str:
    name = name.strip()
    parts = _split_top_level(name, sep=".") if "." in name else [name]
    return ".".join(p.strip().strip('`"[]') for p in parts)


def _skip_region(text: str, index: int):
    """(nuevo_indice, cerrado) si `index` inicia cadena, identificador entre comillas, comentario o $tag$."""
    char, length = text[index], len(text)
    if char == "'":
        pos = index + 1
        while True:
            close = text.find("'", pos)
            if close == -1:
                return length, False
            if close + 1 < length and text[close + 1] == "'":
                pos = close + 2
                continue
            return close + 1, True
    if char in '"`':
        close = text.find(char, index + 1)
        return (close + 1, True) if close != -1 else (length, False)
    if char == "[":
        close = text.find("]", index + 1)
        return (close + 1, True) if close != -1 else (length, False)
    if text.startswith("--", index) or char == "#":
        newline = text.find("\n", index)
        return (newline + 1, True) if newline != -1 else (length, True)
    if text.startswith("/*", index):
        close = text.find("*/", index + 2)
        return (close + 2, True) if close != -1 else (length, False)
    if char == "$":
        m = re.match(r"\$([A-Za-z_][A-Za-z0-9_]*)?\$", text[index:])
        if m:
            end_tag = f"${m.group(1) or ''}$"
            close = text.find(end_tag, index + m.end())
            return (close + len(end_tag), True) if close != -1 else (length, False)
    return None


def _only_comments_or_blank(text: str) -> bool:
    index, length = 0, len(text)
    while index < length:
        char = text[index]
        if char.isspace():
            index += 1
        elif text.startswith("--", index) or char == "#":
            newline = text.find("\n", index)
            index = newline + 1 if newline != -1 else length
        elif text.startswith("/*", index):
            close = text.find("*/", index + 2)
            if close == -1:
                return False
            index = close + 2
        else:
            return False
    return True


def _find_statement_end(text: str) -> int:
    index, length = 0, len(text)
    while index < length:
        region = _skip_region(text, index)
        if region is not None:
            new_index, closed = region
            if not closed:
                return -1
            index = new_index
            continue
        if text[index] == ";":
            return index
        index += 1
    return -1


def _split_top_level(text: str, sep: str = ",") -> list[str]:
    parts, start, depth, index, length = [], 0, 0, 0, len(text)
    while index < length:
        region = _skip_region(text, index)
        if region is not None:
            index = region[0]
            continue
        char = text[index]
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        elif char == sep and depth == 0:
            parts.append(text[start:index])
            start = index + 1
        index += 1
    parts.append(text[start:])
    return parts


def _split_values(body: str) -> list[list]:
    """Subconjunto de VALUES: textos, NULL, números y varias filas."""
    tuples: list[list] = []
    row: list = []
    token: list[str] = []
    quoted = was_quoted = False
    depth = index = 0
    while index < len(body):
        char = body[index]
        if char == "'":
            if quoted and index + 1 < len(body) and body[index + 1] == "'":
                token.append("'")
                index += 2
                continue
            if not quoted:
                was_quoted = True
            quoted = not quoted
        elif not quoted and char == "(":
            if depth != 0:
                raise FormatError("expresiones SQL anidadas no soportadas")
            depth = 1
        elif not quoted and char == "," and depth == 1:
            row.append(("".join(token).strip(), was_quoted))
            token, was_quoted = [], False
        elif not quoted and char == ")" and depth == 1:
            row.append(("".join(token).strip(), was_quoted))
            tuples.append(row)
            row, token, depth, was_quoted = [], [], 0, False
        elif depth == 1:
            token.append(char)
        elif char not in " ,\t\r\n":
            raise FormatError("sintaxis SQL VALUES no soportada")
        index += 1
    if quoted or depth:
        raise FormatError("instrucción SQL VALUES incompleta")
    return [[None if v.upper() == "NULL" and not q else v for v, q in r] for r in tuples]


def _schema_columns(names, is_candidate) -> dict:
    return {_identifier(n): SCHEMA_ONLY for n in names
            if _identifier(n).upper() not in CONSTRAINT_KEYWORDS and is_candidate(_identifier(n))}


def _columns_from_definition(body: str) -> list[str]:
    out = []
    for chunk in _split_top_level(body):
        m = re.match(rf"^({IDENT})", chunk.strip())
        if m:
            out.append(m.group(1))
    return out


def _handle_statement(statement: str, is_candidate):
    stripped = statement.strip()
    if not stripped:
        return None
    m = COPY.match(stripped)
    if m:
        return ("copy", _identifier(m.group(1)), [_identifier(x) for x in m.group(2).split(",")])
    m = INSERT.match(stripped)
    if m:
        table = _identifier(m.group(1))
        columns = [_identifier(x) for x in m.group(2).split(",")]
        try:
            tuples = _split_values(NVARCHAR_PREFIX.sub("", m.group(3)))
        except FormatError:
            return None
        rows = [(table, dict(zip(columns, v))) for v in tuples if len(columns) == len(v)]
        return ("rows", rows) if rows else None
    m = CREATE_TABLE.match(stripped)
    if m:
        cols = _schema_columns(_columns_from_definition(m.group(2)), is_candidate)
        return ("rows", [(_identifier(m.group(1)), cols)]) if cols else None
    m = ALTER_TABLE.match(stripped)
    if m:
        cols = _schema_columns((x.group(1) for x in ADD_COLUMN.finditer(stripped)), is_candidate)
        return ("rows", [(_identifier(m.group(1)), cols)]) if cols else None
    return None


def sql_records(stream, is_candidate=lambda name: True) -> Iterator[tuple[str, dict]]:
    """INSERT/COPY (filas) y CREATE/ALTER TABLE (columnas sin valor, sólo las que acepte `is_candidate`).

    Otras sentencias SQL se ignoran."""
    copying = None
    pending = ""
    for line in stream:
        if copying is not None:
            if line.rstrip("\r\n") == r"\.":
                copying = None
                continue
            table, columns = copying
            values = [None if v == r"\N" else v.replace(r"\t", "\t").replace(r"\n", "\n")
                      for v in line.rstrip("\r\n").split("\t")]
            if len(values) != len(columns):
                raise FormatError("fila COPY con número de columnas distinto")
            yield table, dict(zip(columns, values))
            continue
        if not pending.strip() and (line.strip().upper() == "GO" or line.strip() == "/"):
            continue
        pending += line
        while True:
            end = _find_statement_end(pending)
            if end == -1:
                break
            statement, pending = pending[:end], pending[end + 1:]
            outcome = _handle_statement(statement, is_candidate)
            if outcome is None:
                continue
            if outcome[0] == "copy":
                copying = (outcome[1], outcome[2])
                break
            yield from outcome[1]
    if (pending.strip() and not _only_comments_or_blank(pending)) or copying is not None:
        raise FormatError("exportación SQL incompleta")


def schema_events(name: str, data: bytes, *, typed=False) -> list[tuple]:
    """(tabla, 'add'|'drop', columna) en orden de aparición en un .sql de esquema; otros formatos no aportan.

    Permite reconstruir las columnas vigentes tras varias migraciones (CREATE, ADD COLUMN, DROP COLUMN)."""
    if format_of(name) != "sql":
        return []
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as e:
        raise FormatError("la exportación no es UTF-8") from e
    events: list[tuple[str, str, str]] = []
    pending = ""
    for line in io.StringIO(text):
        pending += line
        while True:
            end = _find_statement_end(pending)
            if end == -1:
                break
            statement, pending = pending[:end].strip(), pending[end + 1:]
            m = CREATE_TABLE.match(statement)
            if m:
                table = _identifier(m.group(1))
                for chunk in _split_top_level(m.group(2)):
                    match = re.match(rf"^({IDENT})\s+(\w+)", chunk.strip())
                    if match and _identifier(match[1]).upper() not in CONSTRAINT_KEYWORDS:
                        entry = (table, "add", _identifier(match[1]))
                        events.append(entry + (match[2].lower(),) if typed else entry)
                continue
            m = ALTER_TABLE.match(statement)
            if m:
                table = _identifier(m.group(1))
                if typed:
                    change = re.search(rf"\bALTER\s+COLUMN\s+({IDENT})\s+(?:SET\s+DATA\s+)?TYPE\s+(\w+)", statement, re.I)
                    if change:
                        events.append((table, "type", _identifier(change[1]), change[2].lower()))
                found = [(x.start(), "add", _identifier(x.group(1))) for x in ADD_COLUMN.finditer(statement)
                         if _identifier(x.group(1)).upper() not in CONSTRAINT_KEYWORDS]
                found += [(x.start(), "drop", _identifier(x.group(1))) for x in DROP_COLUMN.finditer(statement)]
                for pos, kind, col in sorted(found):
                    entry = (table, kind, col)
                    add = ADD_COLUMN.match(statement, pos)
                    token = statement[add.end():].strip().split() if add else []
                    events.append(entry + (token[0].lower().rstrip(",") if token else "unknown",) if typed else entry)
    return events

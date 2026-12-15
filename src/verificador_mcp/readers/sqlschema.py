"""Modelo estático de un esquema SQL reproducido sentencia a sentencia (SPEC §10, §14, §18; propuesta F04, F05).

Reconoce, por dialecto, lo que expresa el SQL de migraciones: tablas y columnas, claves foráneas con su
comportamiento de borrado, seguridad por fila (políticas), privilegios otorgados a roles y almacenamiento de
objetos con acceso público. Lo que un dialecto no expresa se declara como límite; nunca se aprueba por omisión.

El SQL examinado es un dato no confiable: solo se analiza, nunca se ejecuta.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterator, Optional

from .records import (
    CREATE_TABLE,
    IDENT,
    QUALIFIED,
    _find_statement_end,
    _identifier,
    _skip_region,
    _split_top_level,
)

DIALECTS = ("postgresql", "mysql", "sqlite", "sqlserver", "unknown")
ON_DELETE = re.compile(r"ON\s+DELETE\s+(CASCADE|SET\s+NULL|SET\s+DEFAULT|RESTRICT|NO\s+ACTION)", re.I)
REFERENCES = re.compile(rf"REFERENCES\s+({QUALIFIED})\s*(?:\(([^)]*)\))?(.*)", re.I | re.S)
FOREIGN_KEY = re.compile(rf"(?:CONSTRAINT\s+{IDENT}\s+)?FOREIGN\s+KEY\s*\(([^)]*)\)\s*REFERENCES\s+({QUALIFIED})\s*(?:\(([^)]*)\))?(.*)", re.I | re.S)
ALTER_TABLE = re.compile(rf"^ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?({QUALIFIED})\s+(.*)$", re.I | re.S)
DROP_TABLE = re.compile(rf"^DROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?({QUALIFIED}(?:\s*,\s*{QUALIFIED})*)", re.I)
CREATE_POLICY = re.compile(rf"^CREATE\s+POLICY\s+({IDENT})\s+ON\s+({QUALIFIED})\s*(.*)$", re.I | re.S)
DROP_POLICY = re.compile(rf"^DROP\s+POLICY\s+(?:IF\s+EXISTS\s+)?({IDENT})\s+ON\s+({QUALIFIED})", re.I)
GRANT = re.compile(r"^(GRANT|REVOKE)\s+(.+?)\s+ON\s+(.+?)\s+(?:TO|FROM)\s+(.+?)(?:\s+WITH\s+GRANT\s+OPTION)?$", re.I | re.S)
DEFAULT_PRIV = re.compile(r"^ALTER\s+DEFAULT\s+PRIVILEGES\s+(?:FOR\s+\S+\s+\S+\s+)?(?:IN\s+SCHEMA\s+(\S+)\s+)?(GRANT|REVOKE)\s+(.+?)\s+ON\s+TABLES\s+(?:TO|FROM)\s+(.+)$", re.I | re.S)
TABLE_PRIVS = {"SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER", "ALL", "ALL PRIVILEGES"}
TRIVIAL_TRUE = re.compile(r"^\(*\s*(true|1\s*=\s*1|'t'::boolean|'1'\s*=\s*'1')\s*\)*$", re.I)


@dataclass
class ForeignKey:
    table: str
    column: str
    ref_table: str
    ref_column: str
    on_delete: str  # cascade | set null | set default | restrict | no action | none (sin cláusula)
    locator: str


@dataclass
class Policy:
    name: str
    table: str
    command: str
    roles: list[str]
    using: Optional[str]
    check: Optional[str]
    permissive: bool
    locator: str


@dataclass
class Grant:
    privileges: list[str]
    target: str  # tabla canónica, o "schema.*" para todas las tablas de un esquema
    roles: list[str]
    locator: str
    default: bool = False  # ALTER DEFAULT PRIVILEGES


@dataclass
class Bucket:
    bucket_id: str
    public: Optional[bool]
    locator: str


@dataclass
class Table:
    name: str
    locator: str
    columns: dict[str, str] = field(default_factory=dict)  # columna -> localizador
    rls_enabled: Optional[bool] = None
    rls_forced: bool = False
    foreign_keys: list[ForeignKey] = field(default_factory=list)


@dataclass
class Schema:
    dialect: str = "unknown"
    tables: dict[str, Table] = field(default_factory=dict)
    policies: list[Policy] = field(default_factory=list)
    grants: list[Grant] = field(default_factory=list)
    buckets: list[Bucket] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    skipped: int = 0  # sentencias de interés que no se pudieron interpretar


def canon(name: str) -> str:
    """Nombre canónico: sin comillas, minúsculas y sin el esquema por defecto `public.`."""
    n = _identifier(name).lower()
    return n[len("public."):] if n.startswith("public.") else n


def _names(raw: str) -> list[str]:
    return [_identifier(x).strip() for x in _split_top_level(raw or "") if x.strip()]


def _strip_comments(text: str) -> str:
    out, i = [], 0
    while i < len(text):
        region = _skip_region(text, i)
        if region is None:
            out.append(text[i])
            i += 1
            continue
        end = region[0]
        chunk = text[i:end]
        out.append(" " if chunk.startswith(("--", "/*", "#")) else chunk)
        i = end
    return re.sub(r"\s+", " ", "".join(out)).strip()


def iter_statements(text: str) -> Iterator[tuple[str, int]]:
    """(sentencia sin comentarios, línea de inicio) respetando cadenas, identificadores y $tag$."""
    pos = 0
    n = len(text)
    while pos < n:
        # la búsqueda del fin parte de `pos` sin copiar el resto del archivo
        index, end = pos, -1
        while index < n:
            region = _skip_region(text, index)
            if region is not None:
                if not region[1]:
                    break
                index = region[0]
                continue
            if text[index] == ";":
                end = index
                break
            index += 1
        chunk = text[pos:end] if end != -1 else text[pos:]
        start = pos + (len(chunk) - len(chunk.lstrip()))
        clean = _strip_comments(chunk)
        if clean:
            yield clean, text.count("\n", 0, start) + 1
        if end == -1:
            break
        pos = end + 1


def detect_dialect(text: str, declared: Optional[str] = None) -> str:
    if declared:
        alias = {"postgres": "postgresql", "pg": "postgresql", "mariadb": "mysql", "mssql": "sqlserver", "sql server": "sqlserver"}
        d = alias.get(declared.lower(), declared.lower())
        return d if d in DIALECTS else "unknown"
    low = text.lower()
    score = {
        "postgresql": sum(k in low for k in ("create policy", "row level security", "::", "gen_random_uuid", "$$", "returning ", "uuid_generate", "to authenticated", "to anon")),
        "mysql": sum(k in low for k in ("engine=", "auto_increment", "delimiter ", "`")),
        "sqlite": sum(k in low for k in ("autoincrement", "pragma ", "without rowid")),
        "sqlserver": sum(k in low for k in ("identity(", "\ngo\n", "[dbo]", "nvarchar", "create security policy")),
    }
    best = max(score, key=score.get)
    return best if score[best] > 0 else "unknown"


def _fk_from_tail(table: str, column: str, ref: str, ref_col: Optional[str], tail: str, locator: str) -> ForeignKey:
    m = ON_DELETE.search(tail or "")
    action = re.sub(r"\s+", " ", m.group(1).lower()) if m else "none"
    return ForeignKey(table, column, canon(ref), (_identifier(ref_col.split(",")[0]).lower() if ref_col else ""), action, locator)


def _add_column(t: Table, definition: str, locator: str) -> None:
    m = re.match(rf"^({IDENT})\s*(.*)$", definition.strip(), re.S)
    if not m:
        return
    col, rest = _identifier(m.group(1)).lower(), m.group(2)
    t.columns[col] = locator
    r = REFERENCES.search(rest)
    if r:
        t.foreign_keys.append(_fk_from_tail(t.name, col, r.group(1), r.group(2), r.group(3), locator))


def _balanced(text: str, start: int) -> tuple[Optional[str], int]:
    """Expresión entre paréntesis balanceados que empieza en `text[start] == '('`."""
    if start >= len(text) or text[start] != "(":
        return None, start
    depth, i = 0, start
    while i < len(text):
        region = _skip_region(text, i)
        if region is not None:
            i = region[0]
            continue
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return text[start + 1:i].strip(), i + 1
        i += 1
    return None, len(text)


def _parse_policy(name: str, table: str, rest: str, locator: str) -> Policy:
    permissive = not re.search(r"\bAS\s+RESTRICTIVE\b", rest, re.I)
    cmd = re.search(r"\bFOR\s+(ALL|SELECT|INSERT|UPDATE|DELETE)\b", rest, re.I)
    roles_m = re.search(r"\bTO\s+(.+?)(?=\s+USING\b|\s+WITH\s+CHECK\b|$)", rest, re.I)
    using = check = None
    u = re.search(r"\bUSING\s*(?=\()", rest, re.I)
    if u:
        using, _ = _balanced(rest, u.end())
    c = re.search(r"\bWITH\s+CHECK\s*(?=\()", rest, re.I)
    if c:
        check, _ = _balanced(rest, c.end())
    roles = [r.lower() for r in _names(roles_m.group(1))] if roles_m else ["public"]
    return Policy(_identifier(name), canon(table), (cmd.group(1).lower() if cmd else "all"), roles, using, check, permissive, locator)


def _privs(raw: str) -> list[str]:
    out = []
    for p in _split_top_level(raw):
        word = re.sub(r"\(.*\)", "", p).strip().upper()
        out.append("ALL" if word.startswith("ALL") else word)
    return out


def _roles(raw: str) -> list[str]:
    roles = []
    for r in _split_top_level(raw):
        r = re.sub(r"(?i)^\s*(GROUP|ROLE|USER)\s+", "", r.strip())
        r = r.split("@")[0]  # MySQL 'usuario'@'host'
        roles.append(r.strip().strip("'\"`").lower())
    return [r for r in roles if r]


def apply_statement(schema: Schema, stmt: str, locator: str) -> None:
    up = stmt.lstrip()[:30].upper()
    m = CREATE_TABLE.match(stmt)
    if m and up.startswith("CREATE"):
        name = canon(m.group(1))
        t = Table(name, locator)
        for chunk in _split_top_level(m.group(2)):
            c = chunk.strip()
            fk = FOREIGN_KEY.match(c)
            if fk:
                for col in _names(fk.group(1)):
                    t.foreign_keys.append(_fk_from_tail(name, col.lower(), fk.group(2), fk.group(3), fk.group(4), locator))
            elif re.match(r"(?i)^(CONSTRAINT|PRIMARY|UNIQUE|CHECK|KEY|INDEX|EXCLUDE|FULLTEXT|SPATIAL|LIKE)\b", c):
                continue
            elif c:
                _add_column(t, c, locator)
        schema.tables[name] = t
        return
    m = DROP_TABLE.match(stmt)
    if m:
        for n in _names(m.group(1)):
            schema.tables.pop(canon(n), None)
        schema.policies[:] = [p for p in schema.policies if p.table not in {canon(n) for n in _names(m.group(1))}]
        return
    m = ALTER_TABLE.match(stmt)
    if m:
        name = canon(m.group(1))
        t = schema.tables.get(name) or schema.tables.setdefault(name, Table(name, locator))
        for action in _split_top_level(m.group(2)):
            a = action.strip()
            if re.match(r"(?i)^ENABLE\s+ROW\s+LEVEL\s+SECURITY", a):
                t.rls_enabled = True
            elif re.match(r"(?i)^DISABLE\s+ROW\s+LEVEL\s+SECURITY", a):
                t.rls_enabled = False
            elif re.match(r"(?i)^FORCE\s+ROW\s+LEVEL\s+SECURITY", a):
                t.rls_forced = True
            elif re.match(r"(?i)^NO\s+FORCE\s+ROW\s+LEVEL\s+SECURITY", a):
                t.rls_forced = False
            else:
                fk = re.match(rf"(?i)^ADD\s+{FOREIGN_KEY.pattern}", a, re.S)
                if fk:
                    for col in _names(fk.group(1)):
                        t.foreign_keys.append(_fk_from_tail(name, col.lower(), fk.group(2), fk.group(3), fk.group(4), locator))
                    continue
                add = re.match(r"(?i)^ADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?(.*)$", a, re.S)
                if add and not re.match(r"(?i)^(CONSTRAINT|PRIMARY|UNIQUE|CHECK|INDEX|KEY)\b", add.group(1)):
                    _add_column(t, add.group(1), locator)
                    continue
                drop = re.match(rf"(?i)^DROP\s+COLUMN\s+(?:IF\s+EXISTS\s+)?({IDENT})", a)
                if drop:
                    col = _identifier(drop.group(1)).lower()
                    t.columns.pop(col, None)
                    t.foreign_keys[:] = [f for f in t.foreign_keys if f.column != col]
        return
    m = CREATE_POLICY.match(stmt)
    if m:
        schema.policies.append(_parse_policy(m.group(1), m.group(2), m.group(3), locator))
        return
    m = DROP_POLICY.match(stmt)
    if m:
        schema.policies[:] = [p for p in schema.policies if not (p.name == _identifier(m.group(1)) and p.table == canon(m.group(2)))]
        return
    m = DEFAULT_PRIV.match(stmt)
    if m:
        if m.group(2).upper() == "GRANT":
            schema.grants.append(Grant(_privs(m.group(3)), f"{(m.group(1) or 'public').lower()}.*", _roles(m.group(4)), locator, default=True))
        return
    m = GRANT.match(stmt)
    if m:
        verb, privs, obj, roles = m.group(1).upper(), _privs(m.group(2)), m.group(3).strip(), _roles(m.group(4))
        if not set(privs) & TABLE_PRIVS:
            return  # USAGE/EXECUTE/etc. sobre esquemas o funciones: no son acceso a tablas
        obj_clean = re.sub(r"(?i)^TABLE\s+", "", obj)
        all_in = re.match(rf"(?i)^ALL\s+TABLES\s+IN\s+SCHEMA\s+({IDENT})", obj_clean)
        if re.match(r"(?i)^(SCHEMA|SEQUENCE|FUNCTION|PROCEDURE|ALL\s+SEQUENCES|ALL\s+FUNCTIONS|DATABASE|TYPE|DOMAIN|LANGUAGE)\b", obj_clean):
            return
        targets = [f"{_identifier(all_in.group(1)).lower()}.*"] if all_in else [canon(n) if not n.strip().endswith("*") else _identifier(n).lower() for n in _names(obj_clean)]
        for tgt in targets:
            for role in roles:
                if verb == "GRANT":
                    schema.grants.append(Grant(list(privs), tgt, [role], locator))
                else:
                    _revoke(schema, privs, tgt, role)
        return
    m = re.match(rf"(?i)^INSERT\s+INTO\s+({QUALIFIED})\s*\((.*?)\)\s*VALUES\s*(?=\()", stmt, re.S)
    if m and canon(m.group(1)) == "storage.buckets":
        values, _ = _balanced(stmt, m.end())
        cols = [c.strip().strip('"').lower() for c in _split_top_level(m.group(2))]
        vals = [v.strip().strip("'") for v in _split_top_level(values or "")]
        row = dict(zip(cols, vals))
        ident = row.get("id") or row.get("name")
        if ident:
            pub = str(row.get("public", "")).strip().lower()
            schema.buckets.append(Bucket(str(ident), (pub in ("true", "t", "1")) if pub else None, locator))


def _revoke(schema: Schema, privs: list[str], target: str, role: str) -> None:
    """REVOKE sobre (objeto, rol): ALL quita todo; si no, quita esos privilegios (ALL concedido se mantiene como límite)."""
    for g in schema.grants:
        if g.target == target and g.roles == [role]:
            g.privileges = [] if "ALL" in privs else [p for p in g.privileges if p not in privs]
    schema.grants[:] = [g for g in schema.grants if g.privileges]


def parse_schema(sources: list[tuple[str, str, bytes, Optional[str]]]) -> Schema:
    """Reproduce, en orden, los archivos (source_id, path, bytes, dialecto declarado)."""
    schema = Schema()
    texts, declared = [], None
    for _sid, path, data, dialect in sources:
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            schema.skipped += 1
            continue
        texts.append(text)
        declared = declared or dialect
        schema.sources.append(path)
        for stmt, line in iter_statements(text):
            apply_statement(schema, stmt, f"{path}:{line}")
    schema.dialect = detect_dialect("\n".join(texts), declared)
    return schema


def is_trivially_true(expr: Optional[str]) -> bool:
    return bool(expr is not None and TRIVIAL_TRUE.match(expr.strip()))


def grants_for(schema: Schema, table: str) -> list[Grant]:
    """Privilegios que alcanzan `table`: explícitos o por esquema/base (`x.*`).

    Una tabla sin esquema pertenece a `public` (PostgreSQL); en MySQL/SQL Server la base actual no consta en el
    SQL, así que un `base.*` se aplica de forma conservadora."""
    sch = table.split(".")[0] if "." in table else None
    out = []
    for g in schema.grants:
        if g.target == table:
            out.append(g)
        elif g.target.endswith(".*"):
            g_sch = g.target[:-2]
            if sch == g_sch or (sch is None and (g_sch == "public" or schema.dialect in ("mysql", "sqlserver", "unknown"))):
                out.append(g)
    return out


def cascade_closure(schema: Schema, roots: set[str]) -> set[str]:
    """Tablas cuyas filas se eliminan al borrar filas de `roots` por cadenas de FK con ON DELETE CASCADE."""
    reached, frontier = set(roots), set(roots)
    while frontier:
        nxt = set()
        for t in schema.tables.values():
            if t.name in reached:
                continue
            if any(fk.on_delete == "cascade" and fk.ref_table in frontier for fk in t.foreign_keys):
                nxt.add(t.name)
        reached |= nxt
        frontier = nxt
    return reached

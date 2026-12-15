"""Fase 1: análisis estático de esquemas SQL (seguridad por fila, privilegios, claves foráneas, buckets). Pilas sintéticas, no de un proyecto."""
from pathlib import Path

from helpers import make_target
from verificador_mcp.catalog import Catalog
from verificador_mcp.contracts import ReasonCode
from verificador_mcp.readers.sqlschema import cascade_closure, grants_for, is_trivially_true, parse_schema
from verificador_mcp.runner import run_check

CAT = Catalog(Path(__file__).resolve().parents[2] / "catalogs" / "CATALOGO_VALIDACIONES_MCP.json")

PG_BAD = """
-- esquema sintético PostgreSQL con defectos
create table public.customers (id uuid primary key references auth.users(id) on delete cascade, email text, full_name text);
create table public.orders (id serial primary key, customer_id uuid references auth.users(id) on delete set null, note text, amount numeric);
create table public.audit_notes (id serial primary key, order_id int references public.orders(id) on delete cascade, email text);
alter table public.customers enable row level security;
create policy "open" on public.customers for select to anon using (true);
grant select on public.customers to anon;
grant select, insert on public.orders to authenticated;
insert into storage.buckets (id, name, public) values ('avatars', 'avatars', true);
"""
PG_OK = """
create table public.customers (id uuid primary key references auth.users(id) on delete cascade, email text, full_name text);
create table public.orders (id serial primary key, customer_id uuid references auth.users(id) on delete cascade, note text, amount numeric);
alter table public.customers enable row level security;
alter table public.orders enable row level security;
create policy "own" on public.customers for select to authenticated using (id = auth.uid());
create policy "own" on public.orders for select to authenticated using (customer_id = auth.uid());
grant select on public.customers to authenticated;
insert into storage.buckets (id, name, public) values ('avatars', 'avatars', false);
"""


def inv(table, col, cls="personal"):
    return {"component": "sql", "operation": f"public.{table}", "direction": "store", "field_path": col, "type": "sql", "classification": cls, "purpose": "P1", "owner": "o"}


INV = [inv("customers", "email"), inv("customers", "full_name"), inv("orders", "note"), inv("orders", "customer_id", "identificador"),
       inv("orders", "amount", "tecnico"), inv("audit_notes", "email")]


def go(tmp, check, sql, m05=None, m09=None, inventory=INV, sources=None, evidence=None):
    ref = {"M01": {"inventory": inventory, "data_sources": sources if sources is not None else [{"source_id": "s", "path": "schema.sql"}]},
           "M05": m05 if m05 is not None else {"unauthenticated_roles": ["anon"]}, "M09": m09 if m09 is not None else {"subject_tables": ["auth.users"]}}
    p, r = make_target(tmp, reference=ref, evidence=evidence if evidence is not None else {"schema.sql": sql})
    res, cases, _ = run_check(p, r, check, CAT)
    return res, cases


def by(cases, rule):
    return [(c.status.value, c.observed) for c in cases if c.rule_id == rule]


def test_m05_row_level_security_missing_is_candidate_and_present_passes(tmp_path):
    _, bad = go(tmp_path / "a", "M05", PG_BAD)
    st = {o.split(":")[0]: s for s, o in by(bad, "M05.NO_ROW_LEVEL_SECURITY")}
    assert st["orders"] == "review_required" and st["customers"] == "passed" and "audit_notes" in st
    _, ok = go(tmp_path / "b", "M05", PG_OK)
    assert {s for s, _ in by(ok, "M05.NO_ROW_LEVEL_SECURITY")} == {"passed"}


def test_m05_permissive_policy_and_unauthenticated_grant_and_public_bucket(tmp_path):
    _, bad = go(tmp_path / "a", "M05", PG_BAD)
    assert [s for s, _ in by(bad, "M05.PERMISSIVE_POLICY")].count("review_required") == 1 and "siempre verdadera" in by(bad, "M05.PERMISSIVE_POLICY")[0][1]
    grant = [o for s, o in by(bad, "M05.UNAUTHENTICATED_GRANT_ON_PERSONAL_TABLE") if s == "review_required"]
    assert len(grant) == 1 and "customers" in grant[0] and "anon" in grant[0] and "políticas aplicables: open" in grant[0]
    blocked = """create table t (id int, email text); alter table t enable row level security;
                 create policy own on t for select to authenticated using (id = 1); grant select on t to anon;"""
    _, cases = go(tmp_path / "x", "M05", blocked, inventory=[inv("t", "email")])
    assert "ninguna política aplica a este rol" in [o for s, o in by(cases, "M05.UNAUTHENTICATED_GRANT_ON_PERSONAL_TABLE") if s == "review_required"][0]
    assert [s for s, _ in by(bad, "M05.PUBLIC_OBJECT_STORAGE")] == ["review_required"]
    _, ok = go(tmp_path / "b", "M05", PG_OK)
    for rule in ("M05.PERMISSIVE_POLICY", "M05.UNAUTHENTICATED_GRANT_ON_PERSONAL_TABLE", "M05.PUBLIC_OBJECT_STORAGE"):
        assert by(ok, rule) and {s for s, _ in by(ok, rule)} == {"passed"}, rule


def test_m05_unauthenticated_roles_come_from_the_operator_not_the_code(tmp_path):
    _, none = go(tmp_path / "a", "M05", PG_BAD, m05={})  # sin declarar 'anon' sólo PUBLIC cuenta
    assert {s for s, _ in by(none, "M05.UNAUTHENTICATED_GRANT_ON_PERSONAL_TABLE")} == {"passed"}
    _, pub = go(tmp_path / "b", "M05", "create table t (id int, email text);\ngrant select on t to public;", inventory=[inv("t", "email")])
    assert any(s == "review_required" for s, _ in by(pub, "M05.UNAUTHENTICATED_GRANT_ON_PERSONAL_TABLE"))


def test_m09_erasure_orphan_risk_set_null_and_transitive_survivors(tmp_path):
    _, bad = go(tmp_path / "a", "M09", PG_BAD)
    flagged = {o.split(":")[0]: o for s, o in by(bad, "M09.ERASURE_ORPHAN_RISK") if s == "review_required"}
    assert set(flagged) == {"orders"} and "SET NULL" in flagged["orders"]  # una causa raíz, no un hallazgo por tabla
    assert "audit_notes" in flagged["orders"] and "dependientes" in flagged["orders"]  # audit_notes se informa como dependiente
    assert any(s == "passed" for s, _ in by(bad, "M09.ERASURE_ORPHAN_RISK"))  # customers se elimina en cascada
    _, ok = go(tmp_path / "b", "M09", PG_OK)
    assert {s for s, _ in by(ok, "M09.ERASURE_ORPHAN_RISK")} == {"passed"}


def test_m09_orphan_risk_needs_subject_tables_and_source(tmp_path):
    res, cases = go(tmp_path / "a", "M09", PG_BAD, m09={})
    (c,) = [c for c in cases if c.rule_id == "M09.ERASURE_ORPHAN_RISK"]
    assert c.status.value == "inconclusive" and c.reason_code is ReasonCode.REFERENCE_MISSING
    res, cases = go(tmp_path / "b", "M09", "", sources=[{"source_id": "x", "path": "no-existe.sql"}], evidence={"otro.txt": "x"})
    (c,) = [c for c in cases if c.rule_id == "M09.ERASURE_ORPHAN_RISK"]
    assert c.status.value == "inconclusive" and c.reason_code is ReasonCode.EVIDENCE_NOT_PROVIDED


MYSQL = """
CREATE TABLE users (id INT PRIMARY KEY AUTO_INCREMENT) ENGINE=InnoDB;
CREATE TABLE profiles (id INT PRIMARY KEY, user_id INT, email VARCHAR(100),
  CONSTRAINT fk_u FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL) ENGINE=InnoDB;
GRANT SELECT ON shop.* TO 'web'@'%';
"""
SQLITE = "PRAGMA foreign_keys = ON;\nCREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT);\nCREATE TABLE profiles (id INTEGER, user_id INTEGER REFERENCES users(id) ON DELETE SET NULL, email TEXT);\n"


def test_other_dialects_keep_foreign_key_analysis_and_declare_rls_unsupported(tmp_path):
    ev = [inv("profiles", "email")]
    _, m09 = go(tmp_path / "a", "M09", MYSQL, m09={"subject_tables": ["users"]}, inventory=ev)
    assert any(s == "review_required" and "SET NULL" in o for s, o in by(m09, "M09.ERASURE_ORPHAN_RISK"))
    _, m05 = go(tmp_path / "b", "M05", MYSQL, m05={"unauthenticated_roles": ["web"]}, inventory=ev)
    (rls,) = by(m05, "M05.NO_ROW_LEVEL_SECURITY")
    assert rls[0] == "inconclusive" and "mysql" in rls[1]  # no se aprueba lo que no se sabe leer
    assert any(s == "review_required" for s, _ in by(m05, "M05.UNAUTHENTICATED_GRANT_ON_PERSONAL_TABLE"))
    _, lite = go(tmp_path / "c", "M09", SQLITE, m09={"subject_tables": ["users"]}, inventory=ev)
    assert any(s == "review_required" for s, _ in by(lite, "M09.ERASURE_ORPHAN_RISK"))


def test_schema_model_handles_alter_revoke_drop_and_dialect_detection():
    sql = """
    create table public.t (id int, secret_col text, owner_id uuid);
    alter table public.t add constraint fk foreign key (owner_id) references auth.users (id) on delete cascade;
    alter table public.t enable row level security;
    grant select, update on public.t to anon, authenticated;
    revoke update on public.t from anon;
    create policy p on public.t using (1=1);
    drop policy p on public.t;
    alter table public.t drop column owner_id;
    """
    s = parse_schema([("a", "a.sql", sql.encode(), None)])
    t = s.tables["t"]
    assert t.rls_enabled and "owner_id" not in t.columns and not t.foreign_keys  # DROP COLUMN quita la columna y su FK
    roles = {g.roles[0]: g.privileges for g in grants_for(s, "t")}
    assert roles == {"anon": ["SELECT"], "authenticated": ["SELECT", "UPDATE"]}
    assert s.policies == [] and s.dialect == "postgresql"
    assert is_trivially_true("(true)") and is_trivially_true("1 = 1") and not is_trivially_true("id = auth.uid()")
    assert cascade_closure(parse_schema([("a", "a.sql", b"create table c (id int, u int references users(id) on delete cascade); create table users (id int);", None)]), {"users"}) == {"users", "c"}


def test_schema_dialect_can_be_declared_by_the_operator():
    s = parse_schema([("a", "a.sql", b"create table t (id int);", "postgres")])
    assert s.dialect == "postgresql"

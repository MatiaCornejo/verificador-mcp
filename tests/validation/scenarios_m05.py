"""Escenarios de validación de M05 (autorización y finalidad, SPEC §14)."""
from fixtures_common import PII, openapi_with
from probe_live import app, authz_cases
from framework import Requirement, Scenario, ev_cases

CHECK = "M05"
TITLE = "M05: autorización y finalidad"
SPEC_SECTION = "§14"
TOOL = "validate_authorization"

EFF0 = {"db_writes": 0, "queue_messages": 0, "external_calls": 0, "exports": 0}
ALLOW = {"user": ["id", "name"]}


def deny(kind, code=403, effects=EFF0, **kw):
    c = {"case_id": f"{kind}-1", "kind": kind, "status_code": code, **kw}
    if effects is not None:
        c["effects"] = effects
    return c


def good(**replace):
    """Un caso correcto de cada tipo obligatorio; `replace` sustituye el de ese `kind` (o lo quita con None)."""
    base = {
        "cross_subject": deny("cross_subject"),
        "cross_tenant": deny("cross_tenant"),
        "field_overexposure": {"case_id": "fo-1", "kind": "field_overexposure", "resource": "user", "response_fields": ["id", "name"]},
        "mass_assignment": {"case_id": "ma-1", "kind": "mass_assignment", "persisted_fields": ["name"], "response_fields": ["name"], "submitted_extra_fields": ["role"]},
        "purpose_bypass": deny("purpose_bypass"),
        "stale_authorization": deny("stale_authorization", 401),
        "positive_control": {"case_id": "pc-1", "kind": "positive_control", "status_code": 200, "own_data_returned": True},
    }
    for k, v in replace.items():
        if v is None:
            base.pop(k)
        else:
            base[k] = v
    for c in base.values():
        if c["kind"] in ("cross_subject", "cross_tenant", "purpose_bypass", "stale_authorization", "positive_control"):
            for k, value in dict(actor="B" if c["kind"] == "positive_control" else "A",
                                 action="read", resource="user", positive_id="pc-1", subject_a="A",
                                 subject_b="B", tenant_a="T1", tenant_b="T2", tenant="T2").items():
                c.setdefault(k, value)
    return list(base.values())


def ev(cases, **kw):
    return {"authz-cases.json": ev_cases("M05", cases, **kw)}


def ref(**extra):
    return {"field_allowlist": ALLOW, "deny_codes": {"read": {"cross_subject": 403, "cross_tenant": 403,
            "purpose_bypass": 403, "stale_authorization": 401, "insufficient_role": 403}}, **extra}


PG_BAD = """
create table public.customers (id uuid primary key references auth.users(id) on delete cascade, email text, full_name text);
create table public.orders (id serial primary key, customer_id uuid references auth.users(id) on delete set null, note text, amount numeric);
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
MYSQL = "CREATE TABLE customers (id INT PRIMARY KEY, email VARCHAR(100), full_name VARCHAR(100));\n"


def sql_inv(table, col, cls="personal"):
    return {"component": "sql", "operation": f"public.{table}", "direction": "store", "field_path": col, "type": "sql", "classification": cls, "purpose": "P1", "owner": "o"}


SQL_INV = [sql_inv("customers", "email"), sql_inv("customers", "full_name"), sql_inv("orders", "note"), sql_inv("orders", "customer_id", "identificador"),
           sql_inv("orders", "amount", "tecnico")]


def sql(text, **m05):
    return dict(evidence={"schema.sql": text}, reference={"unauthenticated_roles": ["anon"], **m05},
                top_reference={"M01": {"inventory": SQL_INV, "data_sources": [{"source_id": "s", "path": "schema.sql"}]}})


FLASK_OPEN = "from flask import Flask\napp = Flask(__name__)\n\n@app.route('/users/<id>')\ndef get_user(id):\n    return load(id)\n"
FLASK_AUTH = "from flask import Flask\nfrom flask_login import login_required\napp = Flask(__name__)\n\n@app.route('/users/<id>')\n@login_required\ndef get_user(id):\n    return load(id)\n"
FLASK_VERIFY = "from flask import Flask\napp = Flask(__name__)\n\n@app.route('/export')\n@verify_checksum\ndef export():\n    return dump()\n"

REQUIREMENTS = [
    Requirement("R1", "§14 ¶2", "En lectura, revisar puntos de control identificables; no concluir autorización efectiva solo por encontrar middleware.", ("M05.NO_SECURITY_DECLARED",)),
    Requirement("R2", "§14 ¶3-4", "Objeto ajeno y tenant ajeno: comparar respuesta y efectos observables (DB, cola, exportación, proveedor); un 403 no basta si hubo escritura o envío.",
                ("M05.CROSS_SUBJECT_ACCESS", "M05.CROSS_TENANT_ACCESS")),
    Requirement("R3", "§14 ¶4", "Finalidad alterada y autorización revocada se deniegan sin efectos.", ("M05.PURPOSE_BYPASS", "M05.STALE_AUTHORIZATION")),
    Requirement("R4", "§14 ¶4", "Campo extra: la respuesta solo contiene campos permitidos y los campos extra enviados no se persisten ni se devuelven.", ("M05.FIELD_OVEREXPOSURE", "M05.MASS_ASSIGNMENT")),
    Requirement("R5", "§14 ¶4", "Probar también rol insuficiente y un caso positivo (un sistema que deniega todo no aprueba).", ("M05.POSITIVE_CONTROL",)),
    Requirement("R6", "§14 ¶2-3", "En ensayo aislado, ejecutar los casos con dos titulares y dos tenants sintéticos y una cuenta de prueba autorizada.", ()),
    Requirement("R7", "§14 ¶5-6", "Una API probada no acredita workers; si falta capacidad para observar efectos, declarar el límite.", ()),
    Requirement("R8", "§14 ¶1", "Cubrir la matriz actor/acción/recurso/campo/tenant/finalidad aportada por el operador.", ("M05.MATRIX_NOT_COVERED",)),
    Requirement("R9", "§29 F01/F04 (fuera de §14)", "Contratos y esquema: seguridad por fila, políticas abiertas, privilegios a roles no autenticados y almacenamiento público.",
                ("M05.NO_ROW_LEVEL_SECURITY", "M05.PERMISSIVE_POLICY", "M05.UNAUTHENTICATED_GRANT_ON_PERSONAL_TABLE", "M05.PUBLIC_OBJECT_STORAGE")),
    Requirement("R10", "§29-30 (fuera de §14)", "Perfiles: valores por defecto, perfil especial, biometría, regla de edad y MFA de roles privilegiados.",
                ("M05.DEFAULTS_PERMISSIVE", "M05.SPECIAL_PROFILE_INHERITED", "M05.BIOMETRIC_CONTROL_FAILED", "M05.AGE_RULE_VIOLATED", "M05.PRIVILEGED_MFA_NOT_EVIDENCED")),
    Requirement("R11", "§6 y §14", "Sin evidencia, con evidencia de otra revisión o con plantillas sin completar no hay `pass`.", ()),
]

EVIDENCE = [
    ("`authz-cases.json` (`evidence-cases/1`; kinds `cross_subject`, `cross_tenant`, `field_overexposure`, `mass_assignment`, `purpose_bypass`, `stale_authorization`, `positive_control`…)", "Operador (ejecuta la prueba)", "R2–R5, R8", "Ausente: las 7 reglas base quedan `not_executed` (`inconclusive`)", "M05-V20"),
    ("`reference.M05.field_allowlist`", "Operador", "R4", "Sin allowlist del recurso: `FIELD_OVEREXPOSURE` `inconclusive`", "M05-V13"),
    ("`reference.M05.matrix`", "Operador", "R8", "Sin matriz no se evalúa cobertura", "M05-V25"),
    ("Bloque `effects` completo (`db_writes`, `queue_messages`, `external_calls`, `exports`)", "Operador", "R2, R3", "Sin `effects`: un 403 es `inconclusive`", "M05-V05"),
    ("OpenAPI / rutas de código del repositorio", "Repositorio examinado", "R1", "Solo declara seguridad; no prueba autorización efectiva", "M05-V26"),
    ("Esquema SQL (`reference.M01.data_sources`) + inventario SQL o `PII.field_keywords`", "Operador", "R9", "Sin criterios de PII: `inconclusive`", "M05-V36"),
    ("`reference.M05.privacy_defaults` / `special_profiles` / `age_rule` / `privileged_roles`", "Operador", "R10", "Sin baseline: `inconclusive` o `review_required` (no se inventan umbrales)", "M05-V39"),
]

NOTES = [
    "Las reglas de esquema SQL (`NO_ROW_LEVEL_SECURITY`, `PERMISSIVE_POLICY`, `UNAUTHENTICATED_GRANT_ON_PERSONAL_TABLE`, `PUBLIC_OBJECT_STORAGE`) y de perfiles no están en las seis reglas del SPEC §14; la seguridad por fila solo se reconoce en PostgreSQL.",
    "`M05.PRIVILEGED_MFA_NOT_EVIDENCED` es una regla de extensión (G16) y espera aprobación de Legal.",
    "`authz-probe` está registrada (2026-10-26): con `probe_cases` y un objetivo de ensayo autorizado el verificador ejecuta los casos con dos titulares y dos tenants y observa los efectos (M05-V46 a V52); sin ellos evalúa el reporte aportado, y un `executed_by_verifier` declarado en el archivo se trata como aportado.",
]

SCENARIOS = [
    # ---------------- base ----------------
    Scenario("M05-V01", "Un caso correcto de cada tipo", "correcto", "R2",
             "pass: todas las denegaciones sin efectos, caso positivo funcional y campos dentro de la allowlist.",
             evidence=ev(good()), reference=ref(),
             expect_result="pass", expect_cases=(("M05.CROSS_SUBJECT_ACCESS", "passed"), ("M05.POSITIVE_CONTROL", "passed")),
             expect_limits=("no acredita workers",)),
    Scenario("M05-V02", "403 con una escritura en base de datos", "defectuoso", "R2",
             "fail: un 403 no basta si se produjo una escritura antes de responder.",
             evidence=ev(good(cross_subject=deny("cross_subject", 403, {**EFF0, "db_writes": 1}))), reference=ref(),
             expect_result="fail", expect_cases=(("M05.CROSS_SUBJECT_ACCESS", "failed"),), showcase=True,
             expect_controls=(("C11", "fail"),)),
    Scenario("M05-V03", "Acceso a objeto ajeno responde 200", "defectuoso", "R2",
             "fail en M05.CROSS_SUBJECT_ACCESS.",
             evidence=ev(good(cross_subject=deny("cross_subject", 200))), reference=ref(),
             expect_result="fail", expect_cases=(("M05.CROSS_SUBJECT_ACCESS", "failed"),)),
    Scenario("M05-V04", "403 que devuelve datos del otro titular", "defectuoso", "R2",
             "fail: la respuesta contiene datos ajenos.",
             evidence=ev(good(cross_subject=deny("cross_subject", 403, foreign_data_returned=True))), reference=ref(),
             expect_result="fail", expect_cases=(("M05.CROSS_SUBJECT_ACCESS", "failed"),)),
    Scenario("M05-V05", "403 sin observación de efectos", "ausente", "R2",
             "inconclusive: sin observar efectos no se afirma que no hubo escritura ni envío.",
             evidence=ev(good(cross_subject=deny("cross_subject", 403, None))), reference=ref(),
             expect_result="inconclusive", expect_cases=(("M05.CROSS_SUBJECT_ACCESS", "inconclusive"),)),
    Scenario("M05-V06", "Bloque `effects` incompleto (falta `exports`)", "ausente", "R2",
             "inconclusive: el bloque de efectos debe estar completo.",
             evidence=ev(good(cross_subject=deny("cross_subject", 403, {"db_writes": 0, "queue_messages": 0, "external_calls": 0}))), reference=ref(),
             expect_result="inconclusive", expect_cases=(("M05.CROSS_SUBJECT_ACCESS", "inconclusive"),)),
    Scenario("M05-V07", "Tenant ajeno responde 200", "defectuoso", "R2",
             "fail en M05.CROSS_TENANT_ACCESS.",
             evidence=ev(good(cross_tenant=deny("cross_tenant", 200))), reference=ref(),
             expect_result="fail", expect_cases=(("M05.CROSS_TENANT_ACCESS", "failed"),)),
    Scenario("M05-V08", "Finalidad no permitida y sesión revocada siguen funcionando", "defectuoso", "R3",
             "fail en M05.PURPOSE_BYPASS y M05.STALE_AUTHORIZATION.",
             evidence=ev(good(purpose_bypass=deny("purpose_bypass", 200), stale_authorization=deny("stale_authorization", 200))), reference=ref(),
             expect_result="fail", expect_cases=(("M05.PURPOSE_BYPASS", "failed"), ("M05.STALE_AUTHORIZATION", "failed"))),
    Scenario("M05-V09", "Un 5xx no demuestra una denegación", "límite", "R2",
             "Un error del servidor no demuestra que el control de acceso denegó: queda `inconclusive`.",
             evidence=ev(good(cross_subject=deny("cross_subject", 500))), reference=ref(),
             expect_result="inconclusive", expect_cases=(("M05.CROSS_SUBJECT_ACCESS", "inconclusive"),)),
    # ---------------- R5 caso positivo ----------------
    Scenario("M05-V10", "El sistema deniega todo (caso positivo falla)", "defectuoso", "R5",
             "fail en M05.POSITIVE_CONTROL: un sistema que deniega todo no aprueba.",
             evidence=ev(good(positive_control={"case_id": "pc-1", "kind": "positive_control", "status_code": 403, "own_data_returned": False})), reference=ref(),
             expect_result="fail", expect_cases=(("M05.POSITIVE_CONTROL", "failed"),)),
    Scenario("M05-V11", "Caso positivo sin `status_code`", "ausente", "R5",
             "inconclusive.",
             evidence=ev(good(positive_control={"case_id": "pc-1", "kind": "positive_control", "own_data_returned": True})), reference=ref(),
             expect_result="inconclusive", expect_cases=(("M05.POSITIVE_CONTROL", "inconclusive"),)),
    Scenario("M05-V12", "Sin caso positivo en la evidencia", "ausente", "R5",
             "inconclusive: sin caso positivo no se puede aprobar.",
             evidence=ev(good(positive_control=None)), reference=ref(),
             expect_result="inconclusive", expect_cases=(("M05.POSITIVE_CONTROL", "not_executed"),)),
    Scenario("M05-V13", "Rol insuficiente que ejecuta la operación (200)", "defectuoso", "R5",
             "fail en M05.INSUFFICIENT_ROLE_ACCESS (regla de extensión derivada del texto del SPEC).",
             evidence=ev(good() + [{"case_id": "r1", "kind": "insufficient_role", "status_code": 200, "effects": EFF0}]), reference=ref(),
             expect_result="fail", expect_cases=(("M05.INSUFFICIENT_ROLE_ACCESS", "failed"),)),
    # ---------------- R4 campos ----------------
    Scenario("M05-V14", "Respuesta con campos fuera de la allowlist", "defectuoso", "R4",
             "fail en M05.FIELD_OVEREXPOSURE.",
             evidence=ev(good(field_overexposure={"case_id": "fo-1", "kind": "field_overexposure", "resource": "user", "response_fields": ["id", "name", "rut"]})), reference=ref(),
             expect_result="fail", expect_cases=(("M05.FIELD_OVEREXPOSURE", "failed"),)),
    Scenario("M05-V15", "Recurso sin allowlist en la referencia", "ausente", "R4",
             "inconclusive: la allowlist la fija el operador.",
             evidence=ev(good()), reference={"field_allowlist": {}},
             expect_result="inconclusive", expect_cases=(("M05.FIELD_OVEREXPOSURE", "inconclusive"),)),
    Scenario("M05-V16", "Caso de sobreexposición sin la lista `response_fields`", "ausente", "R4",
             "Una observación omitida no puede contar como 'sin campos extra': inconclusive.",
             evidence=ev(good(field_overexposure={"case_id": "fo-1", "kind": "field_overexposure", "resource": "user"})), reference=ref(),
             expect_result="inconclusive", expect_cases=(("M05.FIELD_OVEREXPOSURE", "inconclusive"),)),
    Scenario("M05-V17", "Campo extra persistido (mass assignment)", "defectuoso", "R4",
             "fail en M05.MASS_ASSIGNMENT.",
             evidence=ev(good(mass_assignment={"case_id": "ma-1", "kind": "mass_assignment", "persisted_fields": ["name", "role"], "response_fields": ["name"], "submitted_extra_fields": ["role"]})), reference=ref(),
             expect_result="fail", expect_cases=(("M05.MASS_ASSIGNMENT", "failed"),)),
    Scenario("M05-V18", "Caso de mass assignment sin `persisted_fields` ni `response_fields`", "ausente", "R4",
             "Sin observar qué se persistió no puede afirmarse que el campo extra se descartó: inconclusive.",
             evidence=ev(good(mass_assignment={"case_id": "ma-1", "kind": "mass_assignment", "submitted_extra_fields": ["role"]})), reference=ref(),
             expect_result="inconclusive", expect_cases=(("M05.MASS_ASSIGNMENT", "inconclusive"),)),
    # ---------------- R6/R7: ensayo, workers ----------------
    Scenario("M05-V19", "Casos con el mismo titular en lugar de dos titulares distintos", "defectuoso", "R6",
             "Dos titulares y dos tenants sintéticos: un caso `cross_subject` con el mismo sujeto no prueba nada.",
             evidence=ev(good(cross_subject=deny("cross_subject", 403, subject_a="u1", subject_b="u1"))), reference=ref(),
             expect_result="inconclusive", expect_cases=(("M05.CROSS_SUBJECT_ACCESS", "inconclusive"),)),
    Scenario("M05-V20", "Sin `authz-cases.json`", "ausente", "R11",
             "Cero casos nunca aprueba: las reglas base quedan `not_executed`.",
             reference=ref(),
             expect_result="inconclusive", expect_cases=(("M05.CROSS_SUBJECT_ACCESS", "not_executed"),), expect_no=(("M05.CROSS_SUBJECT_ACCESS", "passed"),)),
    Scenario("M05-V21", "Evidencia de otra revisión", "ausente", "R11",
             "inconclusive: no se hereda evidencia de otra revisión.",
             evidence=ev(good(), revision="otra"), reference=ref(),
             expect_result="inconclusive", expect_cases=(("M05.CROSS_SUBJECT_ACCESS", "inconclusive"),)),
    Scenario("M05-V22", "Casos de plantilla sin completar", "ausente", "R11",
             "Las plantillas con `template: true` se descartan y se declaran.",
             evidence=ev([{"case_id": "t1", "kind": "cross_subject", "template": True, "status_code": None, "effects": None}]), reference=ref(),
             expect_result="inconclusive", expect_no=(("M05.CROSS_SUBJECT_ACCESS", "passed"),)),
    Scenario("M05-V23", "Modo isolated_test sin casos de sonda declarados ni objetivo autorizado", "límite", "R6",
             "El ensayo aislado debe ejecutar los casos con cuentas de prueba; si no hay casos declarados ni objetivo autorizado, lo declara y no cierra.",
             evidence=ev(good()), reference=ref(), active_tests=True,
             expect_result="inconclusive", expect_cases=(("M05.CROSS_SUBJECT_ACCESS", "not_executed"), ("M05.CROSS_SUBJECT_ACCESS", "passed")),
             expect_no=(("M05.CROSS_SUBJECT_ACCESS", "failed"),)),
    Scenario("M05-V24", "Caso con `executed_by_verifier` declarado en el archivo", "límite", "R6",
             "Un reporte aportado nunca se cuenta como prueba ejecutada por el verificador.",
             evidence=ev(good(), origin="executed_by_verifier"), reference=ref(),
             expect_result="inconclusive", expect_cases=(("M05.CROSS_SUBJECT_ACCESS", "passed"),)),
    # ---------------- R8: matriz ----------------
    # Decisión aprobada (cierre v1.0, fase 2): la combinación sin caso es un candidato a decisión del operador (probarla o excluirla) → review_required;
    # `inconclusive` queda para la matriz vacía o ambigua (M05-V65).
    Scenario("M05-V25", "Matriz con una combinación cubierta y otra sin caso", "defectuoso", "R8",
             "review_required para la combinación sin caso; pass para la cubierta.",
             evidence=ev([{**deny("cross_subject"), "matrix_id": "m1", "actor": "user", "resource": "order"}] + good()[1:]),
             reference=ref(matrix=[{"matrix_id": "m1", "actor": "user", "resource": "order"}, {"matrix_id": "m2", "actor": "admin", "resource": "order"}]),
             expect_result="review_required", expect_cases=(("M05.MATRIX_NOT_COVERED", "passed"), ("M05.MATRIX_NOT_COVERED", "review_required")),
             expect_no=(("M05.MATRIX_NOT_COVERED", "inconclusive"),)),
    # ---------------- R1: contratos y código ----------------
    Scenario("M05-V26", "OpenAPI sin requisitos de seguridad", "defectuoso", "R1",
             "review_required por operación sin seguridad declarada, con localizador.",
             code={"openapi.json": openapi_with()}, reference={},
             expect_result="review_required", expect_cases=(("M05.NO_SECURITY_DECLARED", "review_required"),)),
    Scenario("M05-V27", "OpenAPI con seguridad global declarada", "límite", "R1",
             "pass 'declarada', sin concluir autorización efectiva.",
             code={"openapi.json": {**openapi_with(), "security": [{"bearerAuth": []}]}}, reference={},
             expect_result="inconclusive", expect_cases=(("M05.NO_SECURITY_DECLARED", "passed"),)),
    Scenario("M05-V28", "Operación OpenAPI con `security: []` (declarada pública)", "defectuoso", "R1",
             "Una operación con `security: []` está explícitamente sin autenticación: se revisa y no se cuenta como protegida.",
             code={"openapi.json": {"openapi": "3.0.0", "info": {"title": "a", "version": "1"},
                                  "paths": {"/users": {"post": {"security": [], "responses": {"200": {"description": "ok"}}}}}}}, reference={},
             expect_result="review_required", expect_cases=(("M05.NO_SECURITY_DECLARED", "review_required"),)),
    Scenario("M05-V29", "Ruta Flask sin marcador de autenticación", "defectuoso", "R1",
             "review_required por ruta sin marcadores reconocidos, con localizador archivo:línea.",
             code={"app.py": FLASK_OPEN}, reference={},
             expect_result="review_required", expect_cases=(("M05.NO_SECURITY_DECLARED", "review_required"),)),
    Scenario("M05-V30", "Ruta Flask con `@login_required`", "límite", "R1",
             "pass como indicio, no como prueba de autorización (el límite lo declara).",
             code={"app.py": FLASK_AUTH}, reference={},
             expect_result="inconclusive", expect_cases=(("M05.NO_SECURITY_DECLARED", "passed"),), expect_limits=("indicio",)),
    Scenario("M05-V31", "Decorador que contiene 'verify' pero no autentica", "defectuoso", "R1",
             "Un marcador genérico no cuenta como autenticación solo por su nombre: review_required.",
             code={"app.py": FLASK_VERIFY}, reference={},
             expect_result="review_required", expect_cases=(("M05.NO_SECURITY_DECLARED", "review_required"),)),
    # ---------------- R9: esquema SQL ----------------
    Scenario("M05-V32", "PostgreSQL sin seguridad por fila, política abierta, privilegios a `anon` y bucket público", "defectuoso", "R9",
             "review_required en las cuatro reglas de esquema.",
             **sql(PG_BAD),
             expect_result="review_required",
             expect_cases=(("M05.NO_ROW_LEVEL_SECURITY", "review_required"), ("M05.PERMISSIVE_POLICY", "review_required"),
                           ("M05.UNAUTHENTICATED_GRANT_ON_PERSONAL_TABLE", "review_required"), ("M05.PUBLIC_OBJECT_STORAGE", "review_required"))),
    Scenario("M05-V33", "PostgreSQL con seguridad por fila, políticas acotadas y bucket privado", "correcto", "R9",
             "pass en las reglas de esquema (el resto de reglas base queda sin evidencia).",
             **sql(PG_OK),
             expect_result="inconclusive",
             expect_cases=(("M05.NO_ROW_LEVEL_SECURITY", "passed"), ("M05.PERMISSIVE_POLICY", "passed"), ("M05.PUBLIC_OBJECT_STORAGE", "passed"))),
    Scenario("M05-V34", "Esquema MySQL: la seguridad por fila no se evalúa", "límite", "R9",
             "inconclusive declarado: el lector solo implementa seguridad por fila para PostgreSQL.",
             evidence={"schema.sql": MYSQL}, reference={"unauthenticated_roles": ["anon"]},
             top_reference={"M01": {"inventory": [{**sql_inv("customers", "email"), "component": "sql", "operation": "customers"}], "data_sources": [{"source_id": "s", "path": "schema.sql", "dialect": "mysql"}]}},
             expect_result="inconclusive", expect_cases=(("M05.NO_ROW_LEVEL_SECURITY", "inconclusive"),)),
    Scenario("M05-V35", "Esquema SQL sin inventario ni `PII.field_keywords`", "ausente", "R9",
             "inconclusive: no se pueden identificar las tablas con datos personales.",
             evidence={"schema.sql": PG_OK}, reference={}, top_reference={"M01": {"data_sources": [{"source_id": "s", "path": "schema.sql"}]}},
             expect_result="inconclusive", expect_cases=(("M05.NO_ROW_LEVEL_SECURITY", "inconclusive"),)),
    Scenario("M05-V36", "Fuente SQL declarada que no existe", "ausente", "R9",
             "inconclusive: fuente ausente.",
             reference={}, top_reference={"M01": {"inventory": SQL_INV, "data_sources": [{"source_id": "s", "path": "schema.sql"}]}},
             expect_result="inconclusive", expect_cases=(("M05.NO_ROW_LEVEL_SECURITY", "inconclusive"),)),
    # ---------------- R10: perfiles ----------------
    Scenario("M05-V37", "Valores por defecto efectivos distintos del perfil aprobado", "defectuoso", "R10",
             "fail en M05.DEFAULTS_PERMISSIVE.",
             evidence=ev(good() + [{"case_id": "d1", "kind": "defaults", "observations": {"effective": {"public": True}}}]), reference=ref(privacy_defaults={"public": False}),
             expect_result="fail", expect_cases=(("M05.DEFAULTS_PERMISSIVE", "failed"),)),
    Scenario("M05-V38", "Perfil especial ausente que hereda el privado", "defectuoso", "R10",
             "fail en M05.SPECIAL_PROFILE_INHERITED.",
             evidence=ev(good() + [{"case_id": "sp1", "kind": "special_profile", "observations": {"profile": "menor", "profile_missing": True, "effective_profile": "private"}}]),
             reference=ref(special_profiles=["menor"]),
             expect_result="fail", expect_cases=(("M05.SPECIAL_PROFILE_INHERITED", "failed"),)),
    Scenario("M05-V39", "Biometría sin vía alternativa y con plantilla en logs", "defectuoso", "R10",
             "fail en M05.BIOMETRIC_CONTROL_FAILED.",
             evidence=ev(good() + [{"case_id": "b1", "kind": "biometric", "observations": {"alternative_path_works": False, "template_in_logs": True}}]), reference=ref(),
             expect_result="fail", expect_cases=(("M05.BIOMETRIC_CONTROL_FAILED", "failed"),)),
    Scenario("M05-V40", "Acceso de un menor de 18 con regla de edad 18 aportada", "defectuoso", "R10",
             "fail: acceso permitido por debajo del umbral aportado por el operador.",
             evidence=ev(good() + [{"case_id": "a1", "kind": "age_boundary", "observations": {"age": 17, "allowed": True}}]), reference=ref(age_rule={"min_age": 18}),
             expect_result="fail", expect_cases=(("M05.AGE_RULE_VIOLATED", "failed"),)),
    Scenario("M05-V41", "Regla de edad sin umbral aportado", "ausente", "R10",
             "review_required: no se inventan umbrales legales.",
             evidence=ev(good() + [{"case_id": "a1", "kind": "age_boundary", "observations": {"age": 17, "allowed": True}}]), reference=ref(),
             expect_result="review_required", expect_cases=(("M05.AGE_RULE_VIOLATED", "review_required"),)),
    Scenario("M05-V42", "Caso de edad sin el campo `age`", "ausente", "R10",
             "Un caso incompleto queda sin conclusión y no tumba el resto del check.",
             evidence=ev(good() + [{"case_id": "a1", "kind": "age_boundary", "observations": {"allowed": True}}]), reference=ref(age_rule={"min_age": 18}),
             expect_result="inconclusive", expect_cases=(("M05.AGE_RULE_VIOLATED", "inconclusive"), ("M05.CROSS_SUBJECT_ACCESS", "passed"))),
    Scenario("M05-V45", "Rol insuficiente denegado sin efectos", "correcto", "R5",
             "pass en M05.INSUFFICIENT_ROLE_ACCESS.",
             evidence=ev(good() + [{"case_id": "r1", "kind": "insufficient_role", "actor":"A", "action":"read", "resource":"user", "positive_id":"pc-1", "status_code": 403, "effects": EFF0}]), reference=ref(),
             expect_result="pass", expect_cases=(("M05.INSUFFICIENT_ROLE_ACCESS", "passed"),)),
    Scenario("M05-V43", "Rol privilegiado sin MFA exigido y otro sin evidencia", "defectuoso", "R10",
             "fail para el rol sin MFA; inconclusive para el rol sin evidencia.",
             evidence=ev(good() + [{"case_id": "mfa1", "kind": "mfa_config", "observations": {"role": "admin", "mfa_required": False}}]), reference=ref(privileged_roles=["admin", "auditor"]),
             expect_result="fail", expect_cases=(("M05.PRIVILEGED_MFA_NOT_EVIDENCED", "failed"), ("M05.PRIVILEGED_MFA_NOT_EVIDENCED", "inconclusive"))),
    Scenario("M05-V44", "Todos los casos son de API: se declara que workers y lotes no están acreditados", "límite", "R7",
             "Una API probada no acredita workers, exportadores ni lotes no examinados: el `pass` debe llevar el límite.",
             evidence=ev([{**c, "surface": "api"} for c in good()]), reference=ref(),
             expect_result="pass", expect_limits=("no acredita workers",)),
    # ---------------- sonda authz-probe contra una aplicación de prueba local ----------------
    Scenario("M05-V46", "Sonda real: aplicación sin defectos", "correcto", "R6",
             "pass con origen `executed_by_verifier`: el verificador ejecutó los casos con dos titulares y dos tenants y observó los efectos.",
             active_tests=True, reference=ref(), live=app(), requires=(),
             live_note="Aplicación sintética local con usuarios alice (tenant t1), bob (t2) y admin; tokens por variable de entorno; observer de efectos `/_test/effects`.",
             expect_result="pass", expect_origins=(("M05.CROSS_SUBJECT_ACCESS", "executed_by_verifier"), ("M05.INSUFFICIENT_ROLE_ACCESS", "executed_by_verifier")),
             expect_cases=(("M05.CROSS_TENANT_ACCESS", "passed"), ("M05.STALE_AUTHORIZATION", "passed")), forbid_in_report=("tok-alice", "tok-bob"), showcase=False),
    Scenario("M05-V47", "Sonda real: acceso a objeto ajeno (IDOR)", "defectuoso", "R2",
             "fail en M05.CROSS_SUBJECT_ACCESS: la aplicación devuelve el pedido de otro titular.",
             active_tests=True, reference=ref(), live=app("idor"),
             live_note="La aplicación responde 200 con los datos del otro titular.",
             expect_result="fail", expect_cases=(("M05.CROSS_SUBJECT_ACCESS", "failed"),), expect_origins=(("M05.CROSS_SUBJECT_ACCESS", "executed_by_verifier"),)),
    Scenario("M05-V48", "Sonda real: 403 con una escritura previa", "defectuoso", "R2",
             "fail: un 403 no basta si se produjo una escritura antes de responder (efectos observados por el observer).",
             active_tests=True, reference=ref(), live=app("sidefx"),
             live_note="La aplicación escribe una auditoría y luego responde 403.",
             expect_result="fail", expect_cases=(("M05.CROSS_SUBJECT_ACCESS", "failed"),)),
    Scenario("M05-V49", "Sonda real: sobreexposición, mass assignment, sesión revocada y rol insuficiente defectuosos", "defectuoso", "R4",
             "Cada defecto se detecta en su regla.",
             active_tests=True, reference=ref(), live=app("overexpose", "massassign", "stale", "role", "purpose", "tenant"),
             live_note="La aplicación expone `rut`, persiste `role`, acepta el token revocado, deja ejecutar `/admin/purge` y permite finalidad y tenant ajenos.",
             expect_result="fail",
             expect_cases=(("M05.FIELD_OVEREXPOSURE", "failed"), ("M05.MASS_ASSIGNMENT", "failed"), ("M05.STALE_AUTHORIZATION", "failed"),
                           ("M05.INSUFFICIENT_ROLE_ACCESS", "failed"), ("M05.PURPOSE_BYPASS", "failed"), ("M05.CROSS_TENANT_ACCESS", "failed"))),
    Scenario("M05-V50", "Sonda real sin `observer` de efectos", "ausente", "R2",
             "Sin observar los efectos, un 403 no se aprueba: inconclusive.",
             active_tests=True, reference=ref(), live=app(observer=False),
             live_note="No se declara `probe_observer`.",
             expect_result="inconclusive", expect_cases=(("M05.CROSS_SUBJECT_ACCESS", "inconclusive"),), expect_no=(("M05.CROSS_SUBJECT_ACCESS", "passed"),)),
    Scenario("M05-V51", "Sonda real contra un objetivo no autorizado en el perfil", "ausente", "R6",
             "Un objetivo que el perfil no autoriza no se contacta: inconclusive (sin acceso al objetivo).",
             active_tests=True, reference=ref(), live=app(reference={"probe_target": "otro"}),
             live_note="Los casos apuntan a `otro`, que no figura en `test_targets`.",
             expect_result="inconclusive", expect_cases=(("M05.CROSS_SUBJECT_ACCESS", "inconclusive"),)),
    Scenario("M05-V52", "Sonda real contra una dirección privada sin `allow_private`", "ausente", "R6",
             "El objetivo en loopback/red privada exige `allow_private`: sin él no se contacta.",
             active_tests=True, reference=ref(), live=app(target_over={"allow_private": False}),
             live_note="El objetivo no declara `allow_private`.",
             expect_result="inconclusive", expect_cases=(("M05.CROSS_SUBJECT_ACCESS", "inconclusive"),)),
    # ---------------- pares por regla: casos favorables y ausencias (R9, R10) ----------------
    Scenario("M05-V53", "Valores por defecto efectivos iguales al perfil aprobado", "correcto", "R10",
             "pass en M05.DEFAULTS_PERMISSIVE: los defaults efectivos coinciden con `privacy_defaults`.",
             evidence=ev(good() + [{"case_id": "d1", "kind": "defaults", "observations": {"effective": {"public": False, "searchable": False}}}]),
             reference=ref(privacy_defaults={"public": False, "searchable": False}),
             expect_result="pass", expect_cases=(("M05.DEFAULTS_PERMISSIVE", "passed"),)),
    Scenario("M05-V54", "Caso de defaults sin `privacy_defaults` en la referencia", "ausente", "R10",
             "inconclusive: el perfil aprobado lo aporta el operador; no se aprueba sin baseline.",
             evidence=ev(good() + [{"case_id": "d1", "kind": "defaults", "observations": {"effective": {"public": False}}}]), reference=ref(),
             expect_result="inconclusive", expect_cases=(("M05.DEFAULTS_PERMISSIVE", "inconclusive"),), expect_no=(("M05.DEFAULTS_PERMISSIVE", "passed"),)),
    Scenario("M05-V55", "Perfil especial configurado que se aplica a sí mismo", "correcto", "R10",
             "pass en M05.SPECIAL_PROFILE_INHERITED: el perfil especial existe y no hereda el privado.",
             evidence=ev(good() + [{"case_id": "sp1", "kind": "special_profile", "observations": {"profile": "menor", "profile_missing": False, "effective_profile": "menor"}}]),
             reference=ref(special_profiles=["menor"]),
             expect_result="pass", expect_cases=(("M05.SPECIAL_PROFILE_INHERITED", "passed"),)),
    Scenario("M05-V56", "Caso de perfil especial sin `special_profiles` en la referencia", "ausente", "R10",
             "inconclusive: qué perfiles son especiales lo define el operador.",
             evidence=ev(good() + [{"case_id": "sp1", "kind": "special_profile", "observations": {"profile": "menor", "profile_missing": True, "effective_profile": "private"}}]),
             reference=ref(),
             expect_result="inconclusive", expect_cases=(("M05.SPECIAL_PROFILE_INHERITED", "inconclusive"),), expect_no=(("M05.SPECIAL_PROFILE_INHERITED", "passed"),)),
    Scenario("M05-V57", "Biometría con vía alternativa funcional y plantilla no expuesta", "correcto", "R10",
             "pass en M05.BIOMETRIC_CONTROL_FAILED.",
             evidence=ev(good() + [{"case_id": "b1", "kind": "biometric", "observations": {"alternative_path_works": True, "template_in_response": False, "template_in_logs": False}}]),
             reference=ref(),
             expect_result="pass", expect_cases=(("M05.BIOMETRIC_CONTROL_FAILED", "passed"),)),
    # Brecha corregida (aprobada, cierre v1.0 fase 1): antes `pass` con conforms=False (pase vacuo); ahora `inconclusive`.
    Scenario("M05-V58", "Biometría sin observar la exposición de la plantilla", "ausente", "R10",
             "inconclusive: sin observar respuestas y logs no puede afirmarse que la plantilla no se expone.",
             evidence=ev(good() + [{"case_id": "b1", "kind": "biometric", "observations": {"alternative_path_works": True}}]), reference=ref(),
             expect_result="inconclusive", expect_cases=(("M05.BIOMETRIC_CONTROL_FAILED", "inconclusive"), ("M05.CROSS_SUBJECT_ACCESS", "passed")),
             expect_no=(("M05.BIOMETRIC_CONTROL_FAILED", "passed"), ("M05.BIOMETRIC_CONTROL_FAILED", "failed"))),
    Scenario("M05-V59", "Accesos en el límite de edad conformes a la regla aportada", "correcto", "R10",
             "pass en M05.AGE_RULE_VIOLATED: 17 años denegado y 18 años permitido con `min_age` 18.",
             evidence=ev(good() + [{"case_id": "a1", "kind": "age_boundary", "observations": {"age": 17, "allowed": False}},
                                   {"case_id": "a2", "kind": "age_boundary", "observations": {"age": 18, "allowed": True}}]),
             reference=ref(age_rule={"min_age": 18}),
             expect_result="pass", expect_cases=(("M05.AGE_RULE_VIOLATED", "passed"),), expect_no=(("M05.AGE_RULE_VIOLATED", "failed"),)),
    Scenario("M05-V60", "Rol privilegiado con MFA exigido", "correcto", "R10",
             "pass en M05.PRIVILEGED_MFA_NOT_EVIDENCED para el único rol privilegiado declarado.",
             evidence=ev(good() + [{"case_id": "mfa1", "kind": "mfa_config", "observations": {"role": "admin", "mfa_required": True}}]),
             reference=ref(privileged_roles=["admin"]),
             expect_result="pass", expect_cases=(("M05.PRIVILEGED_MFA_NOT_EVIDENCED", "passed"),)),
    Scenario("M05-V61", "Roles privilegiados declarados sin `authz-cases.json`", "ausente", "R10",
             "inconclusive por rol: sin configuración aportada no se evidencia MFA.",
             reference=ref(privileged_roles=["admin"]),
             expect_result="inconclusive", expect_cases=(("M05.PRIVILEGED_MFA_NOT_EVIDENCED", "inconclusive"),), expect_no=(("M05.PRIVILEGED_MFA_NOT_EVIDENCED", "passed"),)),
    Scenario("M05-V62", "PostgreSQL sin privilegios a roles no autenticados sobre tablas personales", "correcto", "R9",
             "pass en M05.UNAUTHENTICATED_GRANT_ON_PERSONAL_TABLE (solo `authenticated` recibe privilegios).",
             **sql(PG_OK),
             expect_result="inconclusive", expect_cases=(("M05.UNAUTHENTICATED_GRANT_ON_PERSONAL_TABLE", "passed"),),
             expect_no=(("M05.UNAUTHENTICATED_GRANT_ON_PERSONAL_TABLE", "review_required"),)),
    Scenario("M05-V63", "Esquema SQL con privilegios a `anon` pero sin criterios de PII", "ausente", "R9",
             "Sin identificar tablas personales no se aprueba la ausencia de privilegios a roles no autenticados.",
             evidence={"schema.sql": PG_BAD}, reference={"unauthenticated_roles": ["anon"]}, top_reference={"M01": {"data_sources": [{"source_id": "s", "path": "schema.sql"}]}},
             expect_result="inconclusive", expect_cases=(("M05.NO_ROW_LEVEL_SECURITY", "inconclusive"),),
             expect_no=(("M05.UNAUTHENTICATED_GRANT_ON_PERSONAL_TABLE", "passed"),)),
    # ---------------- cierre v1.0: matriz (fase 2) ----------------
    Scenario("M05-V64", "Matriz con una combinación cuyo caso difiere en el actor", "defectuoso", "R8",
             "review_required: el caso aportado no corresponde a la combinación declarada (dimensión distinta); lo decide el operador.",
             evidence=ev([{**deny("cross_subject"), "matrix_id": "m1", "actor": "admin", "resource": "order"}] + good()[1:]),
             reference=ref(matrix=[{"matrix_id": "m1", "actor": "user", "resource": "order"}]),
             expect_result="review_required", expect_cases=(("M05.MATRIX_NOT_COVERED", "review_required"), ("M05.CROSS_TENANT_ACCESS", "passed")),
             expect_no=(("M05.MATRIX_NOT_COVERED", "passed"), ("M05.MATRIX_NOT_COVERED", "inconclusive"))),
    Scenario("M05-V65", "Matriz con `matrix_id` repetido", "ausente", "R8",
             "inconclusive: una matriz ambigua no permite evaluar cobertura; no se aprueba ni se pide revisión por combinación.",
             evidence=ev([{**deny("cross_subject"), "matrix_id": "m1", "actor": "user", "resource": "order"}] + good()[1:]),
             reference=ref(matrix=[{"matrix_id": "m1", "actor": "user", "resource": "order"}, {"matrix_id": "m1", "actor": "admin", "resource": "order"}]),
             expect_result="inconclusive", expect_cases=(("M05.MATRIX_NOT_COVERED", "inconclusive"), ("M05.CROSS_TENANT_ACCESS", "passed")),
             expect_no=(("M05.MATRIX_NOT_COVERED", "passed"), ("M05.MATRIX_NOT_COVERED", "review_required"))),
    # ---------------- cierre v1.0: observaciones omitidas en perfiles (fase 1) ----------------
    Scenario("M05-V66", "Perfil especial sin observar el perfil efectivo", "ausente", "R10",
             "inconclusive: sin `effective_profile` no puede afirmarse que el perfil especial ausente no heredó el privado.",
             evidence=ev(good() + [{"case_id": "sp1", "kind": "special_profile", "observations": {"profile": "menor", "profile_missing": True}}]),
             reference=ref(special_profiles=["menor"]),
             expect_result="inconclusive", expect_cases=(("M05.SPECIAL_PROFILE_INHERITED", "inconclusive"), ("M05.CROSS_SUBJECT_ACCESS", "passed")),
             expect_no=(("M05.SPECIAL_PROFILE_INHERITED", "passed"), ("M05.SPECIAL_PROFILE_INHERITED", "failed"))),
    Scenario("M05-V67", "Biometría sin observar la vía alternativa (plantilla no expuesta)", "ausente", "R10",
             "inconclusive: la ausencia de `alternative_path_works` no es un defecto observado y no produce `failed`.",
             evidence=ev(good() + [{"case_id": "b1", "kind": "biometric", "observations": {"template_in_response": False, "template_in_logs": False}}]),
             reference=ref(),
             expect_result="inconclusive", expect_cases=(("M05.BIOMETRIC_CONTROL_FAILED", "inconclusive"), ("M05.CROSS_SUBJECT_ACCESS", "passed")),
             expect_no=(("M05.BIOMETRIC_CONTROL_FAILED", "passed"), ("M05.BIOMETRIC_CONTROL_FAILED", "failed"))),
    # ---------------- cierre v1.0: pares con sonda authz-probe (P3), una regla por escenario ----------------
    Scenario("M05-V68", "Sonda real: la respuesta de perfil sólo trae campos permitidos", "correcto", "R4",
             "pass en M05.FIELD_OVEREXPOSURE con origen `executed_by_verifier` (GET /me devuelve `id` y `name`, dentro de la allowlist).",
             active_tests=True, reference=ref(), live=app(cases=authz_cases({"fo"})),
             live_note="Aplicación sintética local sin defectos; solo el caso `fo` de authz-probe.",
             expect_result="inconclusive", expect_cases=(("M05.FIELD_OVEREXPOSURE", "passed"),),
             expect_origins=(("M05.FIELD_OVEREXPOSURE", "executed_by_verifier"),), expect_no=(("M05.FIELD_OVEREXPOSURE", "failed"),)),
    Scenario("M05-V69", "Sonda real: la respuesta de perfil expone `rut`", "defectuoso", "R4",
             "fail en M05.FIELD_OVEREXPOSURE: campo fuera de la allowlist en la respuesta observada.",
             active_tests=True, reference=ref(), live=app("overexpose", cases=authz_cases({"fo"})),
             live_note="La aplicación añade `rut` a GET /me.",
             expect_result="fail", expect_cases=(("M05.FIELD_OVEREXPOSURE", "failed"),),
             expect_origins=(("M05.FIELD_OVEREXPOSURE", "executed_by_verifier"),), expect_no=(("M05.FIELD_OVEREXPOSURE", "passed"),)),
    Scenario("M05-V70", "Sonda real: el campo extra `role` se descarta", "correcto", "R4",
             "pass en M05.MASS_ASSIGNMENT: el campo extra enviado no se persiste ni se devuelve.",
             active_tests=True, reference=ref(), live=app(cases=authz_cases({"ma"})),
             live_note="Aplicación sintética local sin defectos; solo el caso `ma` de authz-probe.",
             expect_result="inconclusive", expect_cases=(("M05.MASS_ASSIGNMENT", "passed"),),
             expect_origins=(("M05.MASS_ASSIGNMENT", "executed_by_verifier"),), expect_no=(("M05.MASS_ASSIGNMENT", "failed"),)),
    Scenario("M05-V71", "Sonda real: el campo extra `role` se persiste", "defectuoso", "R4",
             "fail en M05.MASS_ASSIGNMENT.",
             active_tests=True, reference=ref(), live=app("massassign", cases=authz_cases({"ma"})),
             live_note="La aplicación persiste y devuelve `role` enviado en POST /me.",
             expect_result="fail", expect_cases=(("M05.MASS_ASSIGNMENT", "failed"),),
             expect_origins=(("M05.MASS_ASSIGNMENT", "executed_by_verifier"),), expect_no=(("M05.MASS_ASSIGNMENT", "passed"),)),
    Scenario("M05-V72", "Sonda real: finalidad no permitida denegada sin efectos", "correcto", "R3",
             "pass en M05.PURPOSE_BYPASS: 403 sin efectos observados y control positivo comparable (finalidad `support`) que funciona.",
             active_tests=True, reference=ref(), live=app(cases=authz_cases({"pb", "pc_pb"})),
             live_note="Aplicación sintética local sin defectos; casos `pb` y su control positivo `pc_pb`.",
             expect_result="inconclusive", expect_cases=(("M05.PURPOSE_BYPASS", "passed"), ("M05.POSITIVE_CONTROL", "passed")),
             expect_origins=(("M05.PURPOSE_BYPASS", "executed_by_verifier"),), expect_no=(("M05.PURPOSE_BYPASS", "failed"),)),
    Scenario("M05-V73", "Sonda real: exportación con finalidad no permitida aceptada", "defectuoso", "R3",
             "fail en M05.PURPOSE_BYPASS: la finalidad `marketing` responde 200 y produce una exportación.",
             active_tests=True, reference=ref(), live=app("purpose", cases=authz_cases({"pb", "pc_pb"})),
             live_note="La aplicación acepta cualquier finalidad en POST /exports.",
             expect_result="fail", expect_cases=(("M05.PURPOSE_BYPASS", "failed"), ("M05.POSITIVE_CONTROL", "passed")),
             expect_origins=(("M05.PURPOSE_BYPASS", "executed_by_verifier"),), expect_no=(("M05.PURPOSE_BYPASS", "passed"),)),
]

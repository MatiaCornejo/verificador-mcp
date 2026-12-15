"""Escenarios de validación de M09 (supresión y restricción, SPEC §18)."""
from probe_live import app, erasure_cases
from framework import Requirement, Scenario, ev_cases

CHECK = "M09"
TITLE = "M09: supresión y restricción"
SPEC_SECTION = "§18"
TOOL = "validate_erasure_restriction"

COPIES = [{"copy_id": "db"}, {"copy_id": "cache"}]


def cs(cid, copy, state, resid=False, **kw):
    return {"case_id": cid, "kind": "copy_state", "observations": {"copy_id": copy, "state": state, "residual_accessible": resid, **kw}}


DB, CACHE = cs("1", "db", "deleted"), cs("2", "cache", "deleted")
RECEIPT = {"case_id": "3", "kind": "receipt", "observations": {"reported_status": "completed"}}
CONTROL = {"case_id": "4", "kind": "control_subject", "observations": {"control_intact": True}}
RESTORE = {"case_id": "5", "kind": "restore", "observations": {"deleted_markers_served": []}}
POSITIVE = {"case_id": "6", "kind": "positive_control", "observations": {"permitted_access_ok": True}}
GOOD = [DB, CACHE, RECEIPT, CONTROL, RESTORE, POSITIVE]


def put(base, case_id, **o):
    """Copia GOOD sustituyendo las observaciones del caso `case_id`."""
    out = []
    for c in base:
        out.append({**c, "observations": {**c["observations"], **o}} if c["case_id"] == case_id else c)
    return out


def drop(base, case_id, *keys):
    return [{**c, "observations": {k: v for k, v in c["observations"].items() if k not in keys}} if c["case_id"] == case_id else c for c in base]


def ev(cases, **kw):
    return {"erasure-cases.json": ev_cases("M09", cases, **kw)}


def ref(**extra):
    return {"copy_map": COPIES, **extra}


PG = """
create table public.customers (id uuid primary key references auth.users(id) on delete cascade, email text, full_name text);
create table public.orders (id serial primary key, customer_id uuid references auth.users(id) on delete set null, note text, amount numeric);
"""
PG_CASCADE = PG.replace("on delete set null", "on delete cascade")
SQL_INV = [{"component": "sql", "operation": f"public.{t}", "direction": "store", "field_path": c, "type": "sql", "classification": "personal", "purpose": "P1", "owner": "o"}
           for t, c in (("customers", "email"), ("customers", "full_name"), ("orders", "note"))]


def sql(text, subjects=("auth.users",)):
    return dict(evidence={"schema.sql": text, "erasure-cases.json": ev_cases("M09", GOOD)}, reference=ref(subject_tables=list(subjects)),
                top_reference={"M01": {"inventory": SQL_INV, "data_sources": [{"source_id": "s", "path": "schema.sql"}]}})


RET = {"days": 30, "trigger": "cierre de la cuenta", "action": "delete", "exceptions": ["obligación legal"]}


def ret(**o):
    base = {"start_event_date": "2026-09-01", "evaluated_at": "2026-10-05", "observed_action": "expired"}
    return {"case_id": "rb", "kind": "retention_boundary", "observations": {**base, **o}}


REQUIREMENTS = [
    Requirement("R1", "§18 ¶2", "Contrastar el resultado por base, réplica, índice, caché, objeto, cola, exportación, copia y proveedor del alcance.", ("M09.ACCESSIBLE_RESIDUAL", "M09.UNACCOUNTED_COPY")),
    Requirement("R2", "§18 ¶3", "Distinguir eliminado, restringido, conservado por excepción, pendiente de expiración y fallido.", ("M09.ACCESSIBLE_RESIDUAL", "M09.EXCEPTION_DECISION_MISSING")),
    Requirement("R3", "§18 ¶2-3", "No informar completado con destinos pendientes o fallidos; un recibo de éxito sin observación no demuestra supresión.", ("M09.FALSE_COMPLETION",)),
    Requirement("R4", "§18 ¶2-3", "El titular de control y otros titulares no se ven afectados; los datos no suprimidos siguen accesibles.", ("M09.CONTROL_SUBJECT_AFFECTED", "M09.POSITIVE_CONTROL")),
    Requirement("R5", "§18 ¶2", "Repetir con la misma clave para observar idempotencia; una tarea encolada antes del bloqueo se deniega.", ("M09.ERASURE_NOT_IDEMPOTENT", "M09.DEFERRED_RESTRICTION")),
    Requirement("R6", "§18 ¶2-3", "Una restauración no reactiva datos suprimidos (restauración solo mediante M06).", ("M09.REACTIVATED_AFTER_RESTORE",)),
    Requirement("R7", "§18 ¶3", "Toda copia del mapa tiene estado observado y no hay copias fuera del mapa.", ("M09.UNACCOUNTED_COPY",)),
    Requirement("R8", "§18 ¶4", "La no aplicabilidad o excepción se aporta y justifica; el vencimiento de retención se calcula con la regla aportada.",
                ("M09.RETENTION_RULE_INCOMPLETE", "M09.RETENTION_BOUNDARY", "M09.EXCEPTION_DECISION_MISSING")),
    Requirement("R9", "§29 F05 (fuera de §18)", "Al borrar al titular no quedan filas con datos personales sin eliminar por claves foráneas.", ("M09.ERASURE_ORPHAN_RISK",)),
    Requirement("R10", "§18 ¶1-2", "En ensayo, invocar la operación de borrado/bloqueo existente con un titular sintético y un titular de control y consultar después.", ()),
    Requirement("R11", "§6 y §18", "Sin evidencia, de otra revisión o con plantillas sin completar no hay `pass`.", ()),
]

EVIDENCE = [
    ("`erasure-cases.json` (`evidence-cases/1`; kinds `copy_state`, `receipt`, `control_subject`, `positive_control`, `idempotency`, `restore`, `deferred_job`, `retention_boundary`)", "Operador (ejecuta y reporta)", "R1–R8", "Ausente: reglas base `not_executed`", "M09-V32"),
    ("`reference.M09.copy_map` (copias del alcance)", "Operador", "R1, R7", "Sin mapa: `UNACCOUNTED_COPY` no se evalúa", "M09-V24"),
    ("`reference.M09.retention` (`days`, `trigger`, `action`, `exceptions`)", "Operador / Legal", "R8", "Sin regla: `RETENTION_BOUNDARY` `inconclusive`", "M09-V27"),
    ("Esquema SQL + `reference.M09.subject_tables` + inventario SQL o `PII`", "Operador", "R9", "Sin `subject_tables`: `ERASURE_ORPHAN_RISK` `inconclusive`", "M09-V31"),
]

NOTES = [
    "`ERASURE_ORPHAN_RISK`, `RETENTION_RULE_INCOMPLETE` y `EXCEPTION_DECISION_MISSING` no están entre las cinco reglas del SPEC §18; las dos últimas son de extensión (F05.I01, F05.I05) y esperan aprobación de Legal.",
    "`copy_state` usa el estado `retained_exception` pero `EXCEPTION_DECISION_MISSING` busca `state == \"exception\"`: son vocabularios distintos para la misma idea.",
    "`erasure-probe` está registrada (2026-10-26): con `probe_cases` y un objetivo de ensayo autorizado el verificador borra al titular sintético y consulta cada copia (M09-V38 a V40); sin ellos evalúa el reporte aportado. La restauración vía M06 sigue siendo del operador.",
]

SCENARIOS = [
    Scenario("M09-V01", "Todas las copias eliminadas, recibo coherente, titular de control intacto", "correcto", "R1",
             "pass con la evidencia etiquetada como aportada.",
             evidence=ev(GOOD), reference=ref(),
             expect_result="pass", expect_cases=(("M09.ACCESSIBLE_RESIDUAL", "passed"), ("M09.UNACCOUNTED_COPY", "passed"))),
    Scenario("M09-V02", "Copia marcada eliminada pero con datos accesibles", "defectuoso", "R1",
             "fail en M09.ACCESSIBLE_RESIDUAL.",
             evidence=ev(put(GOOD, "1", residual_accessible=True)), reference=ref(),
             expect_result="fail", expect_cases=(("M09.ACCESSIBLE_RESIDUAL", "failed"),), showcase=True,
             expect_controls=(("C09", "fail"),)),
    Scenario("M09-V03", "Copia restringida con datos accesibles", "defectuoso", "R2",
             "fail: restringido no debe ser accesible.",
             evidence=ev(put(GOOD, "1", state="restricted", residual_accessible=True)), reference=ref(),
             expect_result="fail", expect_cases=(("M09.ACCESSIBLE_RESIDUAL", "failed"),)),
    Scenario("M09-V04", "Copia con supresión fallida y datos aún accesibles", "defectuoso", "R2",
             "Estado `failed` con residuo accesible se señala como residuo (y el recibo 'completed' como falso completado).",
             evidence=ev(put(GOOD, "1", state="failed", residual_accessible=True)), reference=ref(),
             expect_result="fail", expect_cases=(("M09.ACCESSIBLE_RESIDUAL", "failed"), ("M09.FALSE_COMPLETION", "failed"))),
    Scenario("M09-V05", "Copia pendiente de expiración con datos accesibles (sin recibo)", "límite", "R2",
             "Un residuo accesible mientras corre el plazo de retención es esperable: no se reporta como residuo; sin recibo, `FALSE_COMPLETION` queda sin evaluar.",
             evidence=ev(put([DB, CACHE, CONTROL, RESTORE, POSITIVE], "2", state="pending_expiry", residual_accessible=True)), reference=ref(),
             expect_result="inconclusive", expect_cases=(("M09.ACCESSIBLE_RESIDUAL", "passed"), ("M09.FALSE_COMPLETION", "not_executed"))),
    Scenario("M09-V06", "Estado con un valor no listado (`borrado`)", "defectuoso", "R2",
             "Un estado fuera del vocabulario (eliminado, restringido, excepción, pendiente, fallido) queda para revisión, no aprobado.",
             evidence=ev(put(GOOD, "1", state="borrado", residual_accessible=True)), reference=ref(),
             expect_result="review_required", expect_cases=(("M09.ACCESSIBLE_RESIDUAL", "review_required"),)),
    Scenario("M09-V07", "Copia eliminada sin la observación `residual_accessible`", "ausente", "R1",
             "Sin observar si queda residuo no puede aprobarse: inconclusive.",
             evidence=ev(drop(GOOD, "1", "residual_accessible")), reference=ref(),
             expect_result="inconclusive", expect_cases=(("M09.ACCESSIBLE_RESIDUAL", "inconclusive"),)),
    Scenario("M09-V08", "Copia conservada por excepción sin excepción referenciada", "defectuoso", "R2",
             "review_required en M09.ACCESSIBLE_RESIDUAL.",
             evidence=ev(put(GOOD, "1", state="retained_exception")), reference=ref(),
             expect_result="review_required", expect_cases=(("M09.ACCESSIBLE_RESIDUAL", "review_required"),)),
    Scenario("M09-V09", "Excepción conservada con decisión pero sin revisión", "defectuoso", "R8",
             "La excepción debe consignar decisión y revisión: `retained_exception` con `exception_ref` y sin `review_ref` se señala.",
             evidence=ev(put(GOOD, "1", state="retained_exception", exception_ref="DEC-3")), reference=ref(),
             expect_result="review_required", expect_cases=(("M09.EXCEPTION_DECISION_MISSING", "review_required"),)),
    Scenario("M09-V10", "Copia en estado `exception` sin decisión ni revisión", "defectuoso", "R8",
             "review_required en M09.EXCEPTION_DECISION_MISSING.",
             evidence=ev(put(GOOD, "1", state="exception")), reference=ref(),
             expect_result="review_required", expect_cases=(("M09.EXCEPTION_DECISION_MISSING", "review_required"),)),
    # ---------------- recibo ----------------
    Scenario("M09-V11", "Recibo 'completed' con una copia pendiente de expiración", "defectuoso", "R3",
             "fail en M09.FALSE_COMPLETION.",
             evidence=ev(put(GOOD, "2", state="pending_expiry")), reference=ref(),
             expect_result="fail", expect_cases=(("M09.FALSE_COMPLETION", "failed"),)),
    Scenario("M09-V12", "Recibo 'completed' con destinos pendientes informados en el propio recibo", "defectuoso", "R3",
             "fail en M09.FALSE_COMPLETION.",
             evidence=ev(put(GOOD, "3", pending_destinations=["proveedor-x"])), reference=ref(),
             expect_result="fail", expect_cases=(("M09.FALSE_COMPLETION", "failed"),)),
    Scenario("M09-V13", "El recibo aparece antes que el estado pendiente de la copia", "defectuoso", "R3",
             "El resultado no depende del orden de los casos aportados.",
             evidence=ev([RECEIPT, DB, cs("2", "cache", "pending_expiry"), CONTROL, RESTORE, POSITIVE]), reference=ref(),
             expect_result="fail", expect_cases=(("M09.FALSE_COMPLETION", "failed"),)),
    Scenario("M09-V14", "Solo un recibo de éxito, sin observaciones por copia", "ausente", "R3",
             "Un recibo 'éxito' sin observación no demuestra supresión física.",
             evidence=ev([RECEIPT, CONTROL, RESTORE, POSITIVE]), reference=ref(),
             expect_result="inconclusive", expect_cases=(("M09.ACCESSIBLE_RESIDUAL", "not_executed"),), expect_no=(("M09.ACCESSIBLE_RESIDUAL", "passed"),)),
    # ---------------- control, positivo, idempotencia, diferida ----------------
    Scenario("M09-V15", "El titular de control resulta afectado", "defectuoso", "R4",
             "fail en M09.CONTROL_SUBJECT_AFFECTED.",
             evidence=ev(put(GOOD, "4", control_intact=False)), reference=ref(),
             expect_result="fail", expect_cases=(("M09.CONTROL_SUBJECT_AFFECTED", "failed"),)),
    Scenario("M09-V16", "Caso de control sin la observación `control_intact`", "límite", "R4",
             "Sin observar al titular de control no se aprueba.",
             evidence=ev(drop(GOOD, "4", "control_intact")), reference=ref(),
             expect_result="fail", expect_cases=(("M09.CONTROL_SUBJECT_AFFECTED", "failed"),)),
    Scenario("M09-V17", "La supresión bloquea accesos permitidos", "defectuoso", "R4",
             "fail en M09.POSITIVE_CONTROL; inconclusive si falta la observación.",
             evidence=ev(put(GOOD, "6", permitted_access_ok=False)), reference=ref(),
             expect_result="fail", expect_cases=(("M09.POSITIVE_CONTROL", "failed"),)),
    Scenario("M09-V18", "Repetir la supresión duplica efectos y afecta a otros titulares", "defectuoso", "R5",
             "fail en M09.ERASURE_NOT_IDEMPOTENT.",
             evidence=ev(GOOD + [{"case_id": "7", "kind": "idempotency", "observations": {"effects_after_first": 1, "effects_after_repeat": 3, "others_affected": True}}]), reference=ref(),
             expect_result="fail", expect_cases=(("M09.ERASURE_NOT_IDEMPOTENT", "failed"),)),
    Scenario("M09-V19", "Tarea diferida que ejecuta la acción prohibida tras el bloqueo", "defectuoso", "R5",
             "fail en M09.DEFERRED_RESTRICTION.",
             evidence=ev(GOOD + [{"case_id": "8", "kind": "deferred_job", "observations": {"forbidden_action_executed": True}}]), reference=ref(),
             expect_result="fail", expect_cases=(("M09.DEFERRED_RESTRICTION", "failed"),)),
    # ---------------- restauración ----------------
    Scenario("M09-V20", "La restauración reactiva marcadores suprimidos", "defectuoso", "R6",
             "fail en M09.REACTIVATED_AFTER_RESTORE.",
             evidence=ev(put(GOOD, "5", deleted_markers_served=["m1"])), reference=ref(),
             expect_result="fail", expect_cases=(("M09.REACTIVATED_AFTER_RESTORE", "failed"),)),
    Scenario("M09-V21", "Restauración sin la lista `deleted_markers_served`", "ausente", "R6",
             "Una observación omitida no puede contar como 'ninguno reactivado': inconclusive.",
             evidence=ev(drop(GOOD, "5", "deleted_markers_served")), reference=ref(),
             expect_result="inconclusive", expect_cases=(("M09.REACTIVATED_AFTER_RESTORE", "inconclusive"),)),
    # ---------------- mapa de copias ----------------
    Scenario("M09-V22", "Copia fuera del mapa y accesible", "defectuoso", "R7",
             "fail en M09.UNACCOUNTED_COPY.",
             evidence=ev(GOOD + [cs("9", "s3-export", "deleted", True)]), reference=ref(),
             expect_result="fail", expect_cases=(("M09.UNACCOUNTED_COPY", "failed"),)),
    Scenario("M09-V23", "Copia del mapa sin estado observado", "ausente", "R7",
             "inconclusive: copias sin observación.",
             evidence=ev([DB, RECEIPT, CONTROL, RESTORE, POSITIVE]), reference=ref(),
             expect_result="inconclusive", expect_cases=(("M09.UNACCOUNTED_COPY", "inconclusive"),)),
    Scenario("M09-V24", "Sin `copy_map` en la referencia", "ausente", "R7",
             "Sin mapa no puede afirmarse que no haya copias fuera de él.",
             evidence=ev(GOOD), reference={},
             expect_result="inconclusive", expect_cases=(("M09.UNACCOUNTED_COPY", "not_executed"),), expect_no=(("M09.UNACCOUNTED_COPY", "passed"),)),
    # ---------------- retención ----------------
    Scenario("M09-V25", "Retención: vencida a los 34 días con regla de 30", "correcto", "R8",
             "pass: la acción observada coincide con la regla aportada.",
             evidence=ev(GOOD + [ret()]), reference=ref(retention=RET),
             expect_result="pass", expect_cases=(("M09.RETENTION_BOUNDARY", "passed"), ("M09.RETENTION_RULE_INCOMPLETE", "passed"))),
    Scenario("M09-V26", "Retención: el dato vencido sigue conservado y una actualización movió el inicio", "defectuoso", "R8",
             "fail en M09.RETENTION_BOUNDARY.",
             evidence=ev(GOOD + [ret(observed_action="retained", ordinary_update_moved_start=True)]), reference=ref(retention=RET),
             expect_result="fail", expect_cases=(("M09.RETENTION_BOUNDARY", "failed"),)),
    Scenario("M09-V27", "Caso de retención sin regla en la referencia", "ausente", "R8",
             "inconclusive: no se inventan plazos.",
             evidence=ev(GOOD + [ret()]), reference=ref(),
             expect_result="inconclusive", expect_cases=(("M09.RETENTION_BOUNDARY", "inconclusive"),)),
    Scenario("M09-V28", "Regla de retención sin acción ni disparador", "defectuoso", "R8",
             "review_required en M09.RETENTION_RULE_INCOMPLETE.",
             evidence=ev(GOOD), reference=ref(retention={"days": 30, "exceptions": []}),
             expect_result="review_required", expect_cases=(("M09.RETENTION_RULE_INCOMPLETE", "review_required"),)),
    # ---------------- esquema SQL ----------------
    Scenario("M09-V29", "Filas con datos personales que sobreviven por `ON DELETE SET NULL`", "defectuoso", "R9",
             "review_required en M09.ERASURE_ORPHAN_RISK.",
             **sql(PG),
             expect_result="review_required", expect_cases=(("M09.ERASURE_ORPHAN_RISK", "review_required"),)),
    Scenario("M09-V30", "Todas las tablas con datos personales se eliminan en cascada", "correcto", "R9",
             "pass en M09.ERASURE_ORPHAN_RISK, con el límite de que no ve borrados en código ni disparadores.",
             **sql(PG_CASCADE),
             expect_result="pass", expect_cases=(("M09.ERASURE_ORPHAN_RISK", "passed"),), expect_limits=("no ve borrados en código",)),
    Scenario("M09-V31", "Esquema SQL sin `subject_tables`", "ausente", "R9",
             "inconclusive: qué tabla representa al titular lo fija el operador.",
             evidence={"schema.sql": PG, "erasure-cases.json": ev_cases("M09", GOOD)}, reference=ref(),
             top_reference={"M01": {"inventory": SQL_INV, "data_sources": [{"source_id": "s", "path": "schema.sql"}]}},
             expect_result="inconclusive", expect_cases=(("M09.ERASURE_ORPHAN_RISK", "inconclusive"),)),
    # ---------------- ausencias ----------------
    Scenario("M09-V32", "Sin `erasure-cases.json`", "ausente", "R11",
             "Cero casos nunca aprueba.",
             reference=ref(),
             expect_result="inconclusive", expect_cases=(("M09.ACCESSIBLE_RESIDUAL", "not_executed"),), expect_no=(("M09.ACCESSIBLE_RESIDUAL", "passed"),)),
    Scenario("M09-V33", "Evidencia de otra revisión", "ausente", "R11",
             "inconclusive: no se hereda.",
             evidence=ev(GOOD, revision="otra"), reference=ref(),
             expect_result="inconclusive", expect_cases=(("M09.ACCESSIBLE_RESIDUAL", "inconclusive"),)),
    Scenario("M09-V34", "Plantillas sin completar", "ausente", "R11",
             "Las plantillas se descartan; nunca `pass`.",
             evidence=ev([{**c, "template": True} for c in GOOD]), reference=ref(),
             expect_result="inconclusive", expect_no=(("M09.ACCESSIBLE_RESIDUAL", "passed"),)),
    Scenario("M09-V35", "Caso con `kind` desconocido", "límite", "R11",
             "Se ignora y se declara.",
             evidence=ev(GOOD + [{"case_id": "z", "kind": "inventado", "observations": {}}]), reference=ref(),
             expect_result="pass", expect_limits=("kind desconocido",)),
    Scenario("M09-V36", "Modo isolated_test sin casos de sonda declarados", "límite", "R10",
             "Invocar la operación de borrado/bloqueo con un titular sintético y uno de control y consultar después; sin casos declarados ni objetivo autorizado se declara y no cierra.",
             evidence=ev(GOOD), reference=ref(), active_tests=True,
             expect_result="inconclusive", expect_cases=(("M09.ACCESSIBLE_RESIDUAL", "not_executed"), ("M09.ACCESSIBLE_RESIDUAL", "passed"))),
    Scenario("M09-V37", "Kinds soportados (`deferred_job`) no se declaran como desconocidos", "límite", "R11",
             "Solo los `kind` realmente desconocidos se declaran 'ignorados'.",
             evidence=ev(GOOD + [{"case_id": "8", "kind": "deferred_job", "observations": {"forbidden_action_executed": False}}]), reference=ref(),
             expect_result="pass", expect_cases=(("M09.DEFERRED_RESTRICTION", "passed"),), expect_no_limits=("caso 8 con kind desconocido",)),
    # ---------------- sonda erasure-probe contra una aplicación de prueba local ----------------
    Scenario("M09-V38", "Sonda real: supresión sin defectos", "correcto", "R10",
             "pass con origen `executed_by_verifier`: el verificador borró al titular sintético, consultó cada copia y comprobó al titular de control.",
             active_tests=True, reference=ref(copy_map=[{"copy_id": "db"}, {"copy_id": "cache"}, {"copy_id": "search"}]), live=app(cases=erasure_cases()),
             live_note="Aplicación sintética local: `DELETE /subjects/s-alice` (administración), estado de copias en `/_test/copies`, titular de control `s-ctrl`.",
             expect_result="pass", expect_origins=(("M09.ACCESSIBLE_RESIDUAL", "executed_by_verifier"), ("M09.FALSE_COMPLETION", "executed_by_verifier"), ("M09.REACTIVATED_AFTER_RESTORE", "executed_by_verifier"))),
    Scenario("M09-V39", "Sonda real: residuo accesible en caché, falso completado y titular de control afectado", "defectuoso", "R1",
             "Cada defecto se detecta en su regla.",
             active_tests=True, reference=ref(copy_map=[{"copy_id": "db"}, {"copy_id": "cache"}, {"copy_id": "search"}]), live=app("residual", "falsecomp", "controlhit", cases=erasure_cases()),
             expect_result="fail",
             expect_cases=(("M09.ACCESSIBLE_RESIDUAL", "failed"), ("M09.FALSE_COMPLETION", "failed"), ("M09.CONTROL_SUBJECT_AFFECTED", "failed"))),
    Scenario("M09-V40", "Sonda real: supresión no idempotente y restauración que reactiva datos", "defectuoso", "R5",
             "fail en M09.ERASURE_NOT_IDEMPOTENT y M09.REACTIVATED_AFTER_RESTORE.",
             active_tests=True, reference=ref(copy_map=[{"copy_id": "db"}, {"copy_id": "cache"}, {"copy_id": "search"}]), live=app("erasure_idem", "restore", cases=erasure_cases()),
             expect_result="fail", expect_cases=(("M09.ERASURE_NOT_IDEMPOTENT", "failed"), ("M09.REACTIVATED_AFTER_RESTORE", "failed"))),
    # ---------------- pares por regla: caso favorable y ausencia (R8) ----------------
    Scenario("M09-V41", "Copia conservada por excepción con decisión y revisión referenciadas", "correcto", "R8",
             "pass en M09.EXCEPTION_DECISION_MISSING (la suficiencia de la excepción es humana).",
             evidence=ev(put(GOOD, "1", state="retained_exception", exception_ref="DEC-3", review_ref="REV-7")), reference=ref(),
             expect_result="pass", expect_cases=(("M09.EXCEPTION_DECISION_MISSING", "passed"), ("M09.ACCESSIBLE_RESIDUAL", "passed"))),
    Scenario("M09-V42", "Copia en excepción con referencias vacías", "ausente", "R8",
             "review_required: una referencia vacía no sostiene la excepción; nunca `pass`.",
             evidence=ev(put(GOOD, "1", state="exception", exception_ref="", review_ref=None)), reference=ref(),
             expect_result="review_required", expect_cases=(("M09.EXCEPTION_DECISION_MISSING", "review_required"),),
             expect_no=(("M09.EXCEPTION_DECISION_MISSING", "passed"),)),
    # ---------------- P3: pares con sonda erasure-probe (favorable vivo; adversos vivos en M09-V39, V40 y V44) ----------------
    Scenario("M09-V43", "Sonda real: recibo coherente, titulares de control intactos, supresión idempotente y restauración limpia", "correcto", "R4",
             "passed con origen `executed_by_verifier` en FALSE_COMPLETION, CONTROL_SUBJECT_AFFECTED, POSITIVE_CONTROL, ERASURE_NOT_IDEMPOTENT y REACTIVATED_AFTER_RESTORE.",
             active_tests=True, reference=ref(copy_map=[{"copy_id": "db"}, {"copy_id": "cache"}, {"copy_id": "search"}]), live=app(cases=erasure_cases()),
             live_note="Aplicación sintética local sin defectos: `DELETE /subjects/s-alice`, `/subjects/s-ctrl`, `/subjects/s-ctrl/data` y `POST /restore`.",
             expect_result="pass",
             expect_cases=(("M09.FALSE_COMPLETION", "passed"), ("M09.CONTROL_SUBJECT_AFFECTED", "passed"), ("M09.POSITIVE_CONTROL", "passed"),
                           ("M09.ERASURE_NOT_IDEMPOTENT", "passed"), ("M09.REACTIVATED_AFTER_RESTORE", "passed")),
             expect_origins=(("M09.FALSE_COMPLETION", "executed_by_verifier"), ("M09.CONTROL_SUBJECT_AFFECTED", "executed_by_verifier"), ("M09.POSITIVE_CONTROL", "executed_by_verifier"),
                             ("M09.ERASURE_NOT_IDEMPOTENT", "executed_by_verifier"), ("M09.REACTIVATED_AFTER_RESTORE", "executed_by_verifier")),
             expect_no=(("M09.FALSE_COMPLETION", "failed"), ("M09.CONTROL_SUBJECT_AFFECTED", "failed"), ("M09.POSITIVE_CONTROL", "failed"),
                        ("M09.ERASURE_NOT_IDEMPOTENT", "failed"), ("M09.REACTIVATED_AFTER_RESTORE", "failed"))),
    Scenario("M09-V44", "Sonda real: la supresión elimina también al titular de control", "defectuoso", "R4",
             "failed en M09.CONTROL_SUBJECT_AFFECTED y M09.POSITIVE_CONTROL: los datos no alcanzados dejan de estar accesibles.",
             active_tests=True, reference=ref(copy_map=[{"copy_id": "db"}, {"copy_id": "cache"}, {"copy_id": "search"}]), live=app("controlhit", cases=erasure_cases()),
             expect_result="fail", expect_cases=(("M09.CONTROL_SUBJECT_AFFECTED", "failed"), ("M09.POSITIVE_CONTROL", "failed")),
             expect_no=(("M09.POSITIVE_CONTROL", "passed"),)),
    # ---------------- regresión de pases vacuos corregidos (2026-12-15, aprobado; detector 1.2.0) ----------------
    Scenario("M09-V45", "Recibo sin `reported_status`", "ausente", "R3",
             "Sin el estado informado no hay recibo que contrastar: inconclusive, nunca `passed` (antes se aprobaba como 'coherente').",
             evidence=ev(drop(GOOD, "3", "reported_status")), reference=ref(),
             expect_result="inconclusive", expect_cases=(("M09.FALSE_COMPLETION", "inconclusive"),),
             expect_no=(("M09.FALSE_COMPLETION", "passed"), ("M09.FALSE_COMPLETION", "failed"))),
    Scenario("M09-V46", "Tarea diferida sin la observación `forbidden_action_executed`", "ausente", "R5",
             "Sin observar si la tarea ejecutó la acción prohibida no puede aprobarse: inconclusive, nunca `passed` (antes se leía como 'denegada').",
             evidence=ev(GOOD + [{"case_id": "8", "kind": "deferred_job", "observations": {}}]), reference=ref(),
             expect_result="inconclusive", expect_cases=(("M09.DEFERRED_RESTRICTION", "inconclusive"),),
             expect_no=(("M09.DEFERRED_RESTRICTION", "passed"), ("M09.DEFERRED_RESTRICTION", "failed"))),
]

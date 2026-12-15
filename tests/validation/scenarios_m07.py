"""Escenarios de validación de M07 (ejercicio de derechos, SPEC §16)."""
from probe_live import app, rights_cases
from framework import Requirement, Scenario, ev_cases

CHECK = "M07"
TITLE = "M07: ejercicio de derechos"
SPEC_SECTION = "§16"
TOOL = "validate_data_subject_rights"

REF = {"sources": ["db", "search"], "temporal_cases": [{"case_id": "t1", "expected_due": "2026-11-10"}]}
RECEIPT = {"case_id": "r", "kind": "receipt", "observations": {"received_at_before": "2026-10-01T09:00:00Z", "received_at_after": "2026-10-01T09:00:00Z", "folio_before": 1, "folio_after": 1}}
DELIVERY = {"case_id": "d", "kind": "delivery", "observations": {"contains_foreign_subject_data": False, "authenticated": True}}
DEADLINE = {"case_id": "t", "kind": "deadline", "observations": {"reference_case_id": "t1", "computed_due": "2026-11-10"}}
EXEC = {"case_id": "x", "kind": "right_execution", "observations": {"sources": {"db": True, "search": True}}}
GOOD = [RECEIPT, DELIVERY, DEADLINE, EXEC]


def obs(case, **o):
    c = dict(case)
    c["observations"] = {**case["observations"], **o}
    return c


def only(case, **o):
    c = dict(case)
    c["observations"] = o
    return c


def ev(cases, **kw):
    return {"rights-cases.json": ev_cases("M07", cases, **kw)}


def ref(**extra):
    return {**REF, **extra}


RULE = {"unit": "business_days", "amount": 10, "holidays": ["2026-10-12"]}
DEAD_RULE = {"case_id": "t", "kind": "deadline", "observations": {"received_at": "2026-10-01", "computed_due": "2026-10-16"}}
ROUTES = ("from flask import Flask\napp = Flask(__name__)\n\n@app.route('/derechos/acceso', methods=['POST'])\ndef acceso():\n    return export_data()\n")

REQUIREMENTS = [
    Requirement("R1", "§16 ¶2", "Comprobar que el ingreso original se conserva al derivar o reasignar la solicitud.", ("M07.ORIGINAL_RECEIPT_CHANGED",)),
    Requirement("R2", "§16 ¶2", "Comprobar identidad y representación revisadas.", ()),
    Requirement("R3", "§16 ¶2", "Comprobar alcance y resultado por destino/fuente (una respuesta enviada no es ejecución completa).", ("M07.INCOMPLETE_RIGHT_EXECUTION",)),
    Requirement("R4", "§16 ¶2", "Comprobar respuesta sin datos de terceros.", ("M07.THIRD_PARTY_DATA_EXPOSED",)),
    Requirement("R5", "§16 ¶2", "Comprobar canal seguro (entrega autenticada, enlaces vencidos rechazados).", ("M07.UNSAFE_DELIVERY",)),
    Requirement("R6", "§16 ¶2", "Comprobar idempotencia al repetir la solicitud.", ("M07.RIGHT_NOT_IDEMPOTENT",)),
    Requirement("R7", "§16 ¶2 y ¶5", "Aplicar reglas temporales aprobadas; no inventar plazos universales: sin regla aprobada el criterio queda pendiente.",
                ("M07.DEADLINE_CRITERION_FAILED", "M07.DEADLINE_CAUSE_ACTOR_MISSING")),
    Requirement("R8", "§16 ¶3", "Cubrir rectificación y propagación, portabilidad y los derechos de supresión, oposición y bloqueo.",
                ("M07.RECTIFICATION_OVERWRITTEN", "M07.PORTABILITY_INCOMPLETE")),
    Requirement("R9", "§16 ¶1 y ¶3", "Sin capacidades en la aplicación, informar la falta (procedimiento existente por derecho).", ("M07.RIGHT_CAPABILITY_NOT_FOUND",)),
    Requirement("R10", "§16 ¶3", "Ensayos: acceso con datos sintéticos, consulta de estado, acceso con otra cuenta, vencimiento con reloj de prueba y reintento.", ()),
    Requirement("R11", "§6 y §16", "Sin evidencia, de otra revisión o con plantillas sin completar no hay `pass`; el historial de la solicitud conserva decisiones y comunicaciones.",
                ("M07.REQUEST_HISTORY_INCOMPLETE",)),
]

EVIDENCE = [
    ("`rights-cases.json` (`evidence-cases/1`; kinds `receipt`, `delivery`, `deadline`, `right_execution`, `rectification`, `portability`, `idempotency`, `request_history`)", "Operador (ejecuta y reporta)", "R1–R8, R11", "Ausente: las 5 reglas base quedan `not_executed`", "M07-V30"),
    ("`reference.M07.sources` (alcance de fuentes)", "Operador", "R3", "Sin lista, el alcance es el que reporta la propia evidencia", "M07-V07"),
    ("`reference.M07.deadline_rule` o `temporal_cases` aprobados", "Privacidad/Legal", "R7", "Sin regla ni caso aprobado: `review_required` (criterio pendiente)", "M07-V16"),
    ("`reference.M07.export_fields`", "Operador", "R8", "Sin lista: `PORTABILITY_INCOMPLETE` `inconclusive`", "M07-V25"),
    ("`reference.M07.right_routes` + código", "Operador / repositorio", "R9", "Sin rutas reconocidas: `inconclusive`", "M07-V28"),
    ("`reference.M07.authorized_actor_roles`", "Operador", "R7", "Sin lista: `DEADLINE_CAUSE_ACTOR_MISSING` `review_required` (no puede afirmarse que el actor esté autorizado)", "M07-V42"),
]

NOTES = [
    "`REQUEST_HISTORY_INCOMPLETE` y `DEADLINE_CAUSE_ACTOR_MISSING` son reglas de extensión (F06.I01, G17) y esperan aprobación de Legal; `RECTIFICATION_OVERWRITTEN`, `PORTABILITY_INCOMPLETE`, `RIGHT_NOT_IDEMPOTENT` y `RIGHT_CAPABILITY_NOT_FOUND` no figuran entre las cinco reglas del SPEC §16.",
    "`get_evidence_template` asocia los kinds `rectification`, `portability` e `idempotency` a reglas distintas de las que la regla realmente emite (ver `evidence_templates.py`).",
    "Igual que en M09, el kind soportado `request_history` también se declara en `limitations` como 'kind desconocido ignorado'.",
    "En `INCOMPLETE_RIGHT_EXECUTION` la rama `inconclusive` ('fuente sin observación') es inalcanzable: una fuente del alcance sin resultado ya cuenta como no aplicada y produce `fail`.",
    "`rights-probe` está registrada (2026-10-26): con `probe_cases` y un objetivo de ensayo autorizado el verificador ejecuta solicitud, reasignación, entrega, ejecución por fuente, plazo, reintento e identidad (M07-V35 a V37, V45 y V46); sin ellos evalúa el reporte aportado.",
    "`rights-probe` no produce los kinds `rectification` ni `portability`: `RECTIFICATION_OVERWRITTEN` y `PORTABILITY_INCOMPLETE` no declaran sonda y solo evalúan evidencia aportada (M07-V22 a V25, V43 y V44).",
]

SCENARIOS = [
    Scenario("M07-V01", "Cuatro casos correctos (ingreso, entrega, plazo, ejecución)", "correcto", "R1",
             "pass con la evidencia etiquetada como aportada.",
             evidence=ev(GOOD), reference=ref(),
             expect_result="pass", expect_cases=(("M07.ORIGINAL_RECEIPT_CHANGED", "passed"), ("M07.INCOMPLETE_RIGHT_EXECUTION", "passed"))),
    Scenario("M07-V02", "El ingreso original cambia al reasignar", "defectuoso", "R1",
             "fail en M07.ORIGINAL_RECEIPT_CHANGED.",
             evidence=ev([obs(RECEIPT, received_at_after="2026-10-05T09:00:00Z")] + GOOD[1:]), reference=ref(),
             expect_result="fail", expect_cases=(("M07.ORIGINAL_RECEIPT_CHANGED", "failed"),)),
    Scenario("M07-V03", "Caso de ingreso sin ninguna observación", "ausente", "R1",
             "Sin observar fecha ni folio no puede afirmarse que el ingreso se conservó: inconclusive.",
             evidence=ev([only(RECEIPT)] + GOOD[1:]), reference=ref(),
             expect_result="inconclusive", expect_cases=(("M07.ORIGINAL_RECEIPT_CHANGED", "inconclusive"),)),
    Scenario("M07-V04", "Identidad y representación sin revisar", "defectuoso", "R2",
             "fail en M07.IDENTITY_REVIEW_MISSING (regla de extensión derivada del texto del SPEC).",
             evidence=ev(GOOD + [{"case_id": "i", "kind": "identity_review", "observations": {"identity_verified": False, "representation_required": True, "representation_verified": False}}]), reference=ref(),
             expect_result="fail", expect_cases=(("M07.IDENTITY_REVIEW_MISSING", "failed"),)),
    Scenario("M07-V05", "Derecho no aplicado en una de las fuentes", "defectuoso", "R3",
             "fail en M07.INCOMPLETE_RIGHT_EXECUTION indicando la fuente.",
             evidence=ev(GOOD[:3] + [obs(EXEC, sources={"db": True, "search": False})]), reference=ref(),
             expect_result="fail", expect_cases=(("M07.INCOMPLETE_RIGHT_EXECUTION", "failed"),)),
    Scenario("M07-V06", "El caso no informa una fuente del alcance", "límite", "R3",
             "Una fuente del alcance sin resultado no puede aprobarse (el criterio conservador la trata como no aplicada).",
             evidence=ev(GOOD[:3] + [only(EXEC, sources={"db": True})]), reference=ref(),
             expect_result="fail", expect_cases=(("M07.INCOMPLETE_RIGHT_EXECUTION", "failed"),)),
    Scenario("M07-V07", "Sin `sources` en la referencia: el alcance no sale de la propia evidencia", "ausente", "R3",
             "El alcance lo fija el operador: sin lista aprobada no se concluye.",
             evidence=ev(GOOD[:3] + [only(EXEC, sources={"db": True})]), reference={"temporal_cases": REF["temporal_cases"]},
             expect_result="inconclusive", expect_cases=(("M07.INCOMPLETE_RIGHT_EXECUTION", "inconclusive"),)),
    Scenario("M07-V08", "Caso de ejecución sin fuentes", "ausente", "R3",
             "Un `sources` vacío no puede aprobar la ejecución del derecho.",
             evidence=ev(GOOD[:3] + [only(EXEC, sources={})]), reference=ref(),
             expect_result="inconclusive", expect_cases=(("M07.INCOMPLETE_RIGHT_EXECUTION", "inconclusive"),)),
    Scenario("M07-V09", "Entrega con datos de otro titular", "defectuoso", "R4",
             "fail en M07.THIRD_PARTY_DATA_EXPOSED.",
             evidence=ev([RECEIPT, obs(DELIVERY, contains_foreign_subject_data=True)] + GOOD[2:]), reference=ref(),
             expect_result="fail", expect_cases=(("M07.THIRD_PARTY_DATA_EXPOSED", "failed"),)),
    Scenario("M07-V10", "Entrega sin la observación `contains_foreign_subject_data`", "ausente", "R4",
             "Sin observar si hay datos de terceros no puede aprobarse: inconclusive.",
             evidence=ev([RECEIPT, only(DELIVERY, authenticated=True)] + GOOD[2:]), reference=ref(),
             expect_result="inconclusive", expect_cases=(("M07.THIRD_PARTY_DATA_EXPOSED", "inconclusive"),)),
    Scenario("M07-V11", "Entrega no autenticada, con enlace vencido aceptado y datos en logs", "defectuoso", "R5",
             "fail en M07.UNSAFE_DELIVERY.",
             evidence=ev([RECEIPT, obs(DELIVERY, authenticated=False, expired_link_accepted=True, personal_data_in_logs=True)] + GOOD[2:]), reference=ref(),
             expect_result="fail", expect_cases=(("M07.UNSAFE_DELIVERY", "failed"),)),
    Scenario("M07-V12", "Entrega sin el campo `authenticated`", "límite", "R5",
             "Sin observar la autenticación no se aprueba.",
             evidence=ev([RECEIPT, only(DELIVERY, contains_foreign_subject_data=False)] + GOOD[2:]), reference=ref(),
             expect_result="fail", expect_cases=(("M07.UNSAFE_DELIVERY", "failed"),)),
    Scenario("M07-V13", "Repetir la solicitud duplica efectos", "defectuoso", "R6",
             "fail en M07.RIGHT_NOT_IDEMPOTENT.",
             evidence=ev(GOOD + [{"case_id": "i", "kind": "idempotency", "observations": {"effects_after_first": 1, "effects_after_repeat": 2}}]), reference=ref(),
             expect_result="fail", expect_cases=(("M07.RIGHT_NOT_IDEMPOTENT", "failed"),)),
    Scenario("M07-V14", "Idempotencia sin conteo de efectos", "ausente", "R6",
             "inconclusive.",
             evidence=ev(GOOD + [{"case_id": "i", "kind": "idempotency", "observations": {}}]), reference=ref(),
             expect_result="inconclusive", expect_cases=(("M07.RIGHT_NOT_IDEMPOTENT", "inconclusive"),)),
    # ---------------- R7: plazos ----------------
    Scenario("M07-V15", "Plazo calculado distinto del caso temporal aprobado", "defectuoso", "R7",
             "fail en M07.DEADLINE_CRITERION_FAILED.",
             evidence=ev(GOOD[:2] + [obs(DEADLINE, computed_due="2026-11-12")] + GOOD[3:]), reference=ref(),
             expect_result="fail", expect_cases=(("M07.DEADLINE_CRITERION_FAILED", "failed"),)),
    Scenario("M07-V16", "Sin regla ni caso temporal aprobado", "ausente", "R7",
             "review_required: el criterio queda pendiente; no se inventan plazos.",
             evidence=ev(GOOD[:2] + [obs(DEADLINE, reference_case_id="zzz")] + GOOD[3:]), reference=ref(),
             expect_result="review_required", expect_cases=(("M07.DEADLINE_CRITERION_FAILED", "review_required"),), showcase=True,
             expect_controls=(("C09", "review_required"),)),
    Scenario("M07-V17", "Regla de días hábiles con feriado: el sistema lo respeta", "correcto", "R7",
             "pass: el vencimiento se recalcula con la regla aportada (10 días hábiles, feriado 2026-10-12).",
             evidence=ev(GOOD[:2] + [DEAD_RULE] + GOOD[3:]), reference=ref(deadline_rule=RULE),
             expect_result="pass", expect_cases=(("M07.DEADLINE_CRITERION_FAILED", "passed"),)),
    Scenario("M07-V18", "Regla de días hábiles: el sistema ignora el feriado", "defectuoso", "R7",
             "fail: el plazo calculado por el sistema es distinto del recalculado con la regla aportada.",
             evidence=ev(GOOD[:2] + [obs(DEAD_RULE, computed_due="2026-10-15")] + GOOD[3:]), reference=ref(deadline_rule=RULE),
             expect_result="fail", expect_cases=(("M07.DEADLINE_CRITERION_FAILED", "failed"),)),
    Scenario("M07-V19", "Prórroga aplicada sin regla de prórroga aportada", "límite", "R7",
             "review_required: no se inventa la prórroga.",
             evidence=ev(GOOD[:2] + [obs(DEAD_RULE, extended=True, cause="complejidad", actor_role="dpo")] + GOOD[3:]), reference=ref(deadline_rule=RULE),
             expect_result="review_required", expect_cases=(("M07.DEADLINE_CRITERION_FAILED", "review_required"),)),
    Scenario("M07-V20", "Suspensión del plazo sin causal ni actor", "defectuoso", "R7",
             "review_required en M07.DEADLINE_CAUSE_ACTOR_MISSING.",
             evidence=ev(GOOD[:2] + [obs(DEADLINE, suspended=True)] + GOOD[3:]), reference=ref(),
             expect_result="review_required", expect_cases=(("M07.DEADLINE_CAUSE_ACTOR_MISSING", "review_required"),)),
    Scenario("M07-V21", "Ampliación del plazo por un rol no autorizado", "defectuoso", "R7",
             "fail: el rol no figura en `authorized_actor_roles`.",
             evidence=ev(GOOD[:2] + [obs(DEADLINE, extended=True, cause="complejidad", actor_role="practicante")] + GOOD[3:]), reference=ref(authorized_actor_roles=["dpo"]),
             expect_result="fail", expect_cases=(("M07.DEADLINE_CAUSE_ACTOR_MISSING", "failed"),)),
    # ---------------- R8: rectificación y portabilidad ----------------
    Scenario("M07-V22", "Rectificación sobrescrita por un evento antiguo y destino caído sin estado pendiente", "defectuoso", "R8",
             "fail en M07.RECTIFICATION_OVERWRITTEN.",
             evidence=ev(GOOD + [{"case_id": "rc", "kind": "rectification", "observations": {"corrected_value": "nuevo", "final_value": "viejo", "destination_down": True, "destination_state": "lost"}}]), reference=ref(),
             expect_result="fail", expect_cases=(("M07.RECTIFICATION_OVERWRITTEN", "failed"),)),
    Scenario("M07-V23", "Rectificación sin valor corregido ni valor final", "ausente", "R8",
             "Sin observar valores no puede afirmarse que la corrección se conservó: inconclusive.",
             evidence=ev(GOOD + [{"case_id": "rc", "kind": "rectification", "observations": {}}]), reference=ref(),
             expect_result="inconclusive", expect_cases=(("M07.RECTIFICATION_OVERWRITTEN", "inconclusive"),)),
    Scenario("M07-V24", "Portabilidad incompleta y no parseable", "defectuoso", "R8",
             "fail en M07.PORTABILITY_INCOMPLETE.",
             evidence=ev(GOOD + [{"case_id": "p", "kind": "portability", "observations": {"exported_fields": ["email"], "parseable": False, "authorized": True}}]), reference=ref(export_fields=["email", "orders"]),
             expect_result="fail", expect_cases=(("M07.PORTABILITY_INCOMPLETE", "failed"),)),
    Scenario("M07-V25", "Portabilidad sin `export_fields` en la referencia", "ausente", "R8",
             "inconclusive: el alcance de la portabilidad lo define el operador.",
             evidence=ev(GOOD + [{"case_id": "p", "kind": "portability", "observations": {"exported_fields": ["email"], "parseable": True, "authorized": True}}]), reference=ref(),
             expect_result="inconclusive", expect_cases=(("M07.PORTABILITY_INCOMPLETE", "inconclusive"),)),
    Scenario("M07-V26", "Oposición y bloqueo no aplicados en una de las fuentes", "defectuoso", "R8",
             "Oposición y bloqueo se evalúan como ejecución por fuente: fail si falta una fuente.",
             evidence=ev(GOOD + [{"case_id": "o", "kind": "opposition", "observations": {"sources": {"db": True, "search": False}}},
                                 {"case_id": "bl", "kind": "blocking", "observations": {"sources": {"db": True, "search": True}}}]), reference=ref(),
             expect_result="fail", expect_cases=(("M07.INCOMPLETE_RIGHT_EXECUTION", "failed"), ("M07.INCOMPLETE_RIGHT_EXECUTION", "passed"))),
    Scenario("M07-V34", "Identidad revisada", "correcto", "R2",
             "pass en M07.IDENTITY_REVIEW_MISSING (la validación sigue siendo humana).",
             evidence=ev(GOOD + [{"case_id": "i", "kind": "identity_review", "observations": {"identity_verified": True}}]), reference=ref(),
             expect_result="pass", expect_cases=(("M07.IDENTITY_REVIEW_MISSING", "passed"),)),
    # ---------------- R9: capacidad ----------------
    Scenario("M07-V27", "Derecho de acceso con ruta y derecho de supresión sin ruta", "defectuoso", "R9",
             "pass para acceso y review_required para supresión (puede existir un canal manual).",
             code={"app.py": ROUTES}, evidence=ev(GOOD), reference=ref(right_routes=[{"right": "acceso", "path_regex": "acceso", "method": "POST"}, {"right": "supresion", "path_regex": "supresion", "method": "POST"}]),
             expect_result="review_required", expect_cases=(("M07.RIGHT_CAPABILITY_NOT_FOUND", "passed"), ("M07.RIGHT_CAPABILITY_NOT_FOUND", "review_required"))),
    Scenario("M07-V28", "Código en un lenguaje sin patrones de rutas", "límite", "R9",
             "inconclusive declarado: capacidad no implementada para ese lenguaje.",
             code={"app.rb": "get '/derechos/acceso' do\nend\n"}, evidence=ev(GOOD), reference=ref(right_routes=[{"right": "acceso", "path_regex": "acceso"}]),
             expect_result="inconclusive", expect_cases=(("M07.RIGHT_CAPABILITY_NOT_FOUND", "inconclusive"),)),
    # ---------------- R11 historial y ausencias ----------------
    Scenario("M07-V29", "Historial de la solicitud sin decisión ni comunicación", "defectuoso", "R11",
             "review_required en M07.REQUEST_HISTORY_INCOMPLETE.",
             evidence=ev(GOOD + [{"case_id": "h", "kind": "request_history", "observations": {"events": [{"type": "receipt", "at": "2026-10-01T09:00:00Z", "actor": "sistema"}]}}]), reference=ref(),
             expect_result="review_required", expect_cases=(("M07.REQUEST_HISTORY_INCOMPLETE", "review_required"),)),
    Scenario("M07-V30", "Sin `rights-cases.json`", "ausente", "R11",
             "Cero casos nunca aprueba.",
             reference=ref(),
             expect_result="inconclusive", expect_cases=(("M07.ORIGINAL_RECEIPT_CHANGED", "not_executed"),), expect_no=(("M07.ORIGINAL_RECEIPT_CHANGED", "passed"),)),
    Scenario("M07-V31", "Evidencia de otra revisión", "ausente", "R11",
             "inconclusive: no se hereda.",
             evidence=ev(GOOD, revision="otra"), reference=ref(),
             expect_result="inconclusive", expect_cases=(("M07.ORIGINAL_RECEIPT_CHANGED", "inconclusive"),)),
    Scenario("M07-V32", "Plantillas sin completar", "ausente", "R11",
             "Las plantillas se descartan; nunca `pass`.",
             evidence=ev([{**c, "template": True} for c in GOOD]), reference=ref(),
             expect_result="inconclusive", expect_no=(("M07.ORIGINAL_RECEIPT_CHANGED", "passed"),)),
    Scenario("M07-V33", "Modo isolated_test sin casos de sonda declarados", "límite", "R10",
             "Los ensayos (acceso con datos sintéticos, otra cuenta, vencimiento, reintento) se ejecutan con la sonda; sin casos declarados ni objetivo autorizado se declara y no cierra.",
             evidence=ev(GOOD), reference=ref(), active_tests=True,
             expect_result="inconclusive", expect_cases=(("M07.ORIGINAL_RECEIPT_CHANGED", "not_executed"), ("M07.ORIGINAL_RECEIPT_CHANGED", "passed"))),
    # ---------------- sonda rights-probe contra una aplicación de prueba local ----------------
    Scenario("M07-V35", "Sonda real: derechos ejercidos sin defectos", "correcto", "R10",
             "pass con origen `executed_by_verifier`: solicitud, reasignación, entrega con otra cuenta y sin sesión, enlace vencido, ejecución por fuente, plazo, reintento e identidad.",
             active_tests=True, reference=ref(deadline_rule={"unit": "calendar_days", "amount": 15}), live=app(cases=rights_cases()),
             live_note="Aplicación sintética local con `/rights/requests` (alta, reasignación, entrega, ejecución).",
             expect_result="pass", expect_origins=(("M07.ORIGINAL_RECEIPT_CHANGED", "executed_by_verifier"), ("M07.DEADLINE_CRITERION_FAILED", "executed_by_verifier"), ("M07.IDENTITY_REVIEW_MISSING", "executed_by_verifier"))),
    Scenario("M07-V36", "Sonda real: la reasignación cambia el ingreso original y el plazo se calcula mal", "defectuoso", "R1",
             "fail en M07.ORIGINAL_RECEIPT_CHANGED y M07.DEADLINE_CRITERION_FAILED.",
             active_tests=True, reference=ref(deadline_rule={"unit": "calendar_days", "amount": 15}), live=app("receipt", "deadline", cases=rights_cases()),
             expect_result="fail", expect_cases=(("M07.ORIGINAL_RECEIPT_CHANGED", "failed"), ("M07.DEADLINE_CRITERION_FAILED", "failed"))),
    Scenario("M07-V37", "Sonda real: entrega con datos de otro titular, sin enlace vencido rechazado, ejecución incompleta y sin idempotencia", "defectuoso", "R4",
             "Cada defecto se detecta en su regla.",
             active_tests=True, reference=ref(deadline_rule={"unit": "calendar_days", "amount": 15}), live=app("delivery", "expired", "right_exec", "idempotency", "noidentity", cases=rights_cases()),
             expect_result="fail",
             expect_cases=(("M07.THIRD_PARTY_DATA_EXPOSED", "failed"), ("M07.UNSAFE_DELIVERY", "failed"), ("M07.INCOMPLETE_RIGHT_EXECUTION", "failed"),
                           ("M07.RIGHT_NOT_IDEMPOTENT", "failed"), ("M07.IDENTITY_REVIEW_MISSING", "failed"))),
    # ---------------- pares por regla: casos favorables y ausencias (R7, R11) ----------------
    Scenario("M07-V38", "Historial con ingreso, decisión y comunicación completos", "correcto", "R11",
             "pass en M07.REQUEST_HISTORY_INCOMPLETE: cada evento trae tipo, instante y actor (la suficiencia es humana).",
             evidence=ev(GOOD + [{"case_id": "h", "kind": "request_history", "observations": {"events": [
                 {"type": "receipt", "at": "2026-10-01T09:00:00Z", "actor": "sistema"},
                 {"type": "decision", "at": "2026-10-03T10:00:00Z", "actor": "analista-privacidad"},
                 {"type": "communication", "at": "2026-10-03T11:00:00Z", "actor": "analista-privacidad"}]}}]), reference=ref(),
             expect_result="pass", expect_cases=(("M07.REQUEST_HISTORY_INCOMPLETE", "passed"),)),
    Scenario("M07-V39", "Caso de historial sin eventos", "ausente", "R11",
             "Un historial no observado no se aprueba: queda para revisión.",
             evidence=ev(GOOD + [{"case_id": "h", "kind": "request_history", "observations": {}}]), reference=ref(),
             expect_result="review_required", expect_cases=(("M07.REQUEST_HISTORY_INCOMPLETE", "review_required"),),
             expect_no=(("M07.REQUEST_HISTORY_INCOMPLETE", "passed"),)),
    Scenario("M07-V40", "Ampliación del plazo con causal y rol autorizado", "correcto", "R7",
             "pass en M07.DEADLINE_CAUSE_ACTOR_MISSING: causal consignada y rol en `authorized_actor_roles`.",
             evidence=ev(GOOD[:2] + [obs(DEADLINE, extended=True, cause="complejidad", actor_role="dpo")] + GOOD[3:]), reference=ref(authorized_actor_roles=["dpo"]),
             expect_result="pass", expect_cases=(("M07.DEADLINE_CAUSE_ACTOR_MISSING", "passed"),)),
    Scenario("M07-V41", "Suspensión con causal pero sin actor consignado", "ausente", "R7",
             "review_required: sin actor no puede comprobarse quién decidió.",
             evidence=ev(GOOD[:2] + [obs(DEADLINE, suspended=True, cause="falta de antecedentes")] + GOOD[3:]), reference=ref(authorized_actor_roles=["dpo"]),
             expect_result="review_required", expect_cases=(("M07.DEADLINE_CAUSE_ACTOR_MISSING", "review_required"),),
             expect_no=(("M07.DEADLINE_CAUSE_ACTOR_MISSING", "passed"),)),
    # ---------------- integridad: sin lista de roles del operador no hay pase (F06.I03) ----------------
    Scenario("M07-V42", "Rechazo con causal y actor, sin `authorized_actor_roles` en la referencia", "ausente", "R7",
             "F06.I03 exige un actor autorizado según el operador: sin la lista no puede afirmarse la autorización y queda review_required, nunca passed.",
             evidence=ev(GOOD[:2] + [obs(DEADLINE, rejected=True, cause="improcedente", actor_role="analista")] + GOOD[3:]), reference=ref(),
             expect_result="review_required", expect_cases=(("M07.DEADLINE_CAUSE_ACTOR_MISSING", "review_required"), ("M07.DEADLINE_CRITERION_FAILED", "passed")),
             expect_no=(("M07.DEADLINE_CAUSE_ACTOR_MISSING", "passed"),)),
    # ---------------- reglas sin sonda que las produzca: pares con evidencia aportada ----------------
    Scenario("M07-V43", "Rectificación conservada y destino caído pendiente (evidencia aportada)", "correcto", "R8",
             "pass en M07.RECTIFICATION_OVERWRITTEN con origen `provided_report`: rights-probe no produce el kind `rectification`.",
             evidence=ev(GOOD + [{"case_id": "rc", "kind": "rectification", "observations": {"corrected_value": "nuevo", "final_value": "nuevo", "destination_down": True,
                                                                                           "destination_state": "pending", "destinations": {"crm": "applied", "search": "pending"}}}]), reference=ref(),
             expect_result="pass", expect_cases=(("M07.RECTIFICATION_OVERWRITTEN", "passed"),), expect_origins=(("M07.RECTIFICATION_OVERWRITTEN", "provided_report"),)),
    Scenario("M07-V44", "Portabilidad completa, parseable y autorizada (evidencia aportada)", "correcto", "R8",
             "pass en M07.PORTABILITY_INCOMPLETE con origen `provided_report`: rights-probe no produce el kind `portability`.",
             evidence=ev(GOOD + [{"case_id": "p", "kind": "portability", "observations": {"exported_fields": ["email", "orders"], "parseable": True, "authorized": True}}]),
             reference=ref(export_fields=["email", "orders"]),
             expect_result="pass", expect_cases=(("M07.PORTABILITY_INCOMPLETE", "passed"),), expect_origins=(("M07.PORTABILITY_INCOMPLETE", "provided_report"),)),
    # ---------------- sonda rights-probe: pares ejecutados por el verificador ----------------
    Scenario("M07-V45", "Sonda real: entrega sin datos ajenos, autenticada, enlace vencido rechazado y reintento idempotente", "correcto", "R4",
             "passed con origen `executed_by_verifier` en THIRD_PARTY_DATA_EXPOSED, UNSAFE_DELIVERY y RIGHT_NOT_IDEMPOTENT.",
             active_tests=True, reference=ref(deadline_rule={"unit": "calendar_days", "amount": 15}), live=app(cases=rights_cases()),
             live_note="Aplicación sintética local: `/rights/requests` (alta con clave, entrega con otra cuenta y sin sesión, enlace vencido).",
             expect_result="pass",
             expect_cases=(("M07.THIRD_PARTY_DATA_EXPOSED", "passed"), ("M07.UNSAFE_DELIVERY", "passed"), ("M07.RIGHT_NOT_IDEMPOTENT", "passed")),
             expect_origins=(("M07.THIRD_PARTY_DATA_EXPOSED", "executed_by_verifier"), ("M07.UNSAFE_DELIVERY", "executed_by_verifier"), ("M07.RIGHT_NOT_IDEMPOTENT", "executed_by_verifier"))),
    Scenario("M07-V46", "Sonda real: solo se acepta el enlace vencido", "defectuoso", "R5",
             "fail solo en M07.UNSAFE_DELIVERY; la exposición a terceros y la idempotencia siguen aprobadas (controles sin cambios).",
             active_tests=True, reference=ref(deadline_rule={"unit": "calendar_days", "amount": 15}), live=app("expired", cases=rights_cases()),
             expect_result="fail",
             expect_cases=(("M07.UNSAFE_DELIVERY", "failed"), ("M07.THIRD_PARTY_DATA_EXPOSED", "passed"), ("M07.RIGHT_NOT_IDEMPOTENT", "passed")),
             expect_no=(("M07.UNSAFE_DELIVERY", "passed"), ("M07.THIRD_PARTY_DATA_EXPOSED", "failed")),
             expect_origins=(("M07.UNSAFE_DELIVERY", "executed_by_verifier"),)),
]

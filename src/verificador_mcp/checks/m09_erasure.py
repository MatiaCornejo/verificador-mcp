"""M09: supresión y restricción (SPEC §18)."""
from __future__ import annotations

from ..contracts import CaseStatus as S, EvidenceOrigin as O
from ..registry import register
from .base import Ctx, RuleSpec, ValidationCheck
from .common import absent, load_schema, personal_tables

PENDING = {"pending_expiry", "pending", "failed"}
STATES = {"deleted", "restricted", "retained_exception", "exception", "pending_expiry", "pending", "failed"}  # SPEC §18: eliminado, restringido, excepción, pendiente de expiración, fallido
_IN = ("erasure-cases.json", "reference.M09.copy_map")


class M09(ValidationCheck):
    check_id = "M09"
    version = "1.2.0"
    method = "A+S"
    inputs = ("reference.M09.copy_map", "evidence: erasure-cases.json (evidence-cases/1)")
    rules = (
        RuleSpec("M09.RETENTION_RULE_INCOMPLETE", "La regla de retención aporta disparador, duración, acción y excepciones.", ("reference.M09.retention",), optional=True,
                 extension="SPEC §29 F05.I01 (la regla aporta disparador, duración, acción y excepciones)", human_review="La duración legal y la suficiencia de las excepciones las revisa una persona."),
        RuleSpec("M09.EXCEPTION_DECISION_MISSING", "Toda copia en excepción referencia la decisión y la revisión que la sostienen.", ("erasure-cases.json",), optional=True,
                 extension="SPEC §29 F05.I05 (excepción con decisión y revisión aportadas)", human_review="La causal de la excepción es humana."),
        RuleSpec("M09.ACCESSIBLE_RESIDUAL", "Datos suprimidos/restringidos no son accesibles en ninguna copia.", _IN, probe_id="erasure-probe"),
        RuleSpec("M09.FALSE_COMPLETION", "No se informa completado con destinos pendientes o fallidos.", _IN, probe_id="erasure-probe"),
        RuleSpec("M09.CONTROL_SUBJECT_AFFECTED", "El titular de control y otros titulares no se ven afectados.", _IN, probe_id="erasure-probe"),
        RuleSpec("M09.REACTIVATED_AFTER_RESTORE", "Una restauración no reactiva datos suprimidos.", _IN, probe_id="erasure-probe"),
        RuleSpec("M09.POSITIVE_CONTROL", "Los datos no suprimidos del titular y los de otros titulares siguen accesibles para el uso permitido.", _IN, probe_id="erasure-probe"),
        RuleSpec("M09.ERASURE_NOT_IDEMPOTENT", "Repetir la supresión con la misma clave no duplica efectos ni afecta a otros titulares.", _IN, optional=True, probe_id="erasure-probe"),
        RuleSpec("M09.UNACCOUNTED_COPY", "Toda copia del mapa tiene estado observado y no hay copias fuera del mapa.", _IN),
        RuleSpec("M09.DEFERRED_RESTRICTION", "Una tarea encolada antes del bloqueo se deniega al ejecutarse.", _IN, optional=True),  # sin `probe_id`: erasure-probe no produce `deferred_job` (probes/registry.py:31); solo evidencia aportada
        RuleSpec("M09.RETENTION_BOUNDARY", "El vencimiento se calcula con la regla aportada y una actualización ordinaria no mueve el inicio.", _IN, optional=True, human_review="Duración legal, causal y excepciones son humanas."),
        RuleSpec("M09.ERASURE_ORPHAN_RISK", "Al borrar al titular no quedan filas con datos personales sin eliminar por claves foráneas (SET NULL, sin acción o RESTRICT).", ("esquema SQL declarado", "reference.M09.subject_tables"), optional=True,
                 recommendation="Eliminar en cascada o anonimizar de forma verificable las filas dependientes, o documentar la excepción de conservación.",
                 human_review="Conservar la fila desacoplada puede ser una excepción aprobada; las causales y la anonimización suficiente son decisiones humanas."),
    )

    def inspect(self, ctx: Ctx) -> None:
        self._extra(ctx)
        self._meta(ctx)
        self._orphans(ctx)
        cmap = {c["copy_id"] for c in ctx.ref.get("copy_map", [])}
        cases, problem = ctx.envelope("erasure-cases.json")
        if problem:
            ctx.case("M09.ACCESSIBLE_RESIDUAL", S.inconclusive, "evidencia aplicable", problem, O.provided_report, reason=problem)
            return
        P, ev = O.provided_report, [ctx.evidence_id("erasure-cases.json")]
        seen: set[str] = set()
        states: dict[str, str] = {}
        # el estado de cada copia se conoce antes de evaluar el recibo: el resultado no depende del orden de los casos
        for c in cases or []:
            o_ = c.get("observations", {})
            if c.get("kind") == "copy_state" and o_.get("copy_id") is not None:
                states[o_["copy_id"]] = o_.get("state")
        kind_rule = {"copy_state": "M09.ACCESSIBLE_RESIDUAL", "receipt": "M09.FALSE_COMPLETION", "control_subject": "M09.CONTROL_SUBJECT_AFFECTED", "positive_control": "M09.POSITIVE_CONTROL",
                     "idempotency": "M09.ERASURE_NOT_IDEMPOTENT", "restore": "M09.REACTIVATED_AFTER_RESTORE"}
        for c in cases or []:
            kind = c.get("kind")
            if kind in ("deferred_job", "retention_boundary"):  # los evalúa `_extra`
                continue
            if kind not in kind_rule:
                ctx.limit(f"caso {c.get('case_id')} con kind desconocido ignorado")
                continue
            ctx.guard(kind_rule[kind], str(c.get("case_id")), self._case, ctx, c, cmap, seen, states, P, ev, origin=P, evidence_ids=ev)
        if cmap:
            missing = sorted(cmap - seen)
            if missing:
                ctx.case("M09.UNACCOUNTED_COPY", S.inconclusive, "estado observado por cada copia", f"copias del mapa sin estado: {missing}", P, ev, reason="copias sin observación")
            elif seen:
                ctx.case("M09.UNACCOUNTED_COPY", S.passed, "todas las copias contabilizadas", f"{len(cmap)} copias con estado observado", P, ev)
        ctx.limit("Un recibo 'éxito' sin observación por destino no demuestra supresión física; no se borra ningún titular real.")

    def _case(self, ctx: Ctx, c: dict, cmap: set, seen: set, states: dict, P, ev: list) -> None:
        kind, cid, o = c.get("kind"), str(c.get("case_id")), c.get("observations", {})
        if kind == "copy_state":
            copy, state, resid = o.get("copy_id"), o.get("state"), bool(o.get("residual_accessible"))
            seen.add(copy)
            if cmap and copy not in cmap:
                ctx.case("M09.UNACCOUNTED_COPY", S.failed if resid else S.review_required, "copia incluida en el mapa", f"{cid}: copia {copy} fuera del mapa" + (" y accesible" if resid else ""), P, ev, key=cid)
            if state not in STATES:
                ctx.case("M09.ACCESSIBLE_RESIDUAL", S.review_required, "estado dentro del vocabulario (eliminado, restringido, excepción, pendiente de expiración, fallido)",
                         f"{cid}: {copy} con estado no reconocido {state!r}; no se afirma que no haya residuo", P, ev, key=cid)
            elif state in ("deleted", "restricted", "failed") and absent(o, "residual_accessible"):
                ctx.case("M09.ACCESSIBLE_RESIDUAL", S.inconclusive, "residuo observado", f"{cid}: {copy} figura {state} pero el caso no trae `residual_accessible`; sin observarlo no se concluye",
                         P, ev, reason="sin observación", key=cid)
            elif state in ("deleted", "restricted", "failed") and resid:
                ctx.case("M09.ACCESSIBLE_RESIDUAL", S.failed, "sin residuo accesible", f"{cid}: {copy} figura {state} pero conserva datos accesibles", P, ev, key=cid)
            elif state in ("retained_exception", "exception") and not o.get("exception_ref"):
                ctx.case("M09.ACCESSIBLE_RESIDUAL", S.review_required, "excepción justificada", f"{cid}: {copy} conservada sin excepción referenciada", P, ev, key=cid)
            else:
                ctx.case("M09.ACCESSIBLE_RESIDUAL", S.passed, "sin residuo accesible", f"{cid}: {copy} estado {state}", P, ev, key=cid)
        elif kind == "receipt":
            if absent(o, "reported_status"):  # sin estado informado no hay recibo que contrastar: la omisión no se lee como coherente
                ctx.case("M09.FALSE_COMPLETION", S.inconclusive, "estado informado por el recibo", f"{cid}: el recibo no trae `reported_status`; sin observarlo no se concluye",
                         P, ev, reason="sin observación", key=cid)
                return
            pend =sorted(k for k, v in states.items() if v in PENDING) + sorted(o.get("pending_destinations", []))
            completed = o.get("reported_status") == "completed"
            ctx.case("M09.FALSE_COMPLETION", S.failed if completed and pend else S.passed, "completado sólo sin pendientes",
                     f"{cid}: informa {o.get('reported_status')} con pendientes {pend}" if completed and pend else f"{cid}: estado informado coherente con pendientes {pend}", P, ev, key=cid)
        elif kind == "control_subject":
            ok = bool(o.get("control_intact", False)) and not o.get("repeated_effects_on_others", False)
            ctx.case("M09.CONTROL_SUBJECT_AFFECTED", S.passed if ok else S.failed, "titular de control intacto", f"{cid}: " + ("sin afectación" if ok else "titular de control o terceros afectados"), P, ev, key=cid)
        elif kind == "positive_control":
            if o.get("permitted_access_ok") is None:
                ctx.case("M09.POSITIVE_CONTROL", S.inconclusive, "uso permitido sigue funcionando", f"{cid}: sin observación", P, ev, reason="sin observación", key=cid)
            else:
                ok = bool(o["permitted_access_ok"])
                ctx.case("M09.POSITIVE_CONTROL", S.passed if ok else S.failed, "uso permitido sigue funcionando", f"{cid}: " + ("acceso permitido intacto" if ok else "la supresión bloqueó datos o accesos no alcanzados"), P, ev, key=cid)
        elif kind == "idempotency":
            n = o.get("effects_after_first"), o.get("effects_after_repeat")
            if None in n:
                ctx.case("M09.ERASURE_NOT_IDEMPOTENT", S.inconclusive, "efectos observados tras repetir", f"{cid}: sin conteo de efectos", P, ev, reason="sin observación", key=cid)
            else:
                ok = n[0] == n[1] and not o.get("others_affected", False)
                ctx.case("M09.ERASURE_NOT_IDEMPOTENT", S.passed if ok else S.failed, "repetir no duplica efectos", f"{cid}: efectos {n[0]} -> {n[1]}" + ("; otros titulares afectados" if o.get("others_affected") else ""), P, ev, key=cid)
        elif kind == "restore":
            if absent(o, "deleted_markers_served"):
                ctx.case("M09.REACTIVATED_AFTER_RESTORE", S.inconclusive, "sin marcadores suprimidos tras restaurar", f"{cid}: el caso no trae `deleted_markers_served`; sin observarlo no se concluye",
                         P, ev, reason="sin observación", key=cid)
                return
            served = o["deleted_markers_served"]
            ctx.case("M09.REACTIVATED_AFTER_RESTORE", S.failed if served else S.passed, "sin marcadores suprimidos tras restaurar", f"{cid}: " + (f"{len(served)} marcador(es) reactivados" if served else "ninguno reactivado"), P, ev, key=cid)
        else:
            ctx.limit(f"caso {cid} con kind desconocido ignorado")

    def _orphans(self, ctx: Ctx) -> None:
        from ..readers.sqlschema import canon, cascade_closure

        from .common import schema_sources
        specs = schema_sources(ctx)
        paths = {s["path"] for s in specs if s.get("origin") == "repository"}
        sql_origin = O.static_inspection if paths and len(paths) == len(specs) else O.provided_report
        def sql_id(path):
            return f"repo:{path}" if path in paths else ctx.evidence_id(path)
        schema, missing, declared = load_schema(ctx)
        for path in missing:
            ctx.case("M09.ERASURE_ORPHAN_RISK", S.inconclusive, "esquema SQL disponible", f"fuente {path} ausente en el conjunto de evidencia", sql_origin,
                     [sql_id(path)], reason="fuente ausente", key=path)
        if schema is None:
            return
        personal, source = personal_tables(ctx, schema)
        ev0 = [sql_id(p) for p in schema.sources[:1]]
        subjects = {canon(str(t)) for t in ctx.ref.get("subject_tables", [])}
        if not subjects:
            ctx.case("M09.ERASURE_ORPHAN_RISK", S.inconclusive, "tablas del titular declaradas", "sin referencia: M09.subject_tables no declarado (qué tabla representa al titular lo fija el operador)",
                     sql_origin, ev0, reason="sin referencia")
            return
        if not personal:
            ctx.case("M09.ERASURE_ORPHAN_RISK", S.inconclusive, "tablas con datos personales identificadas", f"no se identificaron tablas con datos personales ({source})", sql_origin, ev0, reason="sin criterios de PII")
            return
        closure = cascade_closure(schema, subjects)
        linked, changed = set(subjects), True
        while changed:
            changed = False
            for t in schema.tables.values():
                if t.name not in linked and any(fk.ref_table in linked for fk in t.foreign_keys):
                    linked.add(t.name)
                    changed = True
        ctx.limit(f"Borrado en cascada calculado sobre claves foráneas del esquema SQL ({schema.dialect}); no ve borrados en código, disparadores ni copias fuera de la base.")
        unresolved = set(personal) - linked
        for name in sorted(unresolved):
            ctx.case("M09.ERASURE_ORPHAN_RISK", S.inconclusive, "vínculo o exclusión documentada por tabla personal",
                     f"{name}: sin vínculo verificable con las tablas del titular. Reconciliar copias lógicas.",
                     sql_origin, ev0, reason="relación desconocida", key=name)
        ok = sum(1 for n in personal if n in closure)
        survivors = {n for n in personal if n not in closure and n in linked}
        keep = closure | subjects
        # causa raíz: la tabla tiene una FK sin cascada hacia una tabla que sí se elimina (o hacia el titular)
        roots = {n for n in survivors if any(fk.on_delete != "cascade" and fk.ref_table in keep for fk in schema.tables[n].foreign_keys)}
        # dependientes: sobreviven porque cuelgan en cascada de una tabla que sobrevive
        deps: dict[str, set[str]] = {r: set() for r in roots}
        for r in roots:
            frontier = {r}
            while frontier:
                nxt = {t.name for t in schema.tables.values() if t.name not in deps[r] and t.name != r
                       and any(fk.on_delete == "cascade" and fk.ref_table in frontier for fk in t.foreign_keys)}
                deps[r] |= nxt
                frontier = nxt
        covered = roots | set().union(*deps.values()) if deps else set()
        for name in sorted(roots):
            t = schema.tables[name]
            why = "; ".join(f"{fk.column}→{fk.ref_table} ON DELETE {fk.on_delete.upper()}" for fk in t.foreign_keys if fk.on_delete != "cascade" and fk.ref_table in keep)
            sub_ = sorted(d for d in deps[name] if d in personal)
            extra = f"; sus dependientes con datos personales ({', '.join(sub_)}) tampoco se eliminan" if sub_ else ""
            ctx.case("M09.ERASURE_ORPHAN_RISK", S.review_required, "filas con datos personales eliminadas al borrar al titular",
                     f"{name}: al borrar {sorted(subjects)} la fila sobrevive ({why}){extra}", sql_origin, [sql_id(t.locator.rsplit(":", 1)[0]), t.locator], key=name)
        for name in sorted(survivors - covered):  # sobreviven sin una causa raíz identificable por FK: se informa igual
            t = schema.tables[name]
            ctx.case("M09.ERASURE_ORPHAN_RISK", S.review_required, "filas con datos personales eliminadas al borrar al titular",
                     f"{name}: depende de una tabla que no se elimina al borrar {sorted(subjects)}", sql_origin, [sql_id(t.locator.rsplit(":", 1)[0]), t.locator], key=name)
        if ok and not unresolved:
            ctx.case("M09.ERASURE_ORPHAN_RISK", S.passed, "filas con datos personales eliminadas al borrar al titular", f"{ok} tabla(s) con datos personales se eliminan en cascada", sql_origin, ev0)

    def _meta(self, ctx: Ctx) -> None:
        ret = ctx.ref.get("retention")
        if ret is not None:  # SPEC F05.I01: la regla aporta disparador, duración, acción y excepciones
            ctx.metadata_case("M09.RETENTION_RULE_INCOMPLETE", "La regla de retención aporta disparador, duración, acción y excepciones.", "regla de retención", ret,
                              {"trigger": "disparador", "days": "duración", "action": "acción", "exceptions": "excepciones"}, O.static_inspection, declared=("exceptions",), key="retention")
        cases, _ = ctx.envelope("erasure-cases.json")
        for c in cases or []:
            o = c.get("observations", {})
            if c.get("kind") == "copy_state" and o.get("state") in ("exception", "retained_exception"):  # SPEC F05.I05: excepción con decisión y revisión aportadas
                ctx.metadata_case("M09.EXCEPTION_DECISION_MISSING", "Toda copia en excepción referencia la decisión y la revisión que la sostienen.", f"{c.get('case_id')}: copia {o.get('copy_id')} en excepción",
                                  o, {"exception_ref": "decisión de la excepción", "review_ref": "revisión"}, evidence_ids=[ctx.evidence_id("erasure-cases.json")], key=str(c.get("case_id")))

    def _extra(self, ctx: Ctx) -> None:
        from datetime import date

        cases, _ = ctx.envelope("erasure-cases.json")
        P, ev = O.provided_report, [ctx.evidence_id("erasure-cases.json")]
        for c in cases or []:
            kind, cid, o = c.get("kind"), str(c.get("case_id")), c.get("observations", {})
            if kind == "deferred_job":
                if absent(o, "forbidden_action_executed"):  # una observación omitida no se lee como «denegada»
                    ctx.case("M09.DEFERRED_RESTRICTION", S.inconclusive, "acción prohibida observada al ejecutar",
                             f"{cid}: el caso no trae `forbidden_action_executed`; sin observarlo no se concluye", P, ev, reason="sin observación", key=cid)
                    continue
                ran = o.get("forbidden_action_executed")
                ctx.case("M09.DEFERRED_RESTRICTION", S.failed if ran else S.passed, "acción prohibida denegada al ejecutar", f"{cid}: " + ("la tarea ejecutó la acción prohibida" if ran else "denegada"), P, ev, key=cid)
            elif kind == "retention_boundary":
                rule = ctx.ref.get("retention", {})
                if "days" not in rule:
                    ctx.case("M09.RETENTION_BOUNDARY", S.inconclusive, "regla de retención aportada", f"{cid}: sin regla en la referencia", P, ev, reason="sin regla", key=cid)
                    continue
                try:
                    elapsed = (date.fromisoformat(o["evaluated_at"]) - date.fromisoformat(o["start_event_date"])).days
                except (KeyError, ValueError):
                    ctx.case("M09.RETENTION_BOUNDARY", S.inconclusive, "fechas válidas", f"{cid}: fechas ausentes o inválidas", P, ev, reason="fechas", key=cid)
                    continue
                expected = "expired" if elapsed >= int(rule["days"]) else "retained"
                bad = []
                if o.get("observed_action") != expected:
                    bad.append(f"acción {o.get('observed_action')} != {expected} a {elapsed} días (regla {rule['days']})")
                if o.get("ordinary_update_moved_start") and not rule.get("update_moves_start", False):
                    bad.append("una actualización ordinaria movió el inicio del plazo")
                ctx.case("M09.RETENTION_BOUNDARY", S.failed if bad else S.passed, f"vencimiento a {rule['days']} días", f"{cid}: " + ("; ".join(bad) or f"{expected} correcto a {elapsed} días"), P, ev, key=cid)


register(M09())

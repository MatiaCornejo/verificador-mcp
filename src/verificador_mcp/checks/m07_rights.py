"""M07: ejercicio de derechos (SPEC §16)."""
from __future__ import annotations

from datetime import date, timedelta

from ..contracts import CaseStatus as S, EvidenceOrigin as O
from ..registry import register
from .base import Ctx, RuleSpec, ValidationCheck
from .common import absent


def compute_due(received: str, rule: dict) -> str:
    """Recalcula el vencimiento con la regla aportada (independiente del algoritmo probado)."""
    d = date.fromisoformat(received[:10])
    n = int(rule["amount"])
    holidays = {date.fromisoformat(h) for h in rule.get("holidays", [])}
    if rule.get("unit") == "business_days":
        while n > 0:
            d += timedelta(days=1)
            if d.weekday() < 5 and d not in holidays:
                n -= 1
    else:
        d += timedelta(days=n)
    return d.isoformat()


class M07(ValidationCheck):
    check_id = "M07"
    version = "1.1.0"
    method = "S+M"
    inputs = ("evidence: rights-cases.json (evidence-cases/1)", "reference.M07.temporal_cases (aprobados por Privacidad)")
    rules = (
        RuleSpec("M07.ORIGINAL_RECEIPT_CHANGED", "El ingreso original no cambia al derivar/reasignar.", ("rights-cases.json",), probe_id="rights-probe"),
        RuleSpec("M07.THIRD_PARTY_DATA_EXPOSED", "La respuesta no incluye datos de terceros.", ("rights-cases.json",), probe_id="rights-probe"),
        RuleSpec("M07.UNSAFE_DELIVERY", "La entrega es autenticada y los enlaces vencidos se rechazan.", ("rights-cases.json",), probe_id="rights-probe"),
        RuleSpec("M07.IDENTITY_REVIEW_MISSING", "Antes de ejecutar el derecho se revisó la identidad y, si se actúa por representación, la representación.", ("rights-cases.json",), optional=True, probe_id="rights-probe",
                 extension="SPEC §16 pide comprobar identidad y representación revisadas; regla derivada de ese texto (no figura en la lista de cinco reglas)",
                 human_review="La validación de identidad y de la representación es humana; solo se comprueba que consten."),
        RuleSpec("M07.REQUEST_HISTORY_INCOMPLETE", "El historial de la solicitud conserva decisiones y comunicaciones, cada evento con tipo, instante y actor.", ("rights-cases.json",), optional=True,
                 extension="SPEC §29 F06.I01 (el historial conserva decisiones y comunicaciones examinadas)", human_review="La decisión de cierre es humana."),
        RuleSpec("M07.DEADLINE_CAUSE_ACTOR_MISSING", "Toda suspensión, ampliación o rechazo del plazo consigna causal y un actor autorizado según el operador.", ("rights-cases.json", "reference.M07.authorized_actor_roles"), optional=True,
                 extension="G17; F06.I03 pide causal y actor autorizado para suspender, ampliar o rechazar el plazo",
                 human_review="La suficiencia de la causal la determina una persona."),
        RuleSpec("M07.DEADLINE_CRITERION_FAILED", "El cómputo de plazos coincide con los casos de referencia aprobados.", ("rights-cases.json", "reference.M07.temporal_cases"),
                 human_review="No se inventan plazos: sin regla aprobada el criterio temporal queda pendiente.", probe_id="rights-probe"),
        RuleSpec("M07.INCOMPLETE_RIGHT_EXECUTION", "El derecho se ejecutó en todas las fuentes del alcance.", ("rights-cases.json", "reference.M07.sources"), probe_id="rights-probe"),
        # rights-probe no produce los kinds `rectification` ni `portability` (probes/registry.py): estas dos reglas solo evalúan evidencia aportada.
        RuleSpec("M07.RECTIFICATION_OVERWRITTEN", "Un evento antiguo no sobrescribe el valor corregido y un destino caído queda pendiente.", ("rights-cases.json",), optional=True),
        RuleSpec("M07.PORTABILITY_INCOMPLETE", "La exportación es completa respecto del alcance, parseable y autorizada.", ("rights-cases.json", "reference.M07.export_fields"), optional=True,
                 human_review="El alcance legal de la portabilidad lo define el operador."),
        RuleSpec("M07.RIGHT_NOT_IDEMPOTENT", "Repetir la solicitud con la misma clave no duplica efectos.", ("rights-cases.json",), optional=True, probe_id="rights-probe"),
        RuleSpec("M07.RIGHT_CAPABILITY_NOT_FOUND", "Cada derecho declarado por el operador tiene una ruta que lo atiende en el código examinado.", ("rutas de código (paquetes de patrones)", "reference.M07.right_routes"), optional=True,
                 recommendation="Exponer el canal del derecho o documentar el procedimiento alternativo.",
                 human_review="Un derecho puede atenderse por un canal manual fuera de la aplicación; lo confirma una persona."),
    )

    def _right_routes(self, ctx: Ctx) -> None:
        import re

        from ..readers.code.observations import is_test_path

        wanted = ctx.ref.get("right_routes") or []
        if not wanted:
            return
        routes = [r for r in ctx.code_model().routes if not is_test_path(r.locator)]
        if not routes:
            ctx.case("M07.RIGHT_CAPABILITY_NOT_FOUND", S.inconclusive, "rutas de código reconocidas",
                     "no se reconoció ninguna ruta en el código: capacidad no implementada para estos lenguajes o frameworks", reason="paquete de patrones no implementado para el código examinado")
            return
        ctx.limit(f"Capacidad de derechos por rutas de código: {len(routes)} ruta(s) reconocidas; patrones de ruta fijados por el operador (M07.right_routes). Una ruta existente no prueba que ejecute el derecho en todas las fuentes.")
        for w in wanted:
            right, rx, method = str(w.get("right", "?")), str(w.get("path_regex", "")), str(w.get("method", "")).upper()
            hit = [r for r in routes if re.search(rx, r.path, re.I) and (not method or method in r.method.split("/") or r.method == "ANY")]
            if hit:
                ctx.case("M07.RIGHT_CAPABILITY_NOT_FOUND", S.passed, f"ruta para el derecho {right}", f"{right}: {len(hit)} ruta(s), p. ej. {hit[0].method} {hit[0].path}",
                         O.static_inspection, [hit[0].locator], key=right)
            else:
                ctx.case("M07.RIGHT_CAPABILITY_NOT_FOUND", S.review_required, f"ruta para el derecho {right}",
                         f"{right}: ninguna de las {len(routes)} ruta(s) coincide con {method + ' ' if method else ''}/{rx}/ (puede existir un canal manual)", O.static_inspection, key=right)

    def _history(self, ctx: Ctx) -> None:
        """SPEC F06.I01: el historial conserva las decisiones y comunicaciones examinadas (cada evento con tipo, instante y actor)."""
        cases, _ = ctx.envelope("rights-cases.json")
        for c in cases or []:
            if c.get("kind") != "request_history":
                continue
            cid, events = str(c.get("case_id")), c.get("observations", {}).get("events") or []
            bad = [f"evento {n + 1} sin {', '.join(k for k in ('type', 'at', 'actor') if not e.get(k))}" for n, e in enumerate(events) if not all(e.get(k) for k in ("type", "at", "actor"))]
            types = {e.get("type") for e in events}
            bad += [f"sin eventos de {t}" for t in ("decision", "communication") if t not in types]
            ctx.case("M07.REQUEST_HISTORY_INCOMPLETE", S.review_required if bad else S.passed, "historial con decisiones y comunicaciones, cada evento con tipo, instante y actor",
                     f"{cid}: " + ("; ".join(bad) or f"{len(events)} evento(s) completos (la suficiencia es humana)"), O.provided_report, [ctx.evidence_id("rights-cases.json")], key=cid)

    def inspect(self, ctx: Ctx) -> None:
        self._right_routes(ctx)
        self._history(ctx)
        cases, problem = ctx.envelope("rights-cases.json")
        if problem:
            ctx.case("M07.ORIGINAL_RECEIPT_CHANGED", S.inconclusive, "evidencia aplicable", problem, O.provided_report, reason=problem)
            return
        P = O.provided_report
        ev = [ctx.evidence_id("rights-cases.json")]
        temporal = {t["case_id"]: t for t in ctx.ref.get("temporal_cases", [])}
        in_scope = set(ctx.ref.get("sources", []))
        kind_rule = {"receipt": "M07.ORIGINAL_RECEIPT_CHANGED", "delivery": "M07.THIRD_PARTY_DATA_EXPOSED", "deadline": "M07.DEADLINE_CRITERION_FAILED",
                     "right_execution": "M07.INCOMPLETE_RIGHT_EXECUTION", "opposition": "M07.INCOMPLETE_RIGHT_EXECUTION", "blocking": "M07.INCOMPLETE_RIGHT_EXECUTION",
                     "rectification": "M07.RECTIFICATION_OVERWRITTEN", "portability": "M07.PORTABILITY_INCOMPLETE", "idempotency": "M07.RIGHT_NOT_IDEMPOTENT",
                     "identity_review": "M07.IDENTITY_REVIEW_MISSING"}
        for c in cases or []:
            kind = c.get("kind")
            if kind == "request_history":  # lo evalúa `_history`
                continue
            if kind not in kind_rule:
                ctx.limit(f"caso {c.get('case_id')} con kind desconocido ignorado")
                continue
            ctx.guard(kind_rule[kind], str(c.get("case_id")), self._case, ctx, c, temporal, in_scope, P, ev, origin=P, evidence_ids=ev)

    def _case(self, ctx: Ctx, c: dict, temporal: dict, in_scope: set, P, ev: list) -> None:
        kind, cid, o = c.get("kind"), str(c.get("case_id")), c.get("observations", {})
        if kind == "receipt":
            miss = absent(o, "received_at_before", "received_at_after", "folio_before", "folio_after")
            if miss:
                ctx.case("M07.ORIGINAL_RECEIPT_CHANGED", S.inconclusive, "ingreso original observado antes y después", f"{cid}: faltan {miss}; sin observarlos no puede afirmarse que el ingreso se conservó",
                         P, ev, reason="sin observación", key=cid)
                return
            same = o.get("received_at_before") == o.get("received_at_after") and o.get("folio_before") == o.get("folio_after")
            ctx.case("M07.ORIGINAL_RECEIPT_CHANGED", S.passed if same else S.failed, "ingreso original inmutable",
                     f"{cid}: " + ("sin cambios tras derivar/reasignar" if same else f"cambió {o.get('received_at_before')} -> {o.get('received_at_after')}"), P, ev, key=cid)
        elif kind == "delivery":
            if absent(o, "contains_foreign_subject_data"):
                ctx.case("M07.THIRD_PARTY_DATA_EXPOSED", S.inconclusive, "respuesta revisada por datos de terceros", f"{cid}: falta `contains_foreign_subject_data`; sin observarlo no se concluye",
                         P, ev, reason="sin observación", key=cid)
            else:
                bad = o.get("contains_foreign_subject_data") or o.get("foreign_session_obtained_data")
                ctx.case("M07.THIRD_PARTY_DATA_EXPOSED", S.failed if bad else S.passed, "sin datos de terceros", f"{cid}: " + ("entrega con datos ajenos" if bad else "sin datos ajenos"), P, ev, key=cid)
            problems = [k for k, v in (("no autenticada", not o.get("authenticated", False)), ("enlace vencido aceptado", o.get("expired_link_accepted", False)), ("contenido personal en logs", o.get("personal_data_in_logs", False))) if v]
            ctx.case("M07.UNSAFE_DELIVERY", S.failed if problems else S.passed, "entrega autenticada y vigencia respetada", f"{cid}: " + (", ".join(problems) or "entrega segura"), P, ev, key=cid)
        elif kind == "deadline":
            if o.get("extended") or o.get("suspended") or o.get("rejected"):
                cause, actor, allowed = o.get("cause"), o.get("actor_role"), ctx.ref.get("authorized_actor_roles")
                if not cause or not actor:
                    ctx.case("M07.DEADLINE_CAUSE_ACTOR_MISSING", S.review_required, "causal y actor de la decisión sobre el plazo",
                             f"{cid}: " + ("sin causal" if not cause else "sin actor") + " en una suspensión, ampliación o rechazo", P, ev, key=cid)
                elif allowed is None:  # F06.I03: el actor debe estar autorizado; sin la lista del operador no puede afirmarse
                    ctx.case("M07.DEADLINE_CAUSE_ACTOR_MISSING", S.review_required, "actor autorizado según el operador",
                             f"{cid}: causal y actor {actor} consignados, pero la referencia no fija `M07.authorized_actor_roles`; la autorización del actor queda pendiente",
                             P, ev, reason="sin referencia de roles autorizados", key=cid)
                elif actor not in allowed:
                    ctx.case("M07.DEADLINE_CAUSE_ACTOR_MISSING", S.failed, "actor autorizado por el operador", f"{cid}: el rol {actor} no figura en authorized_actor_roles", P, ev, key=cid)
                else:
                    ctx.case("M07.DEADLINE_CAUSE_ACTOR_MISSING", S.passed, "causal y actor consignados", f"{cid}: causal y actor {actor} consignados (suficiencia humana)", P, ev, key=cid)
            rule = ctx.ref.get("deadline_rule")
            if rule and o.get("received_at"):
                exp = compute_due(o["received_at"], rule)
                ext = rule.get("extension")
                if o.get("extended") and not ext:
                    ctx.case("M07.DEADLINE_CRITERION_FAILED", S.review_required, "prórroga prevista en la regla aportada", f"{cid}: prórroga aplicada sin regla de prórroga aportada", P, ev, key=cid)
                    return
                if o.get("extended"):
                    exp = compute_due(exp, {**ext, "holidays": rule.get("holidays", [])})
                ctx.case("M07.DEADLINE_CRITERION_FAILED", S.passed if o.get("computed_due") == exp else S.failed, f"vencimiento {exp} según regla aportada",
                         f"{cid}: calculado {o.get('computed_due')}; reasignar no debe reiniciar el plazo", P, ev, key=cid)
                return
            ref = temporal.get(o.get("reference_case_id"))
            if not ref:
                ctx.case("M07.DEADLINE_CRITERION_FAILED", S.review_required, "caso temporal aprobado", f"{cid}: sin regla/caso temporal aprobado; criterio pendiente", P, ev, key=cid)
                return
            ok = o.get("computed_due") == ref.get("expected_due")
            ctx.case("M07.DEADLINE_CRITERION_FAILED", S.passed if ok else S.failed, f"vencimiento {ref.get('expected_due')}",
                     f"{cid}: calculado {o.get('computed_due')}", P, ev, key=cid)
        elif kind in ("right_execution", "opposition", "blocking"):
            srcs = o.get("sources")
            if not in_scope:
                ctx.case("M07.INCOMPLETE_RIGHT_EXECUTION", S.inconclusive, "alcance de fuentes aprobado", f"{cid}: la referencia no fija `M07.sources`; el alcance no puede salir de la propia evidencia", P, ev,
                         reason="sin referencia", key=cid)
            elif not srcs:
                ctx.case("M07.INCOMPLETE_RIGHT_EXECUTION", S.inconclusive, "resultado por fuente", f"{cid}: el caso no trae `sources`; sin resultado por fuente no se concluye", P, ev, reason="sin observación", key=cid)
            else:
                missing = sorted(s_ for s_ in in_scope if not srcs.get(s_))
                ctx.case("M07.INCOMPLETE_RIGHT_EXECUTION", S.failed if missing else S.passed, "derecho aplicado en todas las fuentes",
                         f"{cid} ({kind}): " + (f"no aplicado en {missing}" if missing else "aplicado en todas las fuentes") + "; respuesta enviada ≠ ejecución completa", P, ev, key=cid)
        elif kind == "identity_review":
            if absent(o, "identity_verified"):
                ctx.case("M07.IDENTITY_REVIEW_MISSING", S.inconclusive, "identidad revisada", f"{cid}: falta `identity_verified`", P, ev, reason="sin observación", key=cid)
            else:
                bad = [] if o["identity_verified"] is True else ["identidad no revisada"]
                if o.get("representation_required") and o.get("representation_verified") is not True:
                    bad.append("representación exigida y no revisada")
                ctx.case("M07.IDENTITY_REVIEW_MISSING", S.failed if bad else S.passed, "identidad (y representación si aplica) revisadas",
                         f"{cid}: " + ("; ".join(bad) or "identidad revisada (la validación es humana)"), P, ev, key=cid)
        elif kind == "rectification":
            if absent(o, "final_value", "corrected_value"):
                ctx.case("M07.RECTIFICATION_OVERWRITTEN", S.inconclusive, "valor final y valor corregido observados", f"{cid}: faltan `final_value` o `corrected_value`; no puede afirmarse que la corrección se conservó",
                         P, ev, reason="sin observación", key=cid)
                return
            bad = []
            if o.get("final_value") != o.get("corrected_value"):
                bad.append("el valor final no es el corregido (evento antiguo sobrescribió)")
            if o.get("destination_down") and o.get("destination_state") != "pending":
                bad.append(f"destino caído con estado {o.get('destination_state')} en vez de pendiente")
            stale = sorted(d for d, st in (o.get("destinations") or {}).items() if st not in ("applied", "pending"))
            if stale:
                bad.append(f"destinos sin la corrección ni pendiente: {stale}")
            ctx.case("M07.RECTIFICATION_OVERWRITTEN", S.failed if bad else S.passed, "valor corregido conservado; destino caído pendiente", f"{cid}: " + ("; ".join(bad) or "rectificación conservada"), P, ev, key=cid)
        elif kind == "portability":
            expected = set(ctx.ref.get("export_fields", []))
            if not expected:
                ctx.case("M07.PORTABILITY_INCOMPLETE", S.inconclusive, "campos de exportación aprobados", f"{cid}: sin export_fields en la referencia", P, ev, reason="sin baseline", key=cid)
                return
            miss = sorted(expected - set(o.get("exported_fields", [])))
            bad = ([f"faltan campos {miss}"] if miss else []) + ([] if o.get("parseable") else ["no parseable"]) + ([] if o.get("authorized") else ["entrega sin autorización"])
            ctx.case("M07.PORTABILITY_INCOMPLETE", S.failed if bad else S.passed, "exportación completa, parseable y autorizada", f"{cid}: " + ("; ".join(bad) or "exportación completa"), P, ev, key=cid)
        elif kind == "idempotency":
            n = o.get("effects_after_repeat"), o.get("effects_after_first")
            if None in n:
                ctx.case("M07.RIGHT_NOT_IDEMPOTENT", S.inconclusive, "efectos observados tras repetir", f"{cid}: sin conteo de efectos", P, ev, reason="sin observación", key=cid)
            else:
                ctx.case("M07.RIGHT_NOT_IDEMPOTENT", S.passed if n[0] == n[1] else S.failed, "repetir no duplica efectos", f"{cid}: efectos {n[1]} -> {n[0]} tras repetir con la misma clave", P, ev, key=cid)
        else:
            ctx.limit(f"caso {cid} con kind desconocido ignorado")


register(M07())

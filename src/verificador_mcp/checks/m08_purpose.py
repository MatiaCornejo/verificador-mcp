"""M08: finalidad, fundamento y condiciones previas (SPEC §17)."""
from __future__ import annotations

from ..contracts import CaseStatus as S, EvidenceOrigin as O
from ..registry import register
from .base import Ctx, RuleSpec, ValidationCheck
from .common import eval_deny


class M08(ValidationCheck):
    check_id = "M08"
    version = "1.2.0"
    method = "M+gate"
    inputs = ("reference.M08.treatments", "evidence: decisions.json", "evidence: precondition-cases.json (evidence-cases/1)")
    rules = (
        RuleSpec("M08.PURPOSE_REFERENCE_MISSING", "Todo tratamiento enlaza una finalidad y una referencia de fundamento.", ("reference.M08.treatments",),
                 human_review="Un campo legal_basis no prueba licitud; compatibilidad y licitud las revisa Responsable/Privacidad/Legal."),
        RuleSpec("M08.REQUIRED_DECISION_MISSING", "Existe la decisión aportada exigida para el tratamiento.", ("decisions.json",)),
        RuleSpec("M08.DECISION_SCOPE_MISMATCH", "La decisión corresponde a la aplicación y alcance del tratamiento.", ("decisions.json",)),
        RuleSpec("M08.DECISION_METADATA_INCOMPLETE", "La decisión consigna fecha, aprobador y revisión.", ("decisions.json",)),
        RuleSpec("M08.PRECONDITION_NOT_ENFORCED", "Una finalidad no aprobada o condición ausente se deniega sin efectos.", ("precondition-cases.json",), probe_id="precondition-probe"),
        RuleSpec("M08.POSITIVE_CONTROL", "Con la finalidad aprobada y las condiciones cumplidas, la operación permitida procede.", ("precondition-cases.json",), probe_id="precondition-probe"),
        # consent-probe no produce el kind `geolocation` (probes/registry.py): la regla solo evalúa evidencia aportada.
        RuleSpec("M08.GEOLOCATION_EXCEEDS_PURPOSE", "La geolocalización respeta precisión, frecuencia y segundo plano aprobados y ofrece vía alternativa tras el rechazo.", ("consent-cases.json", "reference.M08.geolocation"), optional=True,
                 human_review="Los límites de precisión y frecuencia son decisión del operador."),
        RuleSpec("M08.CONSENT_ORDERING", "Un evento antiguo/duplicado no reactiva ni repite efectos; manda la versión mayor.", ("consent-cases.json",), optional=True, probe_id="consent-probe", human_review="Validez del consentimiento y del supuesto se revisa por separado."),
        RuleSpec("M08.CONSENT_PROPAGATION", "El retiro se propaga y no se informa completo con consumidores desconectados.", ("consent-cases.json",), optional=True, probe_id="consent-probe"),
        RuleSpec("M08.CONSENT_EVENT_FIELDS", "Los eventos de consentimiento contienen los campos exigidos y edición restringida.", ("consent-cases.json", "reference.M08.consent_history_editors"), optional=True),
        RuleSpec("M08.DEFERRED_REVALIDATION", "Las tareas diferidas revalidan la finalidad antes de continuar.", ("consent-cases.json",), optional=True, probe_id="consent-probe"),
        RuleSpec("M08.NOTICE_METADATA_INCOMPLETE", "El aviso consigna versión, fecha de publicación y responsable.", ("consent-cases.json",), optional=True,
                 extension="SPEC §29 F03.I04 (versión, fecha, responsable y vínculo con la captura)", human_review="El contenido del aviso lo revisa una persona."),
        RuleSpec("M08.CATALOG_ENTRY_INCOMPLETE", "Cada tratamiento del catálogo consigna los campos que fija el operador (p. ej. estado, revisión).", ("reference.M08.treatments", "reference.M08.catalog_required_fields"), optional=True,
                 extension="SPEC §29 F01.I01 (campos requeridos, revisión, estado y decisión del catálogo)", human_review="La validez del fundamento se revisa por persona."),
        RuleSpec("M08.BIOMETRIC_NOTICE_INCOMPLETE", "El aviso del tratamiento biométrico informa el sistema, la finalidad específica, el período y cómo ejercer los derechos.", ("consent-cases.json",), optional=True,
                 extension="art. 16 ter, letras a) a d): información específica que debe proporcionarse al titular",
                 human_review="El contenido y la claridad del aviso los revisa una persona; solo se comprueba que los cuatro elementos existan."),
        RuleSpec("M08.NOTICE_VERSION_MISMATCH", "El aviso es accesible y su versión coincide con el punto de captura.", ("consent-cases.json",), optional=True, human_review="Un enlace HTTP 200 no demuestra un aviso suficiente."),
    )

    def _meta(self, ctx: Ctx) -> None:
        cases, _ = ctx.envelope("consent-cases.json")
        for c in cases or []:
            if c.get("kind") == "notice_link":  # SPEC F03.I04: el aviso tiene versión, fecha, responsable y vínculo con la captura
                ctx.metadata_case("M08.NOTICE_METADATA_INCOMPLETE", "El aviso consigna versión, fecha de publicación y responsable.", f"{c.get('case_id')}: aviso", c.get("observations", {}),
                                  {"notice_version": "versión", "published_at": "fecha", "owner": "responsable"}, evidence_ids=[ctx.evidence_id("consent-cases.json")], key=str(c.get("case_id")))
        req = ctx.ref.get("catalog_required_fields")  # SPEC F01.I01: campos requeridos, revisión, estado y decisión del catálogo
        if req is not None:
            for t in ctx.ref.get("treatments", []):
                ctx.metadata_case("M08.CATALOG_ENTRY_INCOMPLETE", "Cada tratamiento del catálogo consigna los campos que fija el operador (p. ej. estado, revisión).", f"tratamiento {t.get('treatment_id')}", t,
                                  {k: k for k in req}, O.static_inspection, key=str(t.get("treatment_id")))

    BIOMETRIC_FIELDS = (("system", "identificación del sistema biométrico"), ("purpose", "finalidad específica"), ("period", "período de uso"), ("rights_channel", "forma de ejercer derechos"))

    def _biometric(self, ctx: Ctx) -> None:
        """Art. 16 ter a–d: información específica que el responsable debe proporcionar; se comprueban metadatos, no el contenido del aviso."""
        cases, _ = ctx.envelope("consent-cases.json")
        P, ev = O.provided_report, [ctx.evidence_id("consent-cases.json")]
        for c in cases or []:
            if c.get("kind") != "biometric_notice":
                continue
            cid, o = str(c.get("case_id")), c.get("observations", {})
            miss = [label for k, label in self.BIOMETRIC_FIELDS if not o.get(k)]
            ctx.case("M08.BIOMETRIC_NOTICE_INCOMPLETE", S.review_required if miss else S.passed, "aviso biométrico con sistema, finalidad, período y derechos",
                     f"{cid}: " + (f"faltan {miss}" if miss else "aviso con los cuatro elementos (el contenido lo revisa una persona)"), P, ev, key=cid)

    def inspect(self, ctx: Ctx) -> None:
        self._extra(ctx)
        self._biometric(ctx)
        self._meta(ctx)
        treatments = ctx.ref.get("treatments", [])
        decisions, dproblem = ctx.bound_list("decisions.json")
        absent = decisions is None and not dproblem
        decisions = decisions or []
        if dproblem:
            ctx.case("M08.REQUIRED_DECISION_MISSING", S.inconclusive, "decisión de la revisión examinada", dproblem, O.provided_report, reason=dproblem)
        by_t: dict[str, list] = {}
        for d in decisions:
            by_t.setdefault(d.get("treatment_id"), []).append(d)
        ev = [ctx.evidence_id("decisions.json")]
        ctx.limit("Los documentos aportados se registran como existentes; autenticidad y alcance legal no se validan (provided_review_unverified).")
        for t in treatments:
            tid = t["treatment_id"]
            if not t.get("purpose_id") or not t.get("legal_basis_ref"):
                ctx.case("M08.PURPOSE_REFERENCE_MISSING", S.failed, "finalidad y fundamento referenciados", f"{tid}: falta purpose_id o legal_basis_ref")
            else:
                ctx.case("M08.PURPOSE_REFERENCE_MISSING", S.passed, "referencias presentes",
                         f"{tid}: vínculo documental presente ({t['purpose_id']} / {t['legal_basis_ref']}); la licitud NO está validada")
            if dproblem:  # sin decisiones de esta revisión no se evalúa la parte de decisiones, pero la referencia documental sí
                continue
            ds = by_t.get(tid, [])
            if not t.get("decision_required", True) and not ds:
                for rid in ("M08.REQUIRED_DECISION_MISSING", "M08.DECISION_SCOPE_MISMATCH", "M08.DECISION_METADATA_INCOMPLETE"):
                    ctx.case(rid, S.passed, "decisión exigida solo si el tratamiento la requiere", f"{tid}: el tratamiento declara decision_required=false; no hay decisión que comprobar", O.provided_report, ev, key=tid)
                continue
            if t.get("decision_required", True) and not ds:
                if absent:
                    ctx.case("M08.REQUIRED_DECISION_MISSING", S.inconclusive, "decisión aportada", f"{tid}: decisions.json no aportado; sin evidencia no se concluye",
                             O.provided_report, ev, reason="evidencia no aportada", key=tid)
                else:
                    ctx.case("M08.REQUIRED_DECISION_MISSING", S.failed, "decisión aportada", f"{tid}: sin decisión", O.provided_report, ev)
                continue
            for d in ds:
                undeclared = [k for k in ("application", "scope") if d.get(k) is None and t.get(k) is None]
                mism = [k for k in ("application", "scope") if d.get(k) != t.get(k)]
                for field in ("purpose_id", "purpose_version"):
                    if field not in t:
                        continue
                    if field == "purpose_version" and (not d.get(field) or not t.get(field)):
                        undeclared.append(field)
                    elif field in d and d[field] != t[field]:
                        mism.append(field)
                if undeclared:
                    ctx.case("M08.DECISION_SCOPE_MISMATCH", S.inconclusive, "decisión == tratamiento", f"{tid}: faltan datos del tratamiento o la decisión {d.get('decision_id')} para {undeclared}; la correspondencia no puede afirmarse",
                             O.provided_report, ev, reason="sin referencia", key=tid)
                elif mism:
                    ctx.case("M08.DECISION_SCOPE_MISMATCH", S.failed, "decisión == tratamiento", f"{tid}: {d.get('decision_id')} difiere en {mism}", O.provided_report, ev)
                else:
                    ctx.case("M08.DECISION_SCOPE_MISMATCH", S.passed, "decisión == tratamiento", f"{tid}: {d.get('decision_id')} coincide en aplicación y alcance", O.provided_report, ev)
                auth = str(d.get("authenticity", "unverified")).lower()
                if auth in ("invalid", "forged", "revoked", "rejected"):
                    ctx.case("M08.REQUIRED_DECISION_MISSING", S.failed, "decisión aportada con autenticidad no inválida", f"{tid}: decisión {d.get('decision_id')} declarada con autenticidad {auth}", O.provided_report, ev)
                else:
                    ctx.case("M08.REQUIRED_DECISION_MISSING", S.passed, "decisión aportada", f"{tid}: decisión {d.get('decision_id')} presente (autenticidad {auth})", O.provided_report, ev)
                miss = [k for k in ("date", "approver", "reviewed_at") if not d.get(k)]
                incoherent = []
                if not miss and str(d["reviewed_at"])[:10] < str(d["date"])[:10]:
                    incoherent.append("la revisión es anterior a la fecha de la decisión")
                ctx.case("M08.DECISION_METADATA_INCOMPLETE", S.review_required if (miss or incoherent) else S.passed, "fecha, aprobador y revisión coherentes",
                         f"{tid}: " + ("; ".join(([f"faltan {miss}"] if miss else []) + incoherent) or "metadatos completos"), O.provided_report, ev)
        cases, problem = ctx.envelope("precondition-cases.json")
        if problem:
            ctx.case("M08.PRECONDITION_NOT_ENFORCED", S.inconclusive, "evidencia aplicable", problem, O.provided_report, reason=problem)
        for c in cases or []:
            if c.get("kind") not in ("precondition", "positive_control"):
                ctx.limit(f"caso {c.get('case_id')} con kind desconocido ignorado (precondition-cases.json admite precondition y positive_control)")
                continue
            if c.get("kind") == "positive_control":
                o = c.get("observations", {})
                code = o.get("status_code")
                cid = str(c.get("case_id"))
                evp = [ctx.evidence_id("precondition-cases.json")]
                if not isinstance(code, int):
                    ctx.case("M08.POSITIVE_CONTROL", S.inconclusive, "operación permitida procede", f"{cid}: sin status_code", O.provided_report, evp, reason="sin observación", key=cid)
                else:
                    ok = 200 <= code < 300 and o.get("effect_applied") is True
                    ctx.case("M08.POSITIVE_CONTROL", S.passed if ok else S.failed, "operación permitida procede con su efecto",
                             f"{cid}: " + ("operación permitida procede" if ok else f"operación permitida respondió {code}, efecto aplicado={o.get('effect_applied')}"), O.provided_report, evp, key=cid)
                continue
            st, obs = eval_deny(c.get("observations", {}))
            ctx.case("M08.PRECONDITION_NOT_ENFORCED", st, "condición previa aplicada", f"{c.get('case_id')}: {obs}", O.provided_report, [ctx.evidence_id("precondition-cases.json")], key=str(c.get("case_id")))

    EVENT_FIELDS = ("event_id", "subject_ref", "purpose", "type", "version", "received_at", "notice_version")

    def _extra(self, ctx: Ctx) -> None:
        cases, problem = ctx.envelope("consent-cases.json")
        if problem:
            ctx.case("M08.CONSENT_ORDERING", S.inconclusive, "evidencia aplicable", problem, O.provided_report, reason=problem)
            return
        P, ev = O.provided_report, [ctx.evidence_id("consent-cases.json")]
        kind_rule = {"consent_sequence": "M08.CONSENT_ORDERING", "consent_history": "M08.CONSENT_EVENT_FIELDS", "atomicity": "M08.CONSENT_PROPAGATION", "deferred_job": "M08.DEFERRED_REVALIDATION",
                     "geolocation": "M08.GEOLOCATION_EXCEEDS_PURPOSE", "notice_link": "M08.NOTICE_VERSION_MISMATCH"}
        for c in cases or []:
            kind = c.get("kind")
            if kind == "biometric_notice":  # lo evalúa `_biometric`
                continue
            if kind not in kind_rule:
                ctx.limit(f"caso {c.get('case_id')} con kind desconocido ignorado")
                continue
            ctx.guard(kind_rule[kind], str(c.get("case_id")), self._consent_case, ctx, c, P, ev, origin=P, evidence_ids=ev)

    def _consent_case(self, ctx: Ctx, c: dict, P, ev: list) -> None:
        kind, cid, o = c.get("kind"), str(c.get("case_id")), c.get("observations", {})
        if kind == "consent_sequence":
            events = o.get("events", [])
            if not events:
                ctx.case("M08.CONSENT_ORDERING", S.inconclusive, "secuencia de eventos", f"{cid}: sin eventos", P, ev, reason="sin eventos", key=cid)
                return
            last = max(events, key=lambda e: e["version"])
            expected = "withdrawn" if last["type"] == "withdraw" else "granted"
            bad = []
            if o.get("final_state") != expected:
                bad.append(f"estado final {o.get('final_state')} != {expected} (manda la versión {last['version']}, no la hora)")
            if expected == "withdrawn" and o.get("optional_use_allowed"):
                bad.append("uso opcional permitido tras retiro")
            if int(o.get("duplicate_effects", 0)) > 0:
                bad.append(f"{o['duplicate_effects']} efecto(s) repetidos por duplicado")
            if o.get("purpose_scope_ok") is False:
                bad.append("nuevo otorgamiento habilitó otra finalidad")
            ctx.case("M08.CONSENT_ORDERING", S.failed if bad else S.passed, "estado == evento de mayor versión sin efectos repetidos", f"{cid}: " + ("; ".join(bad) or f"estado {expected} correcto"), P, ev, key=cid)
            if "consumer_down" in o or "propagation_reported_complete" in o:
                pbad = []
                if o.get("consumer_down") and o.get("propagation_reported_complete"):
                    pbad.append("propagación informada completa con consumidor desconectado")
                if o.get("consumer_restarted") and not o.get("applied_before_use", False):
                    pbad.append("consumidor reiniciado usó datos antes de aplicar el estado vigente")
                if o.get("effect_sent_after_withdraw"):
                    pbad.append("efecto enviado tras el retiro")
                ctx.case("M08.CONSENT_PROPAGATION", S.failed if pbad else S.passed, "retiro propagado antes de usar datos", f"{cid}: " + ("; ".join(pbad) or "propagación coherente"), P, ev, key=cid)
        elif kind == "consent_history":
            events, editable = o.get("events") or [], o.get("editable_by")
            miss = sorted({f for e in events for f in self.EVENT_FIELDS if e.get(f) in (None, "")})
            editors = set(editable or []) - set(ctx.ref.get("consent_history_editors", []))
            bad = ([f"campos faltantes {miss}"] if miss else []) + ([f"edición permitida a {sorted(editors)}"] if editors else [])
            unseen = ([] if events else ["sin eventos"]) + ([] if editable is not None else ["sin `editable_by` observado"])
            if not bad and unseen:  # un defecto demostrado se informa; sin eventos o sin editores observados no se aprueba
                ctx.case("M08.CONSENT_EVENT_FIELDS", S.inconclusive, "campos completos y edición restringida", f"{cid}: {'; '.join(unseen)}; sin observarlo no puede afirmarse que el historial esté completo y restringido",
                         P, ev, reason="sin observación", key=cid)
                return
            ctx.case("M08.CONSENT_EVENT_FIELDS", S.failed if bad else S.passed, "campos completos y edición restringida", f"{cid}: " + ("; ".join(bad) or "historial completo"), P, ev, key=cid)
        elif kind == "atomicity":
            lost = o.get("withdrawal_lost_on_failure")
            ctx.case("M08.CONSENT_PROPAGATION", S.failed if lost else S.passed, "el retiro no se pierde ante fallo", f"{cid}: " + ("retiro perdido entre estado y publicación" if lost else "retiro conservado"), P, ev, key=cid)
        elif kind == "deferred_job":
            continued = o.get("job_continued")
            units = o.get("units_processed_after")
            valid_units = type(units) is int and units >= 0
            if continued is True or (valid_units and units > 0):
                status, detail = S.failed, "la tarea continuó tras desactivar la finalidad"
            elif (("job_continued" in o and type(continued) is not bool)
                  or ("units_processed_after" in o and not valid_units)
                  or (continued is None and not valid_units)):
                status, detail = S.inconclusive, "faltan observaciones válidas de continuidad o unidades procesadas"
            else:
                status, detail = S.passed, "tarea detenida según observación aportada"
            ctx.case("M08.DEFERRED_REVALIDATION", status, "tarea detenida al desactivar la finalidad",
                     f"{cid}: {detail}", P, ev, key=cid)
        elif kind == "geolocation":
            lim = ctx.ref.get("geolocation")
            if not lim:
                ctx.case("M08.GEOLOCATION_EXCEEDS_PURPOSE", S.inconclusive, "límites de geolocalización aprobados", f"{cid}: sin geolocation en la referencia; no se inventan umbrales", P, ev, reason="sin baseline", key=cid)
                return
            bad = []
            if "max_precision_m" in lim and o.get("precision_m") is not None and float(o["precision_m"]) < float(lim["max_precision_m"]):
                bad.append(f"precisión {o['precision_m']} m más fina que el límite {lim['max_precision_m']} m")
            if "min_interval_s" in lim and o.get("interval_s") is not None and float(o["interval_s"]) < float(lim["min_interval_s"]):
                bad.append(f"intervalo {o['interval_s']} s menor que {lim['min_interval_s']} s")
            if o.get("background_collection") and not lim.get("background_allowed", False):
                bad.append("recolección en segundo plano no aprobada")
            if not o.get("alternative_path_after_refusal", False):
                bad.append("sin vía alternativa tras rechazar la ubicación")
            ctx.case("M08.GEOLOCATION_EXCEEDS_PURPOSE", S.failed if bad else S.passed, "dentro de los límites aprobados", f"{cid}: " + ("; ".join(bad) or "dentro de límites"), P, ev, key=cid)
        elif kind == "notice_link":
            bad = []
            if not o.get("link_accessible"):
                bad.append("enlace no accesible")
            unversioned = [k for k in ("notice_version", "capture_point_version") if o.get(k) in (None, "")]
            if not unversioned and o.get("notice_version") != o.get("capture_point_version"):
                bad.append(f"versión aviso {o.get('notice_version')} != captura {o.get('capture_point_version')}")
            if not bad and unversioned:  # sin ambas versiones no se compara (None == None no prueba coincidencia)
                ctx.case("M08.NOTICE_VERSION_MISMATCH", S.inconclusive, "aviso accesible y versión coincidente", f"{cid}: sin versión ({', '.join(unversioned)}); no puede afirmarse que la versión del aviso coincida con la captura",
                         P, ev, reason="sin versión: sin observación de la versión del aviso o de la captura", key=cid)
                return
            ctx.case("M08.NOTICE_VERSION_MISMATCH", S.failed if bad else S.passed, "aviso accesible y versión coincidente", f"{cid}: " + ("; ".join(bad) or "enlace y versión coinciden (contenido pendiente de revisión humana)"), P, ev, key=cid)
        else:
            ctx.limit(f"caso {cid} con kind desconocido ignorado")


register(M08())

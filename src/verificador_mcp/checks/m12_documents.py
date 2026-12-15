"""M12: EIPD y expedientes especiales (SPEC §21). Sólo metadatos y trazabilidad."""
from __future__ import annotations

import hashlib
import os
import re
from datetime import date

from ..contracts import CaseStatus as S, EvidenceOrigin as O
from ..registry import register
from .base import Ctx, RuleSpec, ValidationCheck
from .common import absent

_H = "La persona determina procedencia, suficiencia, causal y umbral jurídico."
EMPTY_VALUES = {"n/a", "na", "-", "--", "tbd", "pendiente", "por definir", "sin dato", "none", "null", "?"}


def _norm(x) -> str:
    """Comparación de alcances tolerante a mayúsculas, espacios, guiones y guiones bajos (`API v2` == `api-v2`)."""
    return re.sub(r"[\s_\-]+", "", str(x).casefold())


def _meaningful(v) -> bool:
    return bool(v) and str(v).strip().casefold() not in EMPTY_VALUES


def _valid_date(v) -> bool:
    try:
        return date.fromisoformat(str(v)[:10]) <= date.today()
    except ValueError:
        return False


class M12(ValidationCheck):
    check_id = "M12"
    version = "1.2.0"
    method = "M"
    inputs = ("reference.M12.assumptions", "evidence: assessments.json")
    rules = (
        RuleSpec("M12.REQUIRED_ASSESSMENT_MISSING", "Existe la evaluación para todo supuesto declarado exigible.", ("assumptions", "assessments.json"), human_review=_H),
        RuleSpec("M12.ASSESSMENT_SCOPE_MISMATCH", "El alcance de la evaluación corresponde al del supuesto.", ("assessments.json",), human_review=_H),
        RuleSpec("M12.ASSESSMENT_METADATA_INCOMPLETE", "La evaluación consigna versión, fecha y aprobador.", ("assessments.json",), human_review=_H),
        RuleSpec("M12.MISSING_MEASURE_EVIDENCE", "Cada medida tiene un ensayo/evidencia aportado y resoluble.", ("assessments.json",), human_review=_H),
        RuleSpec("M12.UNRESOLVED_HUMAN_DECISION", "La aplicabilidad de cada supuesto tiene decisión humana referenciada.", ("assumptions",), human_review=_H),
        RuleSpec("M12.APPLICABILITY_RECORD_INCOMPLETE", "Cada supuesto de aplicabilidad consigna los campos que fija el operador (p. ej. rol, población, categoría de datos, razón, aprobador).",
                 ("assumptions", "reference.M12.applicability_required_fields"), optional=True, extension="G13; la propuesta pide registrar sujeto, rol, finalidad, población, categoría, decisión y aprobador; la duda es pendiente, no «no aplica»", human_review=_H),
        RuleSpec("M12.SENSITIVE_CATEGORY_NOT_ASSESSED", "Un supuesto de una categoría sensible definida por el operador (salud, biometría, menores, geolocalización, perfilamiento…) no se declara no exigible sin revisión reforzada.",
                 ("assumptions", "reference.M12.sensitive_categories"), optional=True,
                 extension="SPEC §21 pide cubrir las condiciones de salud, biometría, menores, geolocalización o perfilamiento; regla derivada de ese texto (las categorías las define el operador)",
                 human_review=_H),
        RuleSpec("M12.DOCUMENT_DIGEST_MISMATCH", "El documento aportado coincide con su digest declarado.", ("assessments.json",), optional=True),
        RuleSpec("M12.INCIDENT_SIGNAL_RECEIVED", "La señal de prueba fue recibida con folio y correlación (no sólo configurada).", ("m12-cases.json",), optional=True, probe_id="incident-probe", human_review="Alcance incierto, comunicaciones y decisiones son humanos."),
        RuleSpec("M12.INCIDENT_RECORD_INCOMPLETE", "El expediente conserva folio, detección, versiones, asignación, fuentes y separa hechos de estimaciones.", ("m12-cases.json",), optional=True, human_review="Suficiencia del expediente."),
        RuleSpec("M12.HUMAN_REVIEW_CHANNEL", "La solicitud de intervención humana llega al proceso y terceros no acceden al expediente.", ("m12-cases.json",), optional=True, human_review="La autoridad real de quien interviene es humana."),
        RuleSpec("M12.MODEL_VERSION_UNTRACEABLE", "Cada decisión automatizada es trazable a versión de modelo y explicación.", ("m12-cases.json",), optional=True),
        RuleSpec("M12.AUTOMATED_DECISION_SAFEGUARDS_MISSING", "Toda decisión automatizada con efectos significativos ofrece explicación, intervención humana, expresar el punto de vista y solicitar revisión.", ("m12-cases.json",), optional=True,
                 extension="art. 8° bis: derecho a obtener una explicación, a la intervención humana, a expresar su punto de vista y a solicitar la revisión",
                 human_review="Si la explicación y la intervención son efectivas lo decide una persona; complementa C23."),
        RuleSpec("M12.SAST_EVIDENCE_INCOMPLETE", "El reporte SAST aportado indica herramienta, versión, alcance y fecha.", ("m12-cases.json",), optional=True,
                 extension="SPEC §29 F10.I04 (reportes de SAST con versión, parámetros, alcance y evidencia válida)", human_review="La suficiencia del conjunto de verificaciones la confirma una persona."),
        RuleSpec("M12.INCIDENT_SIGNAL_DEFINITION_INCOMPLETE", "Toda señal declarada tiene condición, origen y receptor.", ("m12-cases.json",), optional=True,
                 extension="SPEC §29 F07.I01 (señales con condición, origen y receptor)", human_review="Qué señales deben existir lo decide el operador."),
        RuleSpec("M12.CONTAINMENT_EVIDENCE_INCOMPLETE", "Toda contención preserva antecedentes y registra actor e instante.", ("m12-cases.json",), optional=True,
                 extension="SPEC §29 F07.I03 (la contención preserva antecedentes y actor/tiempo)", human_review="Procedencia y suficiencia de la acción requieren revisión."),
        RuleSpec("M12.COMMUNICATION_RECORD_INCOMPLETE", "Toda comunicación del incidente consigna destinatario, canal, instante y decisión.", ("m12-cases.json",), optional=True,
                 extension="SPEC §29 F07.I05 (constancias de comunicación del expediente)", human_review="Destinatarios, causal y oportunidad son humanos."),
        RuleSpec("M12.BUILD_ARTIFACT_MISMATCH", "El reporte de build/escaneo corresponde al artefacto examinado.", ("m12-cases.json", "reference.M12.expected_artifact_digest"), optional=True, probe_id="sbom-syft"),
        RuleSpec("M12.BUILD_TOOL_METADATA_MISSING", "El reporte indica herramienta, versión, alcance y fecha.", ("m12-cases.json",), optional=True, probe_id="sbom-syft"),
        RuleSpec("M12.BUILD_ADVISORY_STALE", "El reporte SCA indica la fecha de su base de avisos y no es antigua.", ("m12-cases.json", "reference.M12.max_advisory_age_days"), optional=True, probe_id="sca-grype"),
        RuleSpec("M12.BUILD_FINDING_REPORTED", "El reporte no contiene hallazgos de severidad bloqueante.", ("m12-cases.json", "reference.M12.blocking_severities"), optional=True, probe_id="sca-grype"),
        RuleSpec("M12.CHANGE_REVIEW_EVIDENCE_MISSING", "Todo cambio crítico tiene evidencia de revisión y de configuración de ramas/cuentas.", ("m12-cases.json",), optional=True, human_review="La calidad de la revisión la confirma una persona."),
        RuleSpec("M12.FINDING_RETEST_UNLINKED", "Cada hallazgo corregido enlaza corrección y retest; una excepción no se presenta como cumplimiento.", ("m12-cases.json",), optional=True, human_review="Validez y prioridad de hallazgos requieren persona."),
        RuleSpec("M12.ROLLBACK_EVIDENCE_INCOMPLETE", "El ensayo de operación/reversión identifica controles, versión y cambios irreversibles explicados.", ("m12-cases.json",), optional=True, human_review="La decisión de revertir es humana."),
        RuleSpec("M12.REPEATABILITY_UNDOCUMENTED", "Las repeticiones identifican entradas, entorno y herramienta y no difieren con los mismos insumos.", ("m12-cases.json",), optional=True),
    )

    def inspect(self, ctx: Ctx) -> None:
        self._extra(ctx)
        assumptions = ctx.ref.get("assumptions", [])
        raw = ctx.evidence_json("assessments.json")
        bind_problem = None
        if isinstance(raw, dict) and ("artifact_revision" in raw or "scope_id" in raw):
            want = ctx.artifact_revision
            if raw.get("scope_id") not in (None, ctx.request.scope_id):
                bind_problem = f"assessments.json: alcance {raw.get('scope_id')!r} distinto de {ctx.request.scope_id!r}"
            elif not want:
                bind_problem = "assessments.json: la referencia no fija artifact_revision; no se puede acreditar la versión"
            elif raw.get("artifact_revision") != want:
                bind_problem = f"assessments.json: artefacto {raw.get('artifact_revision')!r} distinto del examinado {want!r}"
        elif isinstance(raw, dict):
            ctx.limit("assessments.json sin artifact_revision: no se acredita que corresponda a la revisión examinada")
        if bind_problem:
            ctx.case("M12.REQUIRED_ASSESSMENT_MISSING", S.inconclusive, "evaluaciones de la revisión examinada", bind_problem, O.provided_report, reason=bind_problem)
            raw = None
        absent_file = raw is None
        doc = raw or {}
        assessments = doc.get("assessments", [])
        measures = {m["measure_id"]: m for m in doc.get("measures", [])}
        tests = {t["test_case_id"] for t in doc.get("tests", [])}
        evids = {e["evidence_id"] for e in doc.get("evidence", [])}
        ev = [ctx.evidence_id("assessments.json")]
        P = O.provided_report
        ctx.limit("Sólo metadatos y relaciones: la suficiencia de la EIPD y la conclusión jurídica son humanas; un documento presente no acredita cumplimiento.")
        by_a: dict[str, list] = {}
        for a in assessments:
            by_a.setdefault(a.get("assumption_id"), []).append(a)
        fields = ctx.ref.get("applicability_required_fields")
        if fields is not None and not fields and assumptions:
            # Lista vacía = sin criterio del operador (igual que no declararla): no se aprueba trivialmente.
            ctx.limit("M12.APPLICABILITY_RECORD_INCOMPLETE: `applicability_required_fields` está vacío; sin campos exigidos no hay criterio que contrastar.")
        for s in assumptions:
            sid, app = s["assumption_id"], s.get("applicability", "undecided")
            if fields:
                lack = [f for f in fields if s.get(f) in (None, "", [])]
                ctx.case("M12.APPLICABILITY_RECORD_INCOMPLETE", S.review_required if lack else S.passed, "registro de aplicabilidad completo",
                         f"{sid}: " + (f"faltan {lack}" if lack else "campos exigidos presentes"), P, ev, key=sid)
            cats, cat = ctx.ref.get("sensitive_categories"), s.get("category")
            if cat and cats is not None and cat in cats:
                if app == "not_required":
                    ctx.case("M12.SENSITIVE_CATEGORY_NOT_ASSESSED", S.review_required, "categoría sensible con evaluación exigible",
                             f"{sid}: categoría sensible {cat!r} declarada no exigible; requiere revisión reforzada de Privacidad/Legal", P, ev, key=sid)
                elif app == "required":
                    ctx.case("M12.SENSITIVE_CATEGORY_NOT_ASSESSED", S.passed, "categoría sensible con evaluación exigible", f"{sid}: categoría sensible {cat!r} declarada exigible", P, ev, key=sid)
            elif cat and cats is None:
                ctx.limit("M12: hay supuestos con `category` pero la referencia no fija `sensitive_categories`; las categorías sensibles (salud, biometría, menores, geolocalización, perfilamiento) no se contrastan.")
            if app not in ("required", "not_required"):
                ctx.case("M12.UNRESOLVED_HUMAN_DECISION", S.review_required, "decisión de aplicabilidad", f"{sid}: aplicabilidad sin decidir", P, ev)
                continue
            if app == "not_required":
                if s.get("decision_ref"):
                    ctx.case("M12.UNRESOLVED_HUMAN_DECISION", S.passed, "no aplicabilidad documentada", f"{sid}: no exigible según {s['decision_ref']} (autenticidad no verificada)", P, ev)
                else:
                    ctx.case("M12.UNRESOLVED_HUMAN_DECISION", S.review_required, "no aplicabilidad referenciada", f"{sid}: declarado no exigible sin decisión referenciada", P, ev)
                continue
            if s.get("decision_ref"):
                ctx.case("M12.UNRESOLVED_HUMAN_DECISION", S.passed, "aplicabilidad decidida", f"{sid}: declarado exigible según {s['decision_ref']} (autenticidad no verificada)", P, ev)
            else:
                ctx.case("M12.UNRESOLVED_HUMAN_DECISION", S.review_required, "aplicabilidad con decisión referenciada", f"{sid}: declarado exigible sin decisión referenciada", P, ev)
            found = by_a.get(sid, [])
            if not found:
                if absent_file:
                    ctx.case("M12.REQUIRED_ASSESSMENT_MISSING", S.inconclusive, "evaluación previa existente", f"{sid}: assessments.json no aportado; sin evidencia no se concluye",
                             P, ev, reason="evidencia no aportada", key=sid)
                else:
                    ctx.case("M12.REQUIRED_ASSESSMENT_MISSING", S.failed, "evaluación previa existente", f"{sid}: condición no satisfecha, no hay evaluación", P, ev)
                continue
            for a in found:
                ctx.case("M12.REQUIRED_ASSESSMENT_MISSING", S.passed, "evaluación existente", f"{sid}: evaluación {a.get('assessment_id')} presente", P, ev)
                dimensions = [field for field in ("purpose_id", "category", "purpose_version") if field in s]
                different = [field for field in dimensions if _meaningful(a.get(field)) and a[field] != s[field]]
                missing = [field for field in dimensions if not _meaningful(a.get(field))]
                if different:
                    ctx.case("M12.ASSESSMENT_SCOPE_MISMATCH", S.failed, "evaluación del tratamiento vigente",
                             f"{sid}: difieren {different}", P, ev)
                elif missing and _norm(a.get("scope")) == _norm(s.get("scope")):
                    ctx.case("M12.ASSESSMENT_SCOPE_MISMATCH", S.inconclusive, "tratamiento vinculado a la evaluación",
                             f"{sid}: faltan {missing}", P, ev, reason="vínculo incompleto")
                elif a.get("scope") is None and s.get("scope") is None:
                    ctx.case("M12.ASSESSMENT_SCOPE_MISMATCH", S.inconclusive, "alcance declarado", f"{sid}: ni el supuesto ni la evaluación declaran alcance; la correspondencia no puede afirmarse", P, ev, reason="sin referencia")
                elif _norm(a.get("scope")) != _norm(s.get("scope")):
                    ctx.case("M12.ASSESSMENT_SCOPE_MISMATCH", S.failed, f"alcance {s.get('scope')}", f"{sid}: la evaluación cubre {a.get('scope')}", P, ev)
                else:
                    ctx.case("M12.ASSESSMENT_SCOPE_MISMATCH", S.passed, "alcance coincide", f"{sid}: alcance coincide", P, ev)
                miss = [k for k in ("version", "date", "approver") if not _meaningful(a.get(k))]
                if "date" not in miss and not _valid_date(a.get("date")):
                    miss.append("date (fecha inválida o futura)")
                ctx.case("M12.ASSESSMENT_METADATA_INCOMPLETE", S.review_required if miss else S.passed, "versión, fecha, aprobador", f"{sid}: " + (f"faltan {miss}" if miss else "metadatos completos"), P, ev)
                if a.get("document_path") and a.get("document_digest"):
                    data = ctx.read_evidence(a["document_path"])
                    if data is None:
                        ctx.case("M12.DOCUMENT_DIGEST_MISMATCH", S.inconclusive, "documento accesible", f"{sid}: documento {a['document_path']} no accesible", P, ev, reason="documento ausente")
                    else:
                        ok = hashlib.sha256(data).hexdigest() == a["document_digest"].replace("sha256:", "")
                        ctx.case("M12.DOCUMENT_DIGEST_MISMATCH", S.passed if ok else S.failed, "digest coincide", f"{sid}: digest del documento {'coincide' if ok else 'NO coincide'}", P, ev)
                for mid in a.get("measure_ids", []):
                    m = measures.get(mid)
                    if m is None:
                        ctx.case("M12.MISSING_MEASURE_EVIDENCE", S.failed, "medida resoluble", f"{sid}: referencia rota a la medida {mid}", P, ev)
                        continue
                    t, e = m.get("test_case_id"), m.get("evidence_id")
                    if ctx.ref.get("measure_control_required"):
                        ctl = m.get("control_id")
                        if not ctl:
                            ctx.case("M12.MISSING_MEASURE_EVIDENCE", S.review_required, "medida enlazada a un control C01–C27", f"{sid}/{mid}: la medida no referencia ningún control", P, ev)
                            continue
                        if not re.fullmatch(r"C(0[1-9]|1[0-9]|2[0-7])", str(ctl)):
                            ctx.case("M12.MISSING_MEASURE_EVIDENCE", S.failed, "control del catálogo C01–C27", f"{sid}/{mid}: referencia rota al control {ctl!r}", P, ev)
                            continue
                    if not t and not e:
                        ctx.case("M12.MISSING_MEASURE_EVIDENCE", S.review_required, "ensayo o evidencia", f"{sid}/{mid}: medida sin ensayo ni evidencia aportados", P, ev)
                    elif (t and t not in tests) or (e and e not in evids):
                        ctx.case("M12.MISSING_MEASURE_EVIDENCE", S.failed, "referencias resolubles", f"{sid}/{mid}: referencia rota a ensayo/evidencia", P, ev)
                    else:
                        ctx.case("M12.MISSING_MEASURE_EVIDENCE", S.passed, "medida con ensayo/evidencia", f"{sid}/{mid}: ensayo y evidencia resueltos", P, ev)
        if not assumptions:
            ctx.limit("Sin supuestos de aplicabilidad aportados: no hay nada que evaluar en M12.")
        elif not ctx.ref.get("measure_control_required"):
            ctx.limit("M12: la cadena supuesto → medida → control no se evalúa hasta el control (la referencia no fija measure_control_required).")


    REQUIRED_RECORD = ("folio", "detection", "versions", "assignment", "sources")

    def _extra(self, ctx: Ctx) -> None:
        from datetime import date

        cases, problem = ctx.envelope("m12-cases.json")
        if problem:
            ctx.case("M12.INCIDENT_SIGNAL_RECEIVED", S.inconclusive, "evidencia aplicable", problem, O.provided_report, reason=problem)
            return
        P, ev = O.provided_report, [ctx.evidence_id("m12-cases.json")]
        for c in cases or []:
            kind, cid, o = c.get("kind"), str(c.get("case_id")), c.get("observations", {})
            if kind == "incident_signal":
                bad = []
                if not o.get("received_at"):
                    bad.append("alerta configurada sin recepción comprobada")
                if not o.get("folio"):
                    bad.append("sin folio")
                if absent(o, "signal_id", "correlation_id"):
                    ctx.case("M12.INCIDENT_SIGNAL_RECEIVED", S.inconclusive, "señal recibida con folio y correlación", f"{cid}: faltan `signal_id` o `correlation_id`; la correlación no puede comprobarse",
                             P, ev, reason="sin observación", key=cid)
                    continue
                if o.get("correlation_id") != o.get("signal_id"):
                    bad.append("correlación distinta de la señal enviada")
                ctx.case("M12.INCIDENT_SIGNAL_RECEIVED", S.failed if bad else S.passed, "señal recibida con folio y correlación",
                         f"{cid}: " + ("; ".join(bad) or f"recibida, folio {o.get('folio')}, {o.get('internal_time_s', 's/d')}s internos (reportado)"), P, ev, key=cid)
            elif kind == "incident_record":
                miss = [k for k in self.REQUIRED_RECORD if not o.get(k)]
                free_text = not o.get("facts_separated", False)
                st = S.failed if miss else (S.review_required if free_text else S.passed)
                ctx.case("M12.INCIDENT_RECORD_INCOMPLETE", st, "expediente completo con hechos/estimaciones separados",
                         f"{cid}: " + (f"faltan {miss}" if miss else ("texto libre ambiguo: candidato, hechos y estimaciones sin separar" if free_text else "expediente completo")), P, ev, key=cid)
            elif kind == "human_channel":
                bad = []
                if not o.get("request_received_in_process"):
                    bad.append("la solicitud no llegó al proceso existente")
                if not o.get("third_party_access_denied", False):
                    bad.append("un tercero accedió al expediente")
                ctx.case("M12.HUMAN_REVIEW_CHANNEL", S.failed if bad else S.passed, "canal humano operativo y expediente protegido",
                         f"{cid}: " + ("; ".join(bad) or "recepción y protección comprobadas (autoridad de quien interviene: pendiente humana)"), P, ev, key=cid)
            elif kind == "automated_decision":
                want = (("explanation_channel", "explicación"), ("human_intervention", "intervención humana"), ("viewpoint_channel", "expresar su punto de vista"), ("review_request_channel", "solicitud de revisión"))
                miss = [label for k, label in want if not o.get(k)]
                ctx.case("M12.AUTOMATED_DECISION_SAFEGUARDS_MISSING", S.review_required if miss else S.passed, "salvaguardas del art. 8° bis",
                         f"{cid}: " + (f"faltan {miss}" if miss else "las cuatro salvaguardas declaradas (su efectividad es humana)"), P, ev, key=cid)
            elif kind == "model_version":
                bad = not (o.get("decision_has_model_version") and o.get("explanation_ref"))
                ctx.case("M12.MODEL_VERSION_UNTRACEABLE", S.failed if bad else S.passed, "decisión trazable a modelo y explicación",
                         f"{cid}: " + ("decisión sin versión de modelo o sin explicación" if bad else "trazable"), P, ev, key=cid)
            elif kind == "build_report":
                self._build(ctx, cid, o, P, ev)
                if o.get("report_type") == "sast":  # SPEC F10.I04: reporte de análisis estático con herramienta, versión, alcance y fecha
                    ctx.metadata_case("M12.SAST_EVIDENCE_INCOMPLETE", "El reporte SAST aportado indica herramienta, versión, alcance y fecha.", f"{cid}: reporte SAST", o,
                                      {"tool": "herramienta", "tool_version": "versión", "scope": "alcance", "timestamp": "fecha"}, P, ev, key=cid)
            elif kind == "incident_signal_definition":  # SPEC F07.I01: señales con condición, origen y receptor
                ctx.metadata_case("M12.INCIDENT_SIGNAL_DEFINITION_INCOMPLETE", "Toda señal declarada tiene condición, origen y receptor.", f"{cid}: señal", o,
                                  {"condition": "condición", "origin": "origen", "receiver": "receptor"}, P, ev, key=cid)
            elif kind == "containment":  # SPEC F07.I03: la contención preserva antecedentes y registra actor y tiempo
                miss = [lbl for k, lbl in (("actor", "actor"), ("at", "instante")) if not o.get(k)]
                if o.get("evidence_preserved") is not True:
                    miss.append("antecedentes preservados")
                ctx.case("M12.CONTAINMENT_EVIDENCE_INCOMPLETE", S.review_required if miss else S.passed, "contención con antecedentes preservados, actor y tiempo",
                         f"{cid}: " + (f"faltan {miss}" if miss else "contención con antecedentes, actor y tiempo (procedencia y suficiencia son humanas)"), P, ev, key=cid)
            elif kind == "communication_record":  # SPEC F07.I05: constancias de comunicación vinculadas al expediente
                ctx.metadata_case("M12.COMMUNICATION_RECORD_INCOMPLETE", "Toda comunicación del incidente consigna destinatario, canal, instante y decisión.", f"{cid}: comunicación", o,
                                  {"recipient_category": "destinatario", "channel": "canal", "sent_at": "instante", "decision_ref": "decisión"}, P, ev, key=cid)
            elif kind == "change_review":
                bad = []
                if o.get("critical") and not o.get("review_ref"):
                    bad.append("cambio crítico sin evidencia de revisión")
                if o.get("critical") and not o.get("branch_protection_ref"):
                    bad.append("sin evidencia de configuración de ramas/cuentas")
                if o.get("author") and o.get("author") == o.get("reviewer"):
                    bad.append("autor y revisor son la misma cuenta")
                ctx.case("M12.CHANGE_REVIEW_EVIDENCE_MISSING", S.failed if bad else S.passed, "revisión y configuración evidenciadas",
                         f"{cid}: " + ("; ".join(bad) or "evidencia de revisión y ramas presente (calidad pendiente humana)"), P, ev, key=cid)
            elif kind == "finding_retest":
                bad, review = [], []
                for f in o.get("findings", []):
                    fid = f.get("id")
                    if f.get("status") == "fixed" and not (f.get("fix_ref") and f.get("retest_ref")):
                        bad.append(f"{fid}: corregido sin corrección o retest enlazados")
                    if f.get("status") == "exception" and f.get("presented_as_compliant"):
                        bad.append(f"{fid}: excepción presentada como cumplimiento")
                    if f.get("status") == "fixed" and f.get("retest_result") not in (None, "pass"):
                        bad.append(f"{fid}: el retest no pasó")
                    if f.get("status") == "exception" and not f.get("exception_ref"):
                        review.append(f"{fid}: excepción sin referencia")
                st = S.failed if bad else (S.review_required if review else (S.passed if o.get("findings") else S.inconclusive))
                ctx.case("M12.FINDING_RETEST_UNLINKED", st, "hallazgo→corrección→retest", f"{cid}: " + ("; ".join(bad + review) or ("trazabilidad completa" if o.get("findings") else "sin hallazgos aportados")), P, ev,
                         reason=None if o.get("findings") else "sin hallazgos", key=cid)
            elif kind == "rollback_rehearsal":
                miss = [k for k in ("controls", "version") if not o.get(k)]
                unexplained = [m for m in o.get("irreversible_changes", []) if not m.get("explanation")]
                ctx.case("M12.ROLLBACK_EVIDENCE_INCOMPLETE", S.failed if (miss or unexplained) else S.passed, "controles, versión y cambios irreversibles explicados",
                         f"{cid}: " + ("; ".join(([f"faltan {miss}"] if miss else []) + ([f"{len(unexplained)} cambio(s) irreversible(s) sin explicación"] if unexplained else [])) or "ensayo identificado (decisión de revertir: humana)"), P, ev, key=cid)
            elif kind == "repeat_runs":
                runs = o.get("runs", [])
                miss = [r.get("run_id") for r in runs if not (r.get("inputs_digest") and r.get("environment") and r.get("tool_version"))]
                if len(runs) < 2 or miss:
                    ctx.case("M12.REPEATABILITY_UNDOCUMENTED", S.inconclusive, "al menos dos repeticiones identificadas", f"{cid}: " + (f"repeticiones sin identificar {miss}" if miss else "menos de dos repeticiones"), P, ev, reason="repeticiones insuficientes", key=cid)
                else:
                    groups: dict = {}
                    for r in runs:
                        groups.setdefault((r["inputs_digest"], r["environment"], r["tool_version"]), set()).add(r.get("result"))
                    diff = [k for k, v in groups.items() if len(v) > 1]
                    ctx.case("M12.REPEATABILITY_UNDOCUMENTED", S.failed if diff else S.passed, "mismos insumos, mismo resultado",
                             f"{cid}: " + ("resultados distintos con los mismos insumos" if diff else "repeticiones coherentes"), P, ev, key=cid)
            else:
                ctx.limit(f"caso {cid} con kind desconocido ignorado")

    def test(self, ctx: Ctx) -> None:
        ValidationCheck.test(self, ctx)
        self._build_probes(ctx)

    def _build_probes(self, ctx: Ctx) -> None:
        """Ensayo aislado: ejecuta syft/grype con comando fijo sobre el snapshot y evalúa su salida como evidencia propia."""
        from ..probes.build_tools import run_grype, run_syft
        from ..reporting import now_iso
        from ..repo_digest import tree_digest
        from .base import SKIP_DIRS

        root = ctx.profile.repository_root
        digest = tree_digest(root, SKIP_DIRS).get("sha256")
        ts, timeout = now_iso(), float(ctx.profile.probe_timeout_s)
        db = os.environ.get("GRYPE_DB_CACHE_DIR")
        ctx.limit("Sondas de build: binarios fijados por el operador (scanners_dir), comando fijo sin shell, sin auto-actualización de la base de avisos; "
                  "un resultado limpio es un snapshot de la base de esa fecha y no prueba ausencia actual de vulnerabilidades.")
        for probe, tool, runner in (("sbom-syft", "syft", lambda: run_syft(root, ctx.profile.scanners_dir, timeout=timeout, scope="repository_root", timestamp=ts, artifact_digest=digest)),
                                    ("sca-grype", "grype", lambda: run_grype(root, ctx.profile.scanners_dir, timeout=timeout, scope="repository_root", timestamp=ts, artifact_digest=digest, db_dir=db))):
            if probe not in ctx.profile.build_permissions.get(ctx.request.test_profile_id, []):
                for rule in self.rules:
                    if rule.probe_id == probe:
                        ctx.case(rule.rule_id, S.not_executed, rule.criterion, reason="sonda de build sin permiso", key=probe)
                continue
            res = runner()
            cid = f"probe-{tool}"
            ev = [f"probe:{tool}"]
            if res["ok"]:
                ctx.store_artifact(f"probe:{tool}", f"{tool}-{'sbom.cdx' if tool == 'syft' else 'report'}.json", res["raw"], "sbom" if tool == "syft" else "sca")
                if tool == "grype":
                    import json

                    from ..probes.build_tools import vulnerability_table

                    rows = vulnerability_table(res["observation"]["findings"])
                    ctx.store_artifact("probe:grype-summary", "grype-vulnerabilities.json", json.dumps(rows, ensure_ascii=False, indent=1).encode("utf-8"), "sca-summary")
                self._build(ctx, cid, res["observation"], O.executed_by_verifier, ev)
                continue
            reason = {"not_installed": "sonda no implementada en este entorno: " + res["error"], "advisory_db": "sin evidencia: " + res["error"]}.get(res["error_kind"], "sin acceso a la herramienta: " + res["error"])
            for r in self.rules:
                if r.probe_id == probe:
                    ctx.case(r.rule_id, S.inconclusive, r.criterion, f"{tool}: {res['error']}", O.executed_by_verifier, ev, reason=reason, key=cid)

    @staticmethod
    def _found_summary(found: list[dict], cid: str) -> str:
        """Resumen acotado: vulnerabilidades únicas (CVE si existe, si no el id del aviso) y librerías afectadas; el detalle vive en la evidencia."""
        from collections import Counter, defaultdict

        order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        uniq = {(f.get("cves") or [f.get("id")])[0] for f in found}
        pk: dict[tuple, set] = defaultdict(set)
        worst: dict[tuple, str] = {}
        for f in found:
            k = (f.get("package"), f.get("version"))
            pk[k].add((f.get("cves") or [f.get("id")])[0])
            if order.get(f.get("severity"), 9) < order.get(worst.get(k), 9):
                worst[k] = f.get("severity")
        sev = Counter(f.get("severity") for f in found)
        top = sorted(pk, key=lambda k: (order.get(worst.get(k), 9), -len(pk[k]), str(k)))[:10]
        libs = "; ".join(f"{k[0]} {k[1]} ({worst.get(k)}, {len(pk[k])} vuln.)" for k in top)
        txt = (f"{len(found)} hallazgo(s) bloqueantes = {len(uniq)} vulnerabilidad(es) única(s) en {len(pk)} librería(s)/versión(es) "
               f"[{', '.join(f'{k}: {v}' for k, v in sorted(sev.items(), key=lambda kv: order.get(kv[0], 9)))}]; principales: {libs}")
        if len(pk) > 10:
            txt += f"; +{len(pk) - 10} más"
        if cid == "probe-grype":
            return txt + "; CVE y librerías en evidence-redacted/grype-vulnerabilities.json (completo: grype-report.json)"
        return txt + "; detalle en el reporte aportado"

    def _build(self, ctx: Ctx, cid: str, o: dict, P, ev) -> None:
        from datetime import date

        want = ctx.ref.get("expected_artifact_digest")
        if not want:
            ctx.case("M12.BUILD_ARTIFACT_MISMATCH", S.inconclusive, "digest esperado del artefacto", f"{cid}: la referencia no fija expected_artifact_digest", P, ev, reason="sin referencia", key=cid)
        else:
            ok = o.get("artifact_digest") == want
            ctx.case("M12.BUILD_ARTIFACT_MISMATCH", S.passed if ok else S.failed, "reporte del artefacto examinado",
                     f"{cid}: " + ("coincide" if ok else f"reporte de otro artefacto ({o.get('artifact_digest')!r})"), P, ev, key=cid)
        miss = [k for k in ("tool", "tool_version", "scope", "timestamp") if not o.get(k)]
        # Informe presente con metadatos faltantes: revisión (como metadata_case de SAST). `inconclusive` queda para la
        # ausencia del informe o de los binarios (_build_probes).
        ctx.case("M12.BUILD_TOOL_METADATA_MISSING", S.review_required if miss else S.passed, "herramienta, versión, alcance y fecha",
                 f"{cid}: " + (f"faltan {miss}; el reporte no acredita su procedencia" if miss else "metadatos completos"), P, ev, key=cid)
        if o.get("kind") == "sbom":
            ctx.limit(f"{cid}: SBOM de {o.get('tool')} con {o.get('components', '?')} componente(s); un inventario de componentes no evalúa vulnerabilidades (eso es la sonda sca-grype).")
            return
        if o.get("kind") == "sca" or "advisory_db_date" in o or o.get("report_type") == "sca":
            maxage = ctx.ref.get("max_advisory_age_days")
            if not o.get("advisory_db_date"):
                ctx.case("M12.BUILD_ADVISORY_STALE", S.inconclusive, "fecha de la base de avisos", f"{cid}: SCA sin fecha de base de avisos; no acredita ausencia actual", P, ev, reason="sin fecha", key=cid)
            elif maxage is None or not o.get("timestamp"):
                ctx.case("M12.BUILD_ADVISORY_STALE", S.inconclusive, "antigüedad máxima aportada", f"{cid}: sin max_advisory_age_days o sin fecha del reporte", P, ev, reason="sin umbral", key=cid)
            else:
                age = (date.fromisoformat(o["timestamp"][:10]) - date.fromisoformat(o["advisory_db_date"][:10])).days
                ctx.case("M12.BUILD_ADVISORY_STALE", S.review_required if age > int(maxage) else S.passed, f"base de avisos <= {maxage} días",
                         f"{cid}: base de avisos con {age} días de antigüedad; el resultado es un snapshot", P, ev, key=cid)
        blocking = set(ctx.ref.get("blocking_severities") or [])
        if not blocking:
            ctx.case("M12.BUILD_FINDING_REPORTED", S.inconclusive, "severidades bloqueantes definidas por el operador", f"{cid}: la referencia no fija `blocking_severities`; sin umbral no se evalúan los hallazgos",
                     P, ev, reason="sin umbral", key=cid)
            return
        found = [f for f in o.get("findings", []) if f.get("severity") in blocking]
        ctx.case("M12.BUILD_FINDING_REPORTED", S.failed if found else S.passed, "sin hallazgos bloqueantes",
                 f"{cid}: " + (self._found_summary(found, cid) if found else "sin hallazgos bloqueantes en lo reportado (reglas excluidas: " + str(o.get("excluded_rules", [])) + ")"), P, ev, key=cid)


register(M12())

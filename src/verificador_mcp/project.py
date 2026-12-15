"""Evaluación técnica conjunta. Solo inspect y fuentes elegidas por el operador."""
from __future__ import annotations

import json
from typing import Literal, Optional
from .aggregation import aggregate_result
from .contracts import CaseStatus, CheckRequest, Strict
from .control_map import CONTROL_RULES
from .registry import TOOL_BY_CHECK, get_check, implemented_checks
from .reporting import new_report_id, publication
from .runner import check_policy, load_reference, run_for_view
from .redaction import sanitize
from .point_map import point_rules

ACTIONS = {
    "M01.UNCLASSIFIED_FIELD": "Identificar entidad y campo, catalogar finalidad y clasificación y repetir la comparación.",
    "M01.FIELD_TYPE_CHANGED": "Contrastar el tipo efectivo con el contrato de la migración y probar la conversión.",
    "M01.PII_UNCATALOGED": "Verificar el campo en su tabla y ruta completa. Retirar datos innecesarios y repetir con una muestra autorizada.",
    "M02.PERSONAL_DATA_IN_LOG_CALL": "Eliminar el argumento sensible en el origen y comprobar la salida del logger con un dato sintético.",
    "M02.CANARY_LEAK": "Filtrar el marcador antes de emitir el evento. Repetir la misma ruta y revisar el destino con eventos dentro de la ventana.",
    "M02.PII_IN_LOG": "Reemplazar valores personales por referencias opacas y revisar una exportación posterior del mismo destino.",
    "M05.NO_ROW_LEVEL_SECURITY": "Revisar las restricciones de filas de la tabla con dos identidades sintéticas autorizadas.",
    "M05.PERMISSIVE_POLICY": "Limitar la política al ámbito autorizado y verificar acceso propio y aislamiento.",
    "M09.ERASURE_ORPHAN_RISK": "Probar la supresión en una copia sintética y comprobar las filas dependientes y su regla de conservación.",
    "M11.EMBEDDED_SECRET": "Retirar el literal, coordinar la rotación y volver a inspeccionar el componente.",
}


class Observation(Strict):
    check_id: str
    rule_id: str
    case_id: str
    status: str
    origin: str
    locations: list[str]
    controls: list[str]
    points: list[str]
    action: str
    observed: str


class ProjectResult(Strict):
    report_id: str
    scope_id: str
    target_id: str
    technical_result: str
    decision: Literal["blocked", "ready_for_review"]
    legal_conclusion: Literal["not_determined"] = "not_determined"
    automatic_closure: Literal[False] = False
    blockers: list[str]
    reports: dict[str, str]
    modules: dict[str, str]
    code_files_analyzed: int
    unsupported_extensions: list[str]
    cases_by_status: dict[str, int]
    findings: list[Observation]
    total_findings: int
    truncated: bool


def inspect_project(profile, request, catalog):
    if request.mode.value != "inspect":
        raise ValueError("Solo se admite inspección")
    check_policy(profile, request, None)
    ref, raw = load_reference(profile, request.reference_set_id)
    blockers, digests, rows, reports, modules, cases = set(), set(), [], {}, {}, []
    if set(profile.platforms) & {"mobile","desktop"}:
        blockers.add("NATIVE_RUNTIME_NOT_VERIFIED")
    if not ref.get("M01", {}).get("data_sources"):
        blockers.add("DATABASE_SOURCES_MISSING")
    if not any(not s.get("allowed") for s in ref.get("M02", {}).get("sinks", [])):
        blockers.add("LOG_SAMPLE_MISSING")
    if not any(isinstance(s, dict) and s.get("path","").lower().endswith(".sql")
               for s in ref.get("M01", {}).get("data_sources", [])):
        blockers.add("DATABASE_SCHEMA_MISSING")
    if not ref.get("PII", {}).get("patterns") or not ref.get("PII", {}).get("field_keywords"):
        blockers.add("PII_CRITERIA_INCOMPLETE")
    points = {p:point_rules(p)[1] for p in catalog.points}
    code_files, unsupported, inputs = 0, set(), {}
    available = implemented_checks()
    for mid in sorted(TOOL_BY_CHECK.keys() | available.keys()):
        if mid not in available:
            modules[mid] = "unsupported"
            blockers.add(mid + ":NOT_IMPLEMENTED")
            continue
        if mid not in profile.allowed_checks:
            modules[mid] = "not_authorized"
            blockers.add(mid + ":NOT_AUTHORIZED")
            continue
        result, group, ctx = run_for_view(profile, request, mid, catalog)
        reports[mid] = result.report_id
        modules[mid] = result.technical_result.value
        digests.add(ctx["repository_digest"])
        code_files = max(code_files, ctx["code_files_analyzed"])
        unsupported.update(ctx["unsupported_extensions"])
        for name, actual in ctx["source_hashes"].items():
            if inputs.setdefault(name, actual) != actual:
                blockers.add("INPUT_CHANGED_BETWEEN_CHECKS")
        from .reporting import sha256_bytes
        if ctx["reference_digest"] != sha256_bytes(raw):
            blockers.add("PROJECT_SNAPSHOT_INCONSISTENT")
        if not ctx["repository_files"]:
            blockers.add("EMPTY_REPOSITORY")
        blockers.update(mid + ":" + b for b in result.acceptance_blockers if b != "HUMAN_REVIEW_PENDING")
        cases.extend(group)
        for c in group:
            if c.status == CaseStatus.passed:
                continue
            rule = get_check(mid).rule(c.rule_id)
            if c.status in (CaseStatus.not_executed, CaseStatus.inconclusive):
                action = "Completar entradas y repetir la comprobación. " + c.expected
            else:
                action = ACTIONS.get(c.rule_id) or rule.recommendation or c.expected
            rows.append(Observation(check_id=mid, case_id=c.case_id, rule_id=c.rule_id, status=c.status.value,
                origin=c.origin.value, locations=c.evidence_ids[:12], observed=(c.observed or c.reason or "")[:400],
                controls=sorted(k for k,v in CONTROL_RULES.items() if c.rule_id in v),
                points=sorted(k for k,v in points.items() if c.rule_id in v), action=action))
    if len(digests) != 1 or load_reference(profile, request.reference_set_id)[1] != raw:
        blockers.add("PROJECT_SNAPSHOT_INCONSISTENT")
    if not code_files:
        blockers.add("NO_RECOGNIZED_CODE")
    if unsupported:
        blockers.add("UNSUPPORTED_SOURCE_EXTENSIONS")
    technical = aggregate_result(cases).value
    if technical == "pass" and blockers:
        technical = "inconclusive"
    rows.sort(key=lambda r: ({"failed":0,"review_required":1,"inconclusive":2}.get(r.status,3), r.rule_id, r.case_id))
    report = ProjectResult(report_id=new_report_id(), target_id=request.target_id, scope_id=request.scope_id,
        decision="blocked" if blockers or technical != "pass" else "ready_for_review",
        technical_result=technical, reports=reports, modules=modules, blockers=sorted(blockers),
        code_files_analyzed=code_files, unsupported_extensions=sorted(unsupported),
        cases_by_status={s.value:sum(c.status == s for c in cases) for s in CaseStatus},
        findings=rows[:200], total_findings=len(rows), truncated=len(rows)>200)
    clean = ProjectResult.model_validate(sanitize(report.model_dump(mode="json")))
    with publication(profile.reports_root, clean.report_id) as path:
        (path/"result.json").write_text(clean.model_dump_json(indent=2), encoding="utf8")
    return clean


def register_project(server, profile, catalog, guard):
    @server.tool(structured_output=True)
    def analyze_project_compliance(target_id: str, scope_id: str, reference_set_id: str,
                                   evidence_set_id: Optional[str] = None) -> ProjectResult:
        """Inspecciona código, esquemas, exportaciones y logs del perfil. No certifica cumplimiento jurídico."""
        return guard(lambda: inspect_project(profile, CheckRequest(target_id=target_id, scope_id=scope_id,
            reference_set_id=reference_set_id, evidence_set_id=evidence_set_id), catalog))


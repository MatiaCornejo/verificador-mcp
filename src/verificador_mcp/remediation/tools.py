"""Consulta informativa de un caso. No ejecuta sondas ni decide cierres."""
from __future__ import annotations

from typing import Literal, Optional

from mcp.server.mcpserver.exceptions import ToolError

from ..contracts import CaseStatus, ExecutionStatus, Strict
from .technology import Technology, from_report
from .catalog import Guide, load_catalog
from .repository import item_id as occurrence_id, read_source


class Advice(Strict):
    technology: Optional[Technology] = None
    item_id: str
    rule_id: str
    case_status: CaseStatus
    action: Literal["fix_control", "investigate", "supply_evidence", "unblock_check",
                    "assess_applicability", "restore_context", "implement_adapter", "none"]
    reason_code: Optional[str]
    instruction: str
    extension: bool
    guide: Optional[Guide] = None


class RemBase(Strict):
    schema_version: Literal["rem/1.0"] = "rem/1.0"
    target_id: str
    scope_id: str
    source_report_ids: list[str]
    catalog_version: str
    catalog_digest: str
    status: Literal["ok", "partial", "blocked"]
    blockers: list[str]
    limitations: list[str]
    human_review_status: Literal["pending"] = "pending"
    legal_conclusion: Literal["not_determined"] = "not_determined"


class RemediationResult(RemBase):
    items: list[Advice]


def _advice(c, rule, report_id, catalog, blocked):
    reason = c.reason_code.value if c.reason_code else None
    guide = None
    if blocked:
        action, text = "restore_context", "Repetir con ejecución completa y revisión acreditada."
    elif c.status == CaseStatus.passed:
        action, text = "none", "Caso aprobado en la muestra. No acredita una reparación."
    elif c.status == CaseStatus.failed:
        action, text = "fix_control", catalog.actions[rule.rule_id]
        if rule.rule_id == catalog.pilot.rule_id:
            guide = catalog.pilot
        else:
            from .guidance import compose
            guide = compose(rule, catalog)
    elif c.status == CaseStatus.review_required:
        action, text = "investigate", "Confirmar el candidato antes de actuar. Si se confirma: " + catalog.actions[rule.rule_id]
    elif reason == "CAPABILITY_NOT_IMPLEMENTED":
        action, text = "implement_adapter", "Implementar y validar el adaptador requerido por el criterio."
    elif reason == "EVIDENCE_SCOPE_MISMATCH":
        action, text = "restore_context", "Obtener evidencia de la revisión y el alcance examinados."
    elif c.status == CaseStatus.not_executed and rule.optional:
        action, text = "assess_applicability", "Documentar si el criterio aplica y aportar material en ese caso."
    else:
        action = "unblock_check" if c.status == CaseStatus.not_executed else "supply_evidence"
        prefix = {"REFERENCE_MISSING": "Completar la referencia del operador",
                  "TARGET_ACCESS_MISSING": "Gestionar acceso al entorno de ensayo autorizado"}.get(
                      reason, "Completar las observaciones del criterio")
        text = prefix + ". Entradas previstas: " + ", ".join(rule.required_inputs)
    return Advice(item_id=occurrence_id(report_id, c), rule_id=rule.rule_id, case_status=c.status,
                  action=action, reason_code=reason, instruction=text, extension=bool(rule.extension), guide=guide)


def register_tools(server, profile):
    catalog, digest = load_catalog()
    from .workflow import register_workflow
    register_workflow(server, profile, catalog, digest)

    @server.tool(structured_output=True)
    def get_remediation(target_id: str, scope_id: str, report_id: str,
                        item_id: Optional[str] = None, rule_id: Optional[str] = None) -> RemediationResult:
        """Consulta un expediente M generado con la remediación habilitada. Indicar rule_id o item_id. No aplica cambios."""
        if (item_id is None) == (rule_id is None):
            raise ToolError("INVALID_SELECTOR")
        try:
            result, ctx, cases, rules = read_source(profile, target_id, scope_id, report_id)
        except ValueError:
            raise ToolError("REPORT_UNAVAILABLE") from None
        matches = [c for c in cases if (occurrence_id(report_id, c) == item_id if item_id is not None
                                       else c.rule_id == rule_id)]
        if not matches:
            raise ToolError("ITEM_UNAVAILABLE")
        if len(matches) > 100:
            raise ToolError("TOO_MANY_ITEMS: use item_id")
        blockers = []
        limits = ["Orientación preliminar. No verifica cierres ni modifica la aplicación.",
                  "Los hashes locales comprueban consistencia, no autoría."]
        if result.execution_status != ExecutionStatus.completed:
            blockers.append("INCOMPLETE_EXECUTION")
        if ctx.get("artifact_digest_state") != "match":
            blockers.append("UNVERIFIED_REVISION")
        items = [_advice(c, rules[c.rule_id], report_id, catalog, bool(blockers)) for c in matches]
        for item, case in zip(items, matches):
            item.technology = from_report(ctx, case, bool(blockers))
        if len(items) > 1:
            limits.append("Varias ocurrencias. Use el item_id de cada caso para consultarlo por separado.")
        if any(i.extension for i in items):
            limits.append("Extensión pendiente de revisión normativa.")
        if any(i.guide and i.rule_id != catalog.pilot.rule_id for i in items):
            limits.append("Ficha generada a partir del criterio. Requiere revisión editorial.")
        return RemediationResult(
            target_id=target_id, scope_id=scope_id, source_report_ids=[report_id],
            catalog_version=catalog.version, catalog_digest=digest,
            status="blocked" if blockers else "partial" if len(limits) > 2 else "ok",
            blockers=blockers, limitations=limits, items=items,
        )

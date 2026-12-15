"""Operaciones de remediación de solo lectura sobre expedientes ya publicados."""
from __future__ import annotations

import hashlib
import json
from collections import Counter, defaultdict
from typing import Literal, Optional

from mcp.server.mcpserver.exceptions import ToolError

from ..contracts import CaseStatus, ExecutionStatus, Strict
from .guidance import compose
from .technology import Technology, from_report
from .variants import CAPABILITIES, changes, test_outline
from .repository import item_id as identity, read_source
from .tools import RemBase, _advice


class Task(Strict):
    capability: str
    component: Optional[str]
    context_level: str
    task_id: str
    report_id: str
    item_id: str
    rule_id: str
    revision_group: str
    priority: str
    action: str
    instruction: str
    role: str
    effort: str
    depends_on: list[str]
    review: Optional[str]
    extension: bool


class Plan(RemBase):
    total_tasks: int
    total_cases: int
    optional_pending: int
    counts: dict[str, int]
    tasks: list[Task]
    next_cursor: Optional[str]


class Change(RemBase):
    technology: Technology
    capability: str
    item_id: str
    rule_id: str
    level: Literal["general", "contextual", "not_applicable"]
    stack_id: Optional[str]
    steps: list[str]
    acceptance: list[str]
    rollback: Optional[str]


class Scenario(Strict):
    test_ref: str
    setup: str
    action: str
    oracle: str
    evidence: list[str]
    cleanup: str


class Designs(RemBase):
    technology: Technology
    runner: Optional[str]
    outline: Optional[str]
    item_id: str
    rule_id: str
    scenarios: list[Scenario]
    pytest_outline: Optional[str]


class Difference(Strict):
    rule_id: str
    before_item_id: Optional[str]
    after_item_id: Optional[str]
    state: str
    reason: str
    selected: bool


class Comparison(RemBase):
    automatic_closure: Literal[False] = False
    counts: dict[str, int]
    differences: list[Difference]


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def blockers(source):
    result, ctx, cases, _ = source
    issues = []
    if result.execution_status != ExecutionStatus.completed:
        issues.append("INCOMPLETE_EXECUTION")
    if ctx.get("artifact_digest_state") != "match" or not ctx.get("artifact_digest_match"):
        issues.append("UNVERIFIED_REVISION")
    if ctx.get("revision_blocked"):
        issues.append("UNVERIFIED_INPUT")
    if not cases:
        issues.append("NO_CASES")
    return issues


def compare(a, b, selection):
    old, cx, before, _ = a
    new, cy, after, _ = b
    if old.check_id != new.check_id or old.report_id == new.report_id:
        raise ToolError("INVALID_COMPARISON")
    selected = set(selection or [])
    if selection is not None and (not selected or len(selected) != len(selection) or len(selected) > 100
                                  or not selected <= {identity(old.report_id, c) for c in before}):
        raise ToolError("INVALID_SELECTOR")
    problems = sorted(set(blockers(a) + blockers(b)))
    if not cx.get("criteria_digest") or not cy.get("criteria_digest"):
        problems.append("LEGACY_UNBOUND")
    changed = (cx.get("criteria_digest") != cy.get("criteria_digest") or old.check_version != new.check_version
               or cx.get("mode") != cy.get("mode") or cx.get("environment") != cy.get("environment"))
    if old.check_id == "M02":
        if any("EXTERNAL_DIGEST_UNVERIFIED" in r.acceptance_blockers for r in (old, new)):
            problems.append("UNVERIFIED_INPUT")
        if any(c.status in (CaseStatus.not_executed, CaseStatus.inconclusive) for c in after):
            problems.append("INCOMPLETE_EXECUTION")
    groups = defaultdict(lambda: [[], []])
    for side, (r, context, cases, _) in enumerate((a, b)):
        for case in cases:
            key = context.get("comparison_keys", {}).get(case.case_id)
            # Sin clave estable no inferir equivalencia por posición, nombre o regla sola.
            if not key and not problems:
                location = from_report(context, case)
                if (case.origin.value == "static_inspection" and location.symbol
                        and location.component and location.file):
                    key = "symbol:" + fingerprint([location.component, location.file, location.symbol])
            if not key:
                key = "unbound:" + identity(r.report_id, case)
            groups[(case.rule_id, case.origin.value, case.surface or "", key)][side].append(case)

    missing = any(left and not right and not key.startswith("unbound:")
                  for (_, _, _, key), (left, right) in groups.items())
    rows = []
    for (rule, _, _, key), (left, right) in sorted(groups.items()):
        ambiguous = max(len(left), len(right)) > 1
        pairs = ([(c, None) for c in left] + [(None, c) for c in right] if ambiguous else
                 [(left[0] if left else None, right[0] if right else None)])
        for x, y in pairs:
            xid = identity(old.report_id, x) if x else None
            yid = identity(new.report_id, y) if y else None
            if problems:
                state, reason = "indeterminate", problems[0]
            elif changed:
                state, reason = "baseline_changed", "CRITERIA_CHANGED"
            elif ambiguous:
                state, reason = "indeterminate", "AMBIGUOUS_MATCH"
            elif key.startswith("unbound:"):
                state = "unmatched_failure" if y and y.status == CaseStatus.failed else "indeterminate"
                reason = "NO_STABLE_KEY"
            elif key.startswith("symbol:") and x and y and (
                from_report(cx, x).framework, from_report(cx, x).framework_version,
                from_report(cx, x).version_status
            ) != (from_report(cy, y).framework, from_report(cy, y).framework_version,
                  from_report(cy, y).version_status):
                state, reason = "indeterminate", "TECHNOLOGY_CHANGED"
            elif y is None:
                state, reason = "indeterminate", "COVERAGE_LOSS"
            elif x is None:
                state = "new_issue" if y.status == CaseStatus.failed else "new_coverage"
                reason = "NO_PREVIOUS_CASE"
            elif y.status == CaseStatus.failed:
                state = {CaseStatus.failed: "persists", CaseStatus.passed: "regression"}.get(x.status, "new_issue")
                reason = "OBSERVED_FAILURE"
            elif y.status == CaseStatus.passed and x.status == CaseStatus.failed and missing:
                state, reason = "indeterminate", "COVERAGE_LOSS"
            elif y.status == CaseStatus.passed:
                state = {CaseStatus.failed: "improvement_observed", CaseStatus.passed: "unchanged_pass"}.get(
                    x.status, "evidence_completed")
                reason = "POSITIVE_OBSERVATION_ONLY"
            elif y.status == CaseStatus.review_required:
                state, reason = "review_required", "HUMAN_REVIEW"
            else:
                state, reason = "indeterminate", "INSUFFICIENT_EVIDENCE"
            rows.append(Difference(rule_id=rule, before_item_id=xid, after_item_id=yid,
                                   state=state, reason=reason, selected=not selected or xid in selected))
    return rows, problems


def register_workflow(server, profile, catalog, digest):
    def source(target, scope, rid, budget=None):
        try:
            return read_source(profile, target, scope, rid, budget=budget)
        except ValueError:
            raise ToolError("REPORT_UNAVAILABLE") from None

    def base(target, scope, ids, issues, limits, partial=False):
        return dict(target_id=target, scope_id=scope, source_report_ids=ids,
                    catalog_digest=digest, catalog_version=catalog.version,
                    status="blocked" if issues else "partial" if partial else "ok",
                    blockers=sorted(set(issues)), limitations=limits)

    def lookup(target, scope, rid, iid):
        record = source(target, scope, rid)
        _, _, cases, rules = record
        for c in cases:
            if identity(rid, c) == iid:
                issues = blockers(record)
                rule = rules[c.rule_id]
                advice = _advice(c, rule, rid, catalog, bool(issues))
                return c, rule, advice, issues, from_report(record[1], c, bool(issues))
        raise ToolError("ITEM_UNAVAILABLE")

    @server.tool(structured_output=True)
    def generate_remediation_plan(target_id: str, scope_id: str, report_ids: list[str],
                                  include_optional: bool = False, page_size: int = 50,
                                  cursor: Optional[str] = None) -> Plan:
        """Ordena tareas por informe y dependencias. Conserva todas las ocurrencias e indica pendientes."""
        ids = sorted(set(report_ids))
        if len(ids) != len(report_ids) or not 1 <= len(ids) <= 32 or not 1 <= page_size <= 100:
            raise ToolError("INVALID_SELECTION")
        tasks, errors, budget = [], [], [64 * 1024**2]
        total = optional = 0
        for rid in ids:
            record = source(target_id, scope_id, rid, budget)
            result, ctx, cases, rules = record
            issues = blockers(record)
            total += len(cases)
            if total > 10000:
                raise ToolError("CASE_LIMIT")
            errors.extend(issues)
            group = fingerprint([ctx.get("repository_digest"), result.artifact_revision,
                                 ctx.get("criteria_digest"), rid if issues else None])
            for c in cases:
                rule = rules[c.rule_id]
                if c.status == CaseStatus.passed and not issues:
                    continue
                if rule.optional and c.status == CaseStatus.not_executed:
                    optional += 1
                    if not include_optional:
                        continue
                advice = _advice(c, rule, rid, catalog, bool(issues))
                guide = compose(rule, catalog)
                priority = "P0" if issues else ("P1" if c.status == CaseStatus.failed else "P2")
                tech = from_report(ctx, c, bool(issues))
                tasks.append(Task(component=tech.component, context_level=tech.level,
                                  capability=CAPABILITIES[rule.rule_id[:3]], task_id="task_" + fingerprint(advice.item_id), report_id=rid,
                                  item_id=advice.item_id, rule_id=c.rule_id, revision_group=group,
                                  priority=priority, action=advice.action, instruction=advice.instruction,
                                  role=guide.owner_role, effort=guide.effort, depends_on=[],
                                  review=c.review.decision if c.review else None, extension=bool(rule.extension)))
        # Solo dependencias justificadas por política de la misma ejecución.
        roots = {}
        for task in tasks:
            if task.rule_id == "M03.MANIFEST_HASH_MISMATCH" and task.action == "fix_control":
                roots.setdefault(task.report_id, []).append(task.task_id)
                if len(roots[task.report_id]) > 100:
                    raise ToolError("DEPENDENCY_LIMIT")
        for task in tasks:
            if task.rule_id.startswith("M03.") and task.rule_id != "M03.MANIFEST_HASH_MISMATCH":
                task.depends_on = roots.get(task.report_id, [])
        tasks.sort(key=lambda t: (bool(t.depends_on), t.priority, t.rule_id, t.task_id))
        stamp = fingerprint([target_id, scope_id, ids, include_optional, page_size, digest,
                             [t.task_id for t in tasks]])
        start = 0
        if cursor is not None:
            if cursor not in {f"{stamp}.{n}" for n in range(page_size, len(tasks), page_size)}:
                raise ToolError("INVALID_CURSOR")
            start = int(cursor.split(".")[1])
        end = start + page_size
        page = tasks[start:end]
        if sum(len(t.model_dump_json().encode()) for t in page) > 1000000:
            raise ToolError("PAGE_TOO_LARGE")
        return Plan(**base(target_id, scope_id, ids, errors,
                           ["Prioridad orientativa. Cada tarea conserva su propio informe y revisión."],
                           bool(optional and not include_optional)),
                    total_tasks=len(tasks), total_cases=total, optional_pending=optional,
                    counts=dict(Counter(t.priority for t in tasks)), tasks=page,
                    next_cursor=f"{stamp}.{end}" if end < len(tasks) else None)


    @server.tool(structured_output=True)
    def suggest_code_changes(target_id: str, scope_id: str, report_id: str, item_id: str,
                             stack_id: Optional[str] = None) -> Change:
        """Sugiere pasos para la ocurrencia. Nunca escribe código ni lee el repositorio actual."""
        c, rule, advice, issues, tech = lookup(target_id, scope_id, report_id, item_id)
        limits = ["Propuesta para revisión humana. No se han modificado archivos."]
        selected = None
        guide = advice.guide
        steps, acceptance, rollback = [advice.instruction], [], None
        level = "not_applicable"
        if guide is not None:
            steps, acceptance, rollback = list(guide.steps), guide.acceptance, guide.rollback
            level = "general"
            selected, variant, notes = changes(rule, tech, stack_id)
            limits.extend(notes)
            if selected:
                steps[1:1] = variant
                level = "contextual"
            else:
                limits.append("No hay una variante verificable para esta ocurrencia.")
            limits.extend(guide.limitations)
        elif advice.action == "investigate":
            limits.append("Candidato pendiente de confirmación. Las sugerencias son condicionales.")
            selected, variant, notes = changes(rule, tech, stack_id)
            limits.extend(notes)
            if selected:
                level = "contextual"
                steps.extend("Solo si se confirma: " + step for step in variant)
                acceptance = [rule.criterion]
        return Change(**base(target_id, scope_id, [report_id], issues, limits,
                             level != "contextual" or bool(tech.warnings) or advice.action == "investigate"),
                      technology=tech, capability=CAPABILITIES[rule.rule_id[:3]],
                      item_id=item_id, rule_id=c.rule_id, level=level, stack_id=selected, steps=steps,
                      acceptance=acceptance, rollback=rollback)

    @server.tool(structured_output=True)
    def generate_remediation_tests(target_id: str, scope_id: str, report_id: str, item_id: str,
                                   format: Literal["cases", "pytest_outline", "native_outline"] = "cases") -> Designs:
        """Diseña tres casos sintéticos. El esquema pytest requiere fixtures y no se ejecuta aquí."""
        c, rule, advice, issues, tech = lookup(target_id, scope_id, report_id, item_id)
        guide = compose(rule, catalog)
        designs = []
        fixture = "Preparar " + ", ".join(guide.required_evidence)
        negative = "Alterar solo la condición del criterio y conservar el resto del fixture."
        if c.rule_id == "M04.FAST_HASH":
            fixture = "Aportar credencial sintética con KDF reconocida, escenario estable y parámetros de referencia completos."
            negative = "Cambiar únicamente el formato sintético por el fixture de hash rápido."
        expected = [
            (fixture, "Acreditar con evidencia positiva: " + rule.criterion),
            (negative, "No aprobar el criterio. Exigir fallo confirmado o revisión si la señal es ambigua."),
            ("Retirar la evidencia indispensable sin cambiar la política.",
             "No afirmar el cumplimiento del criterio sin evidencia suficiente."),
        ]
        for ref, (setup, oracle) in zip(guide.test_refs, expected):
            designs.append(Scenario(test_ref=ref, setup=setup,
                                    action="Evaluar " + rule.rule_id + " en un entorno de prueba aislado.",
                                    oracle=oracle, evidence=guide.required_evidence,
                                    cleanup="Retirar datos sintéticos y conservar resultados saneados."))
        runner = "pytest" if format == "pytest_outline" else tech.test_runner
        outline = test_outline(runner, guide.test_refs, rule.rule_id) if format != "cases" and not issues else None
        notes = ["Diseños sin ejecutar. Conectar fixtures y oráculos independientes del detector.",
                 "No atribuir un resultado a la revisión mientras existan bloqueos."]
        if format == "native_outline" and not outline:
            notes.append("NO_COMPATIBLE_RUNNER")
        if format == "pytest_outline" and tech.test_runner != "pytest":
            notes.append("Plantilla pytest solicitada explícitamente, sin confirmar pytest en el componente.")
        return Designs(**base(target_id, scope_id, [report_id], issues, notes, True),
                       item_id=item_id, rule_id=rule.rule_id, scenarios=designs,
                       technology=tech, runner=runner if outline else None, outline=outline,
                       pytest_outline=outline if runner == "pytest" else None)

    @server.tool(structured_output=True)
    def verify_remediation(target_id: str, scope_id: str, before_report_id: str, after_report_id: str,
                           item_ids: Optional[list[str]] = None) -> Comparison:
        """Compara A/B sin ejecutar módulos. No autoriza cierres. Conserva diferencias fuera de selección."""
        ids = [before_report_id, after_report_id]
        budget = [64 * 1024**2]
        a, b = [source(target_id, scope_id, rid, budget) for rid in ids]
        if len(a[2]) + len(b[2]) > 2500:
            raise ToolError("COMPARISON_TOO_LARGE")
        rows, issues = compare(a, b, item_ids)
        return Comparison(**base(target_id, scope_id, ids, issues, [
            "Se comparan canarios M02 por destino y ruta, escenarios M04.FAST_HASH identificados y hallazgos estáticos con símbolo Python inequívoco. La desaparición de código no acredita cierre.",
            "La mejora observada se limita al formato aportado. No acredita autenticación, migración ni cierre.",
            "El orden A/B lo declara el operador. Otros casos permanecen visibles sin emparejamiento."
        ], True), counts=dict(Counter(row.state for row in rows)), differences=rows)


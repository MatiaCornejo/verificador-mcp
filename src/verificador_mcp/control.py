"""validate_control: vista por control legal C01..C27 sobre las reglas mapeadas (control_map)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

from .aggregation import aggregate_origin, aggregate_result
from .catalog import Catalog
from .config import TargetProfile
from .contracts import (Case, CaseStatus, CheckRequest, ControlRequest, ControlResult, ControlRuleResult, EvidenceOrigin,
                        ExecutionStatus, TechnicalResult)
from .control_map import control_rules
from .redaction import redact, sanitize
from .registry import implemented_checks
from .reporting import new_report_id, now_iso
from .runner import PolicyError, check_policy, run_for_view


def run_control(profile: TargetProfile, req: ControlRequest, catalog: Catalog) -> tuple[ControlResult, Optional[Path]]:
    check_policy(profile, req, None)
    control = catalog.controls.get(req.control_id)
    if control is None:
        raise PolicyError(f"control desconocido: {req.control_id}")
    started = now_iso()
    rules = control_rules(req.control_id)
    impl = {r.rule_id for c in implemented_checks().values() for r in c.rules}
    needed = sorted({r.split(".")[0] for r in rules if r in impl})
    creq = CheckRequest(**req.model_dump(exclude={"control_id"}))
    cases_by_rule: dict[str, list[Case]] = {}
    blockers = set()
    sub: dict[str, str] = {}
    not_run: dict[str, str] = {}
    limits: list[str] = []
    rev = None
    for chk in needed:
        try:
            res, cases, _ = run_for_view(profile, creq, chk, catalog)
        except PolicyError as e:
            not_run[chk] = f"{chk} no ejecutado: {e}"
            continue
        blockers.update(b for b in res.acceptance_blockers if b != "TECHNICAL_RESULT_NOT_PASS")
        sub[chk] = res.report_id
        rev = rev or res.artifact_revision
        limits += [f"{chk}: {x}" for x in res.limitations]
        for c in cases:
            cases_by_rule.setdefault(c.rule_id, []).append(c)
    results: list[ControlRuleResult] = []
    all_cases: list[Case] = []
    optional = {r.rule_id for c in implemented_checks().values() for r in c.rules if r.optional}
    skipped: list[str] = []
    for r in rules:
        chk = r.split(".")[0]
        if r not in impl:
            results.append(ControlRuleResult(rule_id=r, technical_result=TechnicalResult.unsupported, evidence_origin=EvidenceOrigin.static_inspection, observed=["RULE_NOT_IMPLEMENTED"]))
            continue
        cs = cases_by_rule.get(r, [])
        if not cs and r in optional and chk not in not_run:
            skipped.append(r)  # regla condicional sin material en las entradas: no cuenta, pero se declara
            continue
        if not cs:
            reason = not_run.get(chk) or f"sin material o evidencia aplicable para {r}"
            cs = [Case(case_id=f"{req.control_id}:{r}", rule_id=r, status=CaseStatus.not_executed, expected=r, origin=EvidenceOrigin.static_inspection, reason=reason)]
        all_cases += cs
        results.append(ControlRuleResult(
            rule_id=r, technical_result=aggregate_result(cs), evidence_origin=aggregate_origin(cs),
            observed=[redact(c.observed or c.reason or "") for c in cs if c.status is not CaseStatus.passed][:6],
            case_ids=sorted({c.case_id for c in cs if c.status is not CaseStatus.not_executed})))
    statuses = {x.technical_result for x in results}
    if TechnicalResult.fail in statuses:
        agg = TechnicalResult.fail
    elif TechnicalResult.review_required in statuses:
        agg = TechnicalResult.review_required
    elif statuses & {TechnicalResult.inconclusive, TechnicalResult.unsupported}:
        # una regla del control sin evidencia o sin implementar impide aprobar el control
        agg = TechnicalResult.inconclusive if TechnicalResult.inconclusive in statuses else TechnicalResult.unsupported
    else:
        agg = TechnicalResult.pass_ if results else TechnicalResult.inconclusive
    executed = [x for x in results if x.case_ids]
    coverage = {"rules_mapped": len(results), "rules_optional_without_material": len(skipped), "rules_executed": len(executed),
                "rules_not_executed": len(results) - len(executed),
                **{k: sum(1 for x in results if x.technical_result.value == v) for k, v in
                   (("passed", "pass"), ("failed", "fail"), ("review_required", "review_required"), ("inconclusive", "inconclusive"), ("unsupported", "unsupported"))}}
    if skipped:
        limits.append(f"{len(skipped)} regla(s) condicional(es) sin material no cuentan para el resultado del control: {', '.join(skipped)}.")
    limits.append("Cobertura por control = reglas mapeadas (requirement_coverage=partial, mapping_state=agent_proposed); necesidad, proporcionalidad y licitud siguen siendo revisión humana.")
    result = ControlResult(
        report_id=new_report_id(), control_id=req.control_id, target_id=req.target_id, scope_id=req.scope_id,
        execution_status=ExecutionStatus.completed, technical_result=agg, reference_set_id=req.reference_set_id, artifact_revision=rev,
        check_ids=sorted({r.split(".")[0] for r in rules}), rule_results=results, optional_rules_without_material=sorted(skipped), coverage=coverage,
        human_residual=control.get("human_residual", ""), sub_reports=sub,
        manual_view={"control": req.control_id, "checks": sorted({r.split(".")[0] for r in rules}),
                     "example_finding": next((x.rule_id.split(".", 1)[1] for x in results if x.technical_result in (TechnicalResult.fail, TechnicalResult.review_required)), None),
                     "technical_result": agg.value, "evidence_origin": aggregate_origin(all_cases).value,
                     "human_review": "pending", "legal_conclusion": "not_determined"}, limitations=sorted(set(limits))[:24],
        started_at=started, completed_at=now_iso())
    if agg is not TechnicalResult.pass_:
        blockers.add("TECHNICAL_RESULT_NOT_PASS")
    blockers.add("MAPPING_PENDING_REVIEW")
    result.acceptance_blockers = sorted(blockers)
    return result, _write(profile, result)


def _write(profile: TargetProfile, result: ControlResult) -> Path:
    from .reporting import publication
    with publication(profile.reports_root, result.report_id) as out:
        (out / "result.json").write_text(json.dumps(sanitize(json.loads(result.model_dump_json())), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        lines = [f"# Control {result.control_id} · {result.technical_result.value}", "",
                 f"Reglas mapeadas: {result.coverage['rules_mapped']} · ejecutadas: {result.coverage['rules_executed']} · conclusión legal: {result.legal_conclusion}", "", "## Reglas"]
        for x in result.rule_results:
            lines.append(f"- **{x.rule_id}** [{x.technical_result.value}]")
            lines += [f"  - {o}" for o in x.observed[:3]]
        if result.optional_rules_without_material:
            lines += ["", "## Reglas condicionales sin material (no cuentan)"] + [f"- {r}" for r in result.optional_rules_without_material]
        lines += ["", "## Pendiente de persona responsable", result.human_residual, "", "## Límites"] + [f"- {x}" for x in result.limitations]
        (out / "report.md").write_text(redact("\n".join(lines)) + "\n", encoding="utf-8")
    return profile.reports_root / result.report_id

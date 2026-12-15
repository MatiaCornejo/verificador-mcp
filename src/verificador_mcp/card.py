"""validate_priority_card: orquesta los checks M pertinentes por punto (SPEC §28-§29)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

from .aggregation import aggregate_origin, aggregate_result, compute_coverage
from .catalog import Catalog
from .config import TargetProfile
from .contracts import (
    CardRequest,
    Case,
    CaseStatus,
    CheckRequest,
    EvidenceOrigin,
    ExecutionStatus,
    HumanReviewStatus,
    PointResult,
    TechnicalResult,
    CardResult,
)
from .point_eval import evaluate_subcriteria
from .point_map import point_rules
from .redaction import redact, sanitize
from .registry import implemented_checks
from .reporting import new_report_id, now_iso
from .runner import PolicyError, check_policy, run_for_view


def _check_request(req: CardRequest) -> CheckRequest:
    d = req.model_dump(exclude={"card_id", "point_ids"})
    return CheckRequest(**d)


def evaluate_points(point_defs: list[dict], cases_by_rule: dict[str, list[Case]], limits_by_check: dict[str, list[str]],
                    not_run: dict[str, str]) -> list[PointResult]:
    impl_rules = {r.rule_id for c in implemented_checks().values() for r in c.rules}
    out: list[PointResult] = []
    for p in point_defs:
        fam, rules = point_rules(p["point_id"])
        pcases: list[Case] = []
        limits: list[str] = []
        unsupported = [r for r in rules if r not in impl_rules]
        for r in rules:
            if r in unsupported:
                continue
            chk = r.split(".")[0]
            if chk in not_run:
                pcases.append(Case(case_id=f"{p['point_id']}:{r}", rule_id=r, status=CaseStatus.not_executed, expected=r,
                                   origin=EvidenceOrigin.static_inspection, reason=not_run[chk]))
                continue
            cs = cases_by_rule.get(r, [])
            executed = [c for c in cs if c.status is not CaseStatus.not_executed]
            if not cs:
                pcases.append(Case(case_id=f"{p['point_id']}:{r}", rule_id=r, status=CaseStatus.not_executed, expected=r,
                                   origin=EvidenceOrigin.static_inspection, reason=f"sin material o evidencia aplicable para {r}"))
            pcases += cs
            limits += limits_by_check.get(chk, [])
        if unsupported:
            result = TechnicalResult.unsupported
            limits.append(f"RULE_NOT_IMPLEMENTED: {unsupported}")
        else:
            result = aggregate_result(pcases)
        subs = evaluate_subcriteria(p["point_id"], cases_by_rule) if not unsupported else None
        if subs is not None:
            sub_status = {s["status"] for s in subs}
            if "failed" in sub_status:
                result = TechnicalResult.fail
            elif result is TechnicalResult.pass_ and sub_status != {"passed"}:
                rest = sub_status - {"passed"}
                result = TechnicalResult.review_required if "review_required" in rest else (TechnicalResult.unsupported if rest == {"unsupported"} else TechnicalResult.inconclusive)
        automation = set(p["automation"])
        human = HumanReviewStatus.pending if automation & {"M", "S"} else HumanReviewStatus.not_required
        if human is HumanReviewStatus.not_required and p.get("human_residual"):
            human = HumanReviewStatus.pending
        executed_cases = [c for c in pcases if c.status is not CaseStatus.not_executed]
        out.append(PointResult(
            point_id=p["point_id"], source_kind=p["source_kind"], executor_family_id=fam, technical_result=result,
            human_review_status=human, rule_ids=rules, expected=p["technical_predicate"],
            observed=[redact(c.observed or c.reason or "") for c in pcases if c.status is not CaseStatus.passed][:12]
                     or [redact(c.observed) for c in executed_cases][:3],
            limitations=sorted(set(limits))[:8], evidence_origin=aggregate_origin(pcases),
            case_ids=sorted({c.case_id for c in executed_cases}), human_residual=p.get("human_residual", ""),
            acceptance_blockers=["MAPPING_PENDING_REVIEW"] + (["INCOMPLETE_SUBCRITERIA"] if any(
                s["status"] in {"unsupported", "not_covered", "inconclusive"} for s in subs or []) else []),
            subcriteria=subs or [],
        ))
    return out


def _coverage(points: list[PointResult]) -> dict:
    def block(kind: str) -> dict:
        ps = [p for p in points if p.source_kind == kind]
        c = {"in_scope": len(ps), "planned": len(ps), "executed": 0, "passed": 0, "failed": 0, "review_required": 0,
             "inconclusive": 0, "unsupported": 0, "human_review_pending": 0}
        for p in ps:
            if p.case_ids:
                c["executed"] += 1
            r = p.technical_result
            key = {"pass": "passed", "fail": "failed"}.get(r.value, r.value)
            if key in c:
                c[key] += 1
            if p.human_review_status is HumanReviewStatus.pending:
                c["human_review_pending"] += 1
        return c
    return {"implementation_properties": block("implementation_property"), "test_scenarios": block("test_scenario")}


def run_card(profile: TargetProfile, req: CardRequest, catalog: Catalog) -> tuple[CardResult, Optional[Path]]:
    check_policy(profile, req, None)
    if req.card_id not in catalog.raw["cards"]:
        raise PolicyError(f"ficha desconocida: {req.card_id}")
    started = now_iso()
    if req.point_ids is not None:
        bad = catalog.validate_point_ids(req.card_id, req.point_ids)
        if bad:
            raise PolicyError(f"point_ids no pertenecen a {req.card_id} o al catálogo: {bad}")
        if not req.point_ids:
            raise PolicyError("point_ids vacío: omítelo para evaluar toda la ficha")
    points = [p for p in catalog.points_for_card(req.card_id) if req.point_ids is None or p["point_id"] in req.point_ids]
    needed = sorted({r.split(".")[0] for p in points for r in point_rules(p["point_id"])[1]})
    creq = _check_request(req)
    cases_by_rule: dict[str, list[Case]] = {}
    limits_by_check: dict[str, list[str]] = {}
    blockers = set()
    sub: dict[str, str] = {}
    not_run: dict[str, str] = {}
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
        limits_by_check[chk] = res.limitations
        for c in cases:
            cases_by_rule.setdefault(c.rule_id, []).append(c)
    results = evaluate_points(points, cases_by_rule, limits_by_check, not_run)
    statuses = {r.technical_result for r in results}
    if TechnicalResult.fail in statuses:
        agg = TechnicalResult.fail
    elif TechnicalResult.review_required in statuses:
        agg = TechnicalResult.review_required
    elif TechnicalResult.inconclusive in statuses:
        agg = TechnicalResult.inconclusive
    elif TechnicalResult.unsupported in statuses:
        agg = TechnicalResult.unsupported
    else:
        agg = TechnicalResult.pass_ if results else TechnicalResult.inconclusive
    pmap = {p["point_id"]: p for p in points}
    all_case_ids = [cid for r in results for cid in r.case_ids]
    limits = ["Cobertura por punto = reglas M mapeadas (requirement_coverage=partial, mapping_state=agent_proposed); la propuesta de mapeo requiere revisión humana."]
    subset = req.point_ids is not None
    if subset:
        blockers.add("SUBSET")
        limits.append(f"Subconjunto evaluado ({len(points)} de {len(catalog.points_for_card(req.card_id))} puntos): no se declara cobertura de la ficha completa.")
    result = CardResult(
        report_id=new_report_id(), card_id=req.card_id, target_id=req.target_id, scope_id=req.scope_id,
        execution_status=ExecutionStatus.completed, technical_result=agg, reference_set_id=req.reference_set_id,
        artifact_revision=rev, selected_points=[p["point_id"] for p in points], subset=subset, point_results=results,
        technical_coverage=_coverage(results),
        human_review_items=[{"point_id": r.point_id, "pending": r.human_residual or "revisión humana de la conclusión"} for r in results if r.human_review_status is HumanReviewStatus.pending],
        traceability=[{"point_id": r.point_id, "obligation_refs": pmap[r.point_id].get("obligation_refs", []), "check_ids": sorted({x.split('.')[0] for x in r.rule_ids}),
                       "rule_ids": r.rule_ids, "case_ids": r.case_ids, "sub_reports": {c: sub[c] for c in sorted({x.split('.')[0] for x in r.rule_ids}) if c in sub}} for r in results],
        sub_reports=sub, distinct_cases=len(set(all_case_ids)), point_case_links=len(all_case_ids),
        limitations=limits, started_at=started, completed_at=now_iso(),
    )
    if agg is not TechnicalResult.pass_:
        blockers.add("TECHNICAL_RESULT_NOT_PASS")
    blockers.add("MAPPING_PENDING_REVIEW")
    result.acceptance_blockers = sorted(blockers)
    out = _write(profile, result)
    return result, out


def _write(profile: TargetProfile, result: CardResult) -> Path:
    from .reporting import publication
    with publication(profile.reports_root, result.report_id) as out:
        (out / "result.json").write_text(json.dumps(sanitize(json.loads(result.model_dump_json())), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        lines = [f"# Ficha {result.card_id} · {result.technical_result.value}", "",
                 f"Puntos evaluados: {len(result.selected_points)} · subconjunto: {result.subset} · conclusión legal: {result.legal_conclusion}", "",
                 "## Cobertura técnica", "```json", json.dumps(result.technical_coverage, indent=2), "```", "", "## Puntos"]
        for p in result.point_results:
            lines.append(f"- **{p.point_id}** [{p.technical_result.value}] ({p.executor_family_id}) · revisión humana: {p.human_review_status.value}")
            for o in p.observed[:3]:
                lines.append(f"  - {o}")
        lines += ["", "## Límites"] + [f"- {x}" for x in result.limitations]
        (out / "report.md").write_text(redact("\n".join(lines)) + "\n", encoding="utf-8")
    return profile.reports_root / result.report_id
